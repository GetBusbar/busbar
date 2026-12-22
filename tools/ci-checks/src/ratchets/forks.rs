// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `fork-pins`: fork drift in the engine's own lockfiles (the old `sonic-fork` job, widened to every
//! fork the engine pins). Over every tracked `Cargo.lock` (test fixtures aside):
//!
//! - each crate its workspace's `[patch.crates-io]` pins to a fork (`git` + `rev`) resolves to that
//!   fork at that revision (a lock that drifted from its manifest, or fell back to crates.io, fails);
//! - two workspaces that fork one crate pin the same repository at the same revision;
//! - #451: every lock that resolves sonic-rs resolves the MattJackson fork by `rev` at a commit
//!   containing 3aa90c2 (the iterative skip; crates.io 0.5.11 recurses on untrusted input). The
//!   ancestry is read from the fork itself (`git fetch`, blobs filtered out).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::Outcome;

/// The sonic-rs fork every lock must resolve.
pub(crate) const SONIC_FORK: &str = "https://github.com/MattJackson/sonic-rs";
/// The #451 fix every resolved sonic-rs commit must contain.
pub(crate) const SONIC_FIX: &str = "3aa90c2a5fad0ef342787625328fa76eb8370250";

/// A fork pin: the repository and revision a `[patch.crates-io]` row names.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Pin {
    pub(crate) git: String,
    pub(crate) rev: String,
}

/// The `[patch.crates-io]` rows of a manifest that pin a git fork by `rev`.
pub(crate) fn patch_pins(manifest: &str, what: &str) -> Result<BTreeMap<String, Pin>, String> {
    let doc = toml_edit::ImDocument::parse(manifest).map_err(|error| format!("{what}: {error}"))?;
    let mut pins = BTreeMap::new();
    let Some(patch) = doc
        .get("patch")
        .and_then(|patch| patch.get("crates-io"))
        .and_then(toml_edit::Item::as_table_like)
    else {
        return Ok(pins);
    };
    for (name, spec) in patch.iter() {
        let git = spec.get("git").and_then(toml_edit::Item::as_str);
        let rev = spec.get("rev").and_then(toml_edit::Item::as_str);
        // A renamed row (`foo2 = { package = "foo" }`) patches the package, the name the lock states.
        let package = spec.get("package").and_then(toml_edit::Item::as_str);
        if let (Some(git), Some(rev)) = (git, rev) {
            pins.insert(
                package.unwrap_or(name).to_owned(),
                Pin {
                    git: git.to_owned(),
                    rev: rev.to_owned(),
                },
            );
        }
    }
    Ok(pins)
}

/// The `(name, source)` of every package of a lockfile that has a source.
pub(crate) fn lock_sources(lock: &str, what: &str) -> Result<Vec<(String, String)>, String> {
    let doc = toml_edit::ImDocument::parse(lock).map_err(|error| format!("{what}: {error}"))?;
    let mut out = Vec::new();
    let Some(packages) = doc
        .get("package")
        .and_then(toml_edit::Item::as_array_of_tables)
    else {
        return Ok(out);
    };
    for package in packages.iter() {
        let name = package.get("name").and_then(toml_edit::Item::as_str);
        let source = package.get("source").and_then(toml_edit::Item::as_str);
        if let (Some(name), Some(source)) = (name, source) {
            out.push((name.to_owned(), source.to_owned()));
        }
    }
    Ok(out)
}

/// One tracked lockfile, and the manifest beside it when there is one.
pub(crate) struct LockFile {
    pub(crate) path: String,
    pub(crate) lock: String,
    pub(crate) manifest: Option<String>,
}

impl LockFile {
    fn manifest_path(&self) -> String {
        match self.path.strip_suffix("Cargo.lock") {
            Some(dir) => format!("{dir}Cargo.toml"),
            None => format!("{}/../Cargo.toml", self.path),
        }
    }
}

/// The drift findings that need no fork history, and every `(lockfile, commit)` of the sonic-rs
/// fork the locks resolve (each to be checked for [`SONIC_FIX`]).
pub(crate) struct Drift {
    pub(crate) findings: Vec<String>,
    pub(crate) sonic: Vec<(String, String)>,
}

/// The lockfiles' drift against their manifests and each other, the fork history aside.
pub(crate) fn drift(files: &[LockFile]) -> Result<Drift, String> {
    let mut findings = Vec::new();
    let mut sonic = Vec::new();
    // crate -> pin -> the manifests that pin it.
    let mut pinned_by: BTreeMap<String, BTreeMap<Pin, Vec<String>>> = BTreeMap::new();
    let sonic_prefix = format!("git+{SONIC_FORK}?rev=");
    for file in files {
        let manifest_path = file.manifest_path();
        let pins = match &file.manifest {
            Some(text) => patch_pins(text, &manifest_path)?,
            None => BTreeMap::new(),
        };
        let packages = lock_sources(&file.lock, &file.path)?;
        for (name, pin) in &pins {
            pinned_by
                .entry(name.clone())
                .or_default()
                .entry(pin.clone())
                .or_default()
                .push(manifest_path.clone());
            let want = format!("git+{}?rev={}#", pin.git, pin.rev);
            for (_, source) in packages.iter().filter(|(package, _)| package == name) {
                let at_pin = source
                    .strip_prefix(&want)
                    .is_some_and(|commit| commit.starts_with(&pin.rev));
                if !at_pin {
                    findings.push(format!(
                        "{}: {name} resolves `{source}`, but {manifest_path} pins {} at {} (fork drift: `cargo update -p {name}` in that workspace)",
                        file.path, pin.git, pin.rev
                    ));
                }
            }
        }
        for (_, source) in packages.iter().filter(|(package, _)| package == "sonic-rs") {
            let commit = source
                .strip_prefix(&sonic_prefix)
                .and_then(|rest| rest.split_once('#'))
                .map(|(_, commit)| commit)
                .filter(|commit| !commit.is_empty());
            let Some(commit) = commit else {
                findings.push(format!(
                    "{}: sonic-rs from `{source}`, not the fork {SONIC_FORK} pinned by rev (#451: crates.io 0.5.11 recurses on untrusted input)",
                    file.path
                ));
                continue;
            };
            sonic.push((file.path.clone(), commit.to_owned()));
        }
    }
    for (name, by_pin) in &pinned_by {
        if by_pin.len() > 1 {
            let pins: Vec<String> = by_pin
                .iter()
                .map(|(pin, manifests)| {
                    format!("{} pins {} at {}", manifests.join(", "), pin.git, pin.rev)
                })
                .collect();
            findings.push(format!(
                "{name}: the engine's workspaces pin different forks: {}",
                pins.join("; ")
            ));
        }
    }
    Ok(Drift { findings, sonic })
}

/// The drift findings over the engine's lockfiles, the fork history's included; an error when the
/// fork's history cannot be read.
pub(crate) fn fork_findings(
    files: &[LockFile],
    history: &mut ForkHistory,
) -> Result<Vec<String>, String> {
    let Drift {
        mut findings,
        sonic,
    } = drift(files)?;
    for (path, commit) in sonic {
        if !history.contains(&commit)? {
            findings.push(format!(
                "{path}: the sonic-rs fork at {commit} lacks {} (#451, the iterative skip)",
                history.fix
            ));
        }
    }
    Ok(findings)
}

/// A tracked path under a `tests/fixtures/` tree (test data, not a workspace of the engine's).
pub(crate) fn is_fixture(path: &str) -> bool {
    path.starts_with("tests/fixtures/") || path.contains("/tests/fixtures/")
}

/// Every tracked `Cargo.lock` outside test fixtures, with the manifest beside it.
pub(crate) fn tracked_locks(root: &Path) -> Result<Vec<LockFile>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--", "Cargo.lock", "*/Cargo.lock"])
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let listing = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut files = Vec::new();
    for path in listing.split('\0').filter(|path| !path.is_empty()) {
        if is_fixture(path) {
            continue;
        }
        let lock =
            std::fs::read_to_string(root.join(path)).map_err(|error| format!("{path}: {error}"))?;
        let manifest = std::fs::read_to_string(root.join(path).with_file_name("Cargo.toml")).ok();
        files.push(LockFile {
            path: path.to_owned(),
            lock,
            manifest,
        });
    }
    Ok(files)
}

/// A fork's history in a bare, blob-less clone under `dir`, fetched from `remote` on first use;
/// each commit's answer is remembered (one fetch, one question per commit).
pub(crate) struct ForkHistory {
    remote: String,
    fix: String,
    dir: PathBuf,
    fetched: bool,
    answers: HashMap<String, bool>,
    /// The questions put to git (a remembered answer asks none).
    pub(crate) asked: usize,
}

impl ForkHistory {
    /// The history of `remote` (a URL or a path), asked whether its commits contain `fix`.
    pub(crate) fn new(remote: &str, fix: &str, dir: PathBuf) -> Self {
        ForkHistory {
            remote: remote.to_owned(),
            fix: fix.to_owned(),
            dir,
            fetched: false,
            answers: HashMap::new(),
            asked: 0,
        }
    }

    /// Whether `commit` contains the fix.
    pub(crate) fn contains(&mut self, commit: &str) -> Result<bool, String> {
        if let Some(&answer) = self.answers.get(commit) {
            return Ok(answer);
        }
        self.asked += 1;
        let answer = self.ask(commit)?;
        self.answers.insert(commit.to_owned(), answer);
        Ok(answer)
    }

    fn ask(&mut self, commit: &str) -> Result<bool, String> {
        if commit == self.fix {
            return Ok(true);
        }
        if !self.fetched {
            let _ = std::fs::remove_dir_all(&self.dir);
            std::fs::create_dir_all(&self.dir)
                .map_err(|error| format!("{}: {error}", self.dir.display()))?;
            let init = self.git(&["init", "-q", "--bare"])?;
            if !init.status.success() {
                return Err(format!(
                    "git init in {}: {}",
                    self.dir.display(),
                    String::from_utf8_lossy(&init.stderr).trim()
                ));
            }
            self.fetch(&["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"])?;
            self.fetched = true;
        }
        if let Some(answer) = self.is_ancestor(commit)? {
            return Ok(answer);
        }
        // A commit no branch or tag reaches: fetch it by name and ask again.
        self.fetch(&[commit])?;
        self.is_ancestor(commit)?.ok_or_else(|| {
            format!(
                "{} has no commit {commit} (or no {})",
                self.remote, self.fix
            )
        })
    }

    fn git(&self, args: &[&str]) -> Result<std::process::Output, String> {
        Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(args)
            .output()
            .map_err(|error| format!("git {}: {error}", args.join(" ")))
    }

    fn fetch(&self, refspecs: &[&str]) -> Result<(), String> {
        let mut args = vec!["fetch", "-q", "--filter=blob:none", self.remote.as_str()];
        args.extend_from_slice(refspecs);
        let output = self.git(&args)?;
        if !output.status.success() {
            return Err(format!(
                "cannot fetch {}: {}",
                self.remote,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(())
    }

    /// `Some(answer)`, or `None` when the commit is not in the clone.
    fn is_ancestor(&self, commit: &str) -> Result<Option<bool>, String> {
        let output = self.git(&["merge-base", "--is-ancestor", &self.fix, commit])?;
        Ok(match output.status.code() {
            Some(0) => Some(true),
            Some(1) => Some(false),
            _ => None,
        })
    }
}

/// `fork-pins` (no arguments).
pub(crate) fn run(root: &Path, args: &[String]) -> Outcome {
    if let Some(arg) = args.first() {
        return Err(format!("unexpected argument `{arg}`; usage: fork-pins"));
    }
    let files = tracked_locks(root)?;
    let dir = root.join("target").join("fork-pins").join("sonic-rs.git");
    let mut history = ForkHistory::new(SONIC_FORK, SONIC_FIX, dir.clone());
    let findings = fork_findings(&files, &mut history);
    let _ = std::fs::remove_dir_all(&dir);
    let mut findings = findings?;
    let rows = fork_rows_tracked(root)?;
    findings.extend(super::upstream::upstream_findings(&rows)?);
    println!("fork-pins: {} fork row(s) asked of upstream", rows.len());
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    println!(
        "fork-pins: {} lockfile(s): {}",
        paths.len(),
        paths.join(", ")
    );
    println!(
        "fork-pins: {} sonic-rs commit(s) asked of {SONIC_FORK}",
        history.asked
    );
    Ok(findings)
}

/// Every fork row of every tracked manifest's `[patch.crates-io]` (test fixtures aside).
pub(crate) fn fork_rows_tracked(root: &Path) -> Result<Vec<super::upstream::ForkRow>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z", "--", "Cargo.toml", "*/Cargo.toml"])
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let listing = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut rows = Vec::new();
    for path in listing.split('\0').filter(|path| !path.is_empty()) {
        if is_fixture(path) {
            continue;
        }
        let text =
            std::fs::read_to_string(root.join(path)).map_err(|error| format!("{path}: {error}"))?;
        rows.extend(super::upstream::fork_rows(&text, path));
    }
    Ok(rows)
}
