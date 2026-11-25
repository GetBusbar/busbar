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
        if let (Some(git), Some(rev)) = (git, rev) {
            pins.insert(
                name.to_owned(),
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

/// Whether a fork commit contains a fix (the side effect: reading the fork's history).
pub(crate) trait Ancestry {
    fn contains(&mut self, fix: &str, commit: &str) -> Result<bool, String>;
}

/// The drift findings over the engine's lockfiles; an error when the fork's history cannot be read.
pub(crate) fn fork_findings(
    files: &[LockFile],
    ancestry: &mut dyn Ancestry,
) -> Result<Vec<String>, String> {
    let mut findings = Vec::new();
    let mut ancestry = Memo::new(ancestry);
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
            if !ancestry.contains(SONIC_FIX, commit)? {
                findings.push(format!(
                    "{}: the sonic-rs fork at {commit} lacks {SONIC_FIX} (#451, the iterative skip)",
                    file.path
                ));
            }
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

/// The fork's history in a bare, blob-less clone under `dir`, fetched on first use.
struct GitAncestry {
    dir: PathBuf,
    fetched: bool,
}

impl GitAncestry {
    fn git(&self, args: &[&str]) -> Result<std::process::Output, String> {
        Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(args)
            .output()
            .map_err(|error| format!("git {}: {error}", args.join(" ")))
    }

    fn fetch(&self, refspecs: &[&str]) -> Result<(), String> {
        let mut args = vec!["fetch", "-q", "--filter=blob:none", SONIC_FORK];
        args.extend_from_slice(refspecs);
        let output = self.git(&args)?;
        if !output.status.success() {
            return Err(format!(
                "cannot fetch {SONIC_FORK}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(())
    }

    /// `Some(answer)`, or `None` when the commit is not in the clone.
    fn is_ancestor(&self, fix: &str, commit: &str) -> Result<Option<bool>, String> {
        let output = self.git(&["merge-base", "--is-ancestor", fix, commit])?;
        Ok(match output.status.code() {
            Some(0) => Some(true),
            Some(1) => Some(false),
            _ => None,
        })
    }
}

impl Ancestry for GitAncestry {
    fn contains(&mut self, fix: &str, commit: &str) -> Result<bool, String> {
        if commit == fix {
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
        if let Some(answer) = self.is_ancestor(fix, commit)? {
            return Ok(answer);
        }
        // A commit no branch or tag reaches: fetch it by name and ask again.
        self.fetch(&[commit])?;
        self.is_ancestor(fix, commit)?
            .ok_or_else(|| format!("{SONIC_FORK} has no commit {commit} (or no {fix})"))
    }
}

/// `fork-pins` (no arguments).
pub(crate) fn run(root: &Path, args: &[String]) -> Outcome {
    if let Some(arg) = args.first() {
        return Err(format!("unexpected argument `{arg}`; usage: fork-pins"));
    }
    let files = tracked_locks(root)?;
    let mut ancestry = GitAncestry {
        dir: root.join("target").join("fork-pins").join("sonic-rs.git"),
        fetched: false,
    };
    let findings = fork_findings(&files, &mut ancestry);
    let _ = std::fs::remove_dir_all(&ancestry.dir);
    let findings = findings?;
    let paths: Vec<&str> = files.iter().map(|file| file.path.as_str()).collect();
    println!(
        "fork-pins: {} lockfile(s): {}",
        paths.len(),
        paths.join(", ")
    );
    Ok(findings)
}

/// Remembers each commit's answer: one fetch, one question per commit.
pub(crate) struct Memo<'a> {
    inner: &'a mut dyn Ancestry,
    answers: HashMap<String, bool>,
}

impl<'a> Memo<'a> {
    pub(crate) fn new(inner: &'a mut dyn Ancestry) -> Self {
        Memo {
            inner,
            answers: HashMap::new(),
        }
    }

    pub(crate) fn contains(&mut self, fix: &str, commit: &str) -> Result<bool, String> {
        if let Some(&answer) = self.answers.get(commit) {
            return Ok(answer);
        }
        let answer = self.inner.contains(fix, commit)?;
        self.answers.insert(commit.to_owned(), answer);
        Ok(answer)
    }
}
