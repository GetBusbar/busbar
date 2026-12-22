// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `fleet-compile`: every plugin the engine pins type-checks against THIS engine commit (it replaces
//! busbar-release's plugins-compile.sh fan-out and plugin-checks.sh).
//!
//! The pin list is the engine's own: every git dependency of `dist/default/Cargo.toml` (any
//! dependency table, `[workspace.dependencies]` included) on a `GetBusbar/busbar-*` repository, by
//! `rev`. One repository pinned at two revs is a finding. For each pinned repository, in order:
//!
//! 1. fetch it at the pinned rev (`git fetch --depth 1 <url> <rev>`; the forge credentials and the
//!    public-host -> forge mapping are the job's `GIT_CONFIG_*`, pipeline/defaults.yml);
//! 2. the plugin checks at that commit, unchanged: `plugin-rules`, `plugin-boundary`, `no-host-link`;
//! 3. `cargo check --workspace --all-targets --all-features --keep-going` with every crate of this
//!    engine workspace patched to its directory here, for each spelling of the engine's git URL the
//!    plugin's manifests use (both hosts when they name none); the plugin's lock may move. All
//!    plugins share one target directory (`CARGO_TARGET_DIR`, else `target/fleet-compile`); each
//!    check is cut off after `FLEET_COMPILE_EACH` seconds (900), and one whose lock still takes an
//!    engine crate from elsewhere fails. The full cargo output of each:
//!    `ci-reports/fleet-compile/<repo>.log`; the per-plugin table: `ci-reports/fleet-compile.tsv`.
//!
//! It goes on past a failed plugin; any finding fails the run.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use busbar_contract::json;

use crate::Outcome;

/// The manifest whose git dependencies are the engine's plugin pins.
pub(crate) const PIN_MANIFEST: &str = "dist/default/Cargo.toml";
/// The distribution lockfile that must match [`PIN_MANIFEST`] verbatim.
pub(crate) const PIN_LOCK: &str = "dist/default/Cargo.lock";
/// The plugin checks each pinned repository passes as pinned.
pub(crate) const CHECKS: [&str; 3] = ["plugin-rules", "plugin-boundary", "no-host-link"];
/// The engine's git URL spellings patched when a plugin's manifests name none.
const ENGINE_URLS: [&str; 2] = [
    "https://github.com/GetBusbar/busbar",
    "https://github.com/GetBusbar/busbar",
];
const EACH_DEFAULT: u64 = 900;

/// One pinned plugin repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PluginPin {
    /// The repository name, as its `plugins.yaml` entry's `repo:` states it.
    pub(crate) repo: String,
    /// The URL the engine names it by.
    pub(crate) url: String,
    pub(crate) rev: String,
    /// The engine's dependencies on it (package names).
    pub(crate) crates: Vec<String>,
}

impl PluginPin {
    pub(crate) fn label(&self) -> String {
        format!("{}@{}", self.repo, short(&self.rev))
    }
}

fn short(rev: &str) -> &str {
    rev.get(..12).unwrap_or(rev)
}

fn is_full_sha(rev: &str) -> bool {
    rev.len() == 40
        && rev
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn normalize_git_url(url: &str) -> &str {
    let url = url.trim_end_matches('/');
    url.strip_suffix(".git").unwrap_or(url)
}

/// `busbar-<name>` when `url` is a `GetBusbar/busbar-*` repository (`.git` and a trailing `/` aside).
pub(crate) fn plugin_repo(url: &str) -> Option<&str> {
    let url = url.trim_end_matches('/');
    let url = url.strip_suffix(".git").unwrap_or(url);
    let (owner_path, repo) = url.rsplit_once('/')?;
    let owner = owner_path.rsplit('/').next()?;
    (owner.eq_ignore_ascii_case("GetBusbar") && repo.starts_with("busbar-") && repo.len() > 7)
        .then_some(repo)
}

/// The dependency tables of a manifest: `[dependencies]`, `[dev-dependencies]`,
/// `[build-dependencies]`, their `[target.*]` forms and `[workspace.dependencies]`.
fn dependency_tables(doc: &toml_edit::Table) -> Vec<&dyn toml_edit::TableLike> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut tables = Vec::new();
    for kind in KINDS {
        if let Some(table) = doc.get(kind).and_then(toml_edit::Item::as_table_like) {
            tables.push(table);
        }
    }
    if let Some(targets) = doc.get("target").and_then(toml_edit::Item::as_table_like) {
        for (_, target) in targets.iter() {
            for kind in KINDS {
                if let Some(table) = target.get(kind).and_then(toml_edit::Item::as_table_like) {
                    tables.push(table);
                }
            }
        }
    }
    if let Some(table) = doc
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml_edit::Item::as_table_like)
    {
        tables.push(table);
    }
    tables
}

/// The plugin pins of the engine's distribution manifest, and a finding per repository pinned by
/// branch/tag, at a non-40-char rev, or at more than one rev. A manifest that pins no plugin is
/// refused (the list is never silently empty).
pub(crate) fn plugin_pins(manifest: &str) -> Result<(Vec<PluginPin>, Vec<String>), String> {
    let doc = toml_edit::ImDocument::parse(manifest)
        .map_err(|error| format!("{PIN_MANIFEST}: {error}"))?;
    // repo -> (the URL first seen, rev -> the engine's packages from it)
    let mut by_repo: BTreeMap<String, (String, BTreeMap<String, Vec<String>>)> = BTreeMap::new();
    let mut findings = Vec::new();
    for table in dependency_tables(&doc) {
        for (name, spec) in table.iter() {
            let Some(git) = spec.get("git").and_then(toml_edit::Item::as_str) else {
                continue;
            };
            let Some(repo) = plugin_repo(git) else {
                continue;
            };
            let package = spec
                .get("package")
                .and_then(toml_edit::Item::as_str)
                .unwrap_or(name);
            let mut has_ref_violation = false;
            if let Some(branch) = spec.get("branch").and_then(toml_edit::Item::as_str) {
                findings.push(format!(
                    "dist-pins: {PIN_MANIFEST} pins {package} ({repo}) by branch `{branch}`: pin a 40-char commit rev instead"
                ));
                has_ref_violation = true;
            }
            if let Some(tag) = spec.get("tag").and_then(toml_edit::Item::as_str) {
                findings.push(format!(
                    "dist-pins: {PIN_MANIFEST} pins {package} ({repo}) by tag `{tag}`: pin a 40-char commit rev instead"
                ));
                has_ref_violation = true;
            }
            let Some(rev) = spec.get("rev").and_then(toml_edit::Item::as_str) else {
                if !has_ref_violation {
                    findings.push(format!(
                        "dist-pins: {PIN_MANIFEST} pins {package} ({repo}) without a `rev`: pin a 40-char commit rev"
                    ));
                }
                continue;
            };
            if !is_full_sha(rev) {
                findings.push(format!(
                    "dist-pins: {PIN_MANIFEST} pins {package} ({repo}) at non-40-hex rev `{rev}`"
                ));
            }
            let crates = by_repo
                .entry(repo.to_owned())
                .or_insert_with(|| (git.to_owned(), BTreeMap::new()))
                .1
                .entry(rev.to_owned())
                .or_default();
            if !crates.iter().any(|known| known == package) {
                crates.push(package.to_owned());
            }
        }
    }
    if by_repo.is_empty() && findings.is_empty() {
        return Err(format!(
            "{PIN_MANIFEST} pins no GetBusbar/busbar-* plugin repository by rev"
        ));
    }
    let mut pins = Vec::new();
    for (repo, (url, revs)) in by_repo {
        if revs.len() > 1 {
            let each: Vec<String> = revs
                .iter()
                .map(|(rev, crates)| format!("{rev} ({})", crates.join(", ")))
                .collect();
            findings.push(format!(
                "fleet-compile: {PIN_MANIFEST} pins {repo} at {} revs: {}: one repository, one rev",
                revs.len(),
                each.join(", ")
            ));
        }
        for (rev, crates) in revs {
            pins.push(PluginPin {
                repo: repo.clone(),
                url: url.clone(),
                rev,
                crates,
            });
        }
    }
    Ok((pins, findings))
}

/// Offline guard holding [`PIN_MANIFEST`] and [`PIN_LOCK`] in lockstep for every first-party
/// `GetBusbar/busbar-*` plugin: no `branch =` / `tag =` / short rev in the manifest, no `?branch=`
/// or `?tag=` in the lockfile, every locked plugin matches the manifest's exact URL and 40-char
/// `rev`, and every pinned repository appears in the lockfile.
pub(crate) fn dist_lock_pin_findings(manifest: &str, lock: &str) -> Result<Vec<String>, String> {
    let (pins, mut findings) = plugin_pins(manifest)?;
    let packages = super::forks::lock_sources(lock, PIN_LOCK)?;
    let mut expected: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    for pin in &pins {
        expected
            .entry(pin.repo.clone())
            .or_insert_with(|| (normalize_git_url(&pin.url).to_owned(), BTreeSet::new()))
            .1
            .insert(pin.rev.clone());
    }
    let mut locked_repos: BTreeSet<String> = BTreeSet::new();
    for (name, source) in &packages {
        let Some(rest) = source.strip_prefix("git+") else {
            continue;
        };
        let (url_and_query, commit) = rest.split_once('#').unwrap_or((rest, ""));
        let (raw_url, query) = match url_and_query.split_once('?') {
            Some((url, query)) => (url, Some(query)),
            None => (url_and_query, None),
        };
        let Some(repo) = plugin_repo(raw_url) else {
            continue;
        };
        locked_repos.insert(repo.to_owned());
        let Some((want_url, want_revs)) = expected.get(repo) else {
            findings.push(format!(
                "dist-pins: {PIN_LOCK} resolves `{name}` from unpinned plugin repo {repo} (`{source}`)"
            ));
            continue;
        };
        if normalize_git_url(raw_url) != want_url.as_str() {
            findings.push(format!(
                "dist-pins: {PIN_LOCK} resolves `{name}` from `{raw_url}`, but {PIN_MANIFEST} pins `{want_url}`"
            ));
        }
        let rev_query = query.and_then(|q| q.strip_prefix("rev="));
        match rev_query {
            Some(qrev) if is_full_sha(qrev) && qrev == commit => {
                if !want_revs.contains(commit) {
                    findings.push(format!(
                        "dist-pins: {PIN_LOCK} resolves `{name}` ({repo}) at `{commit}`, but {PIN_MANIFEST} pins {want_revs:?} (manifest/lock drift)"
                    ));
                }
            }
            _ => {
                findings.push(format!(
                    "dist-pins: {PIN_LOCK} resolves `{name}` ({repo}) from `{source}`, not an exact 40-hex `?rev=<sha>#<sha>` pin"
                ));
            }
        }
    }
    for (repo, (_, want_revs)) in &expected {
        if !locked_repos.contains(repo) {
            findings.push(format!(
                "dist-pins: {PIN_MANIFEST} pins {repo} at {want_revs:?}, but {PIN_LOCK} resolves no package from {repo}"
            ));
        }
    }
    Ok(findings)
}

/// `dist-pins` (offline): holds `dist/default/Cargo.toml` and `dist/default/Cargo.lock` to exact
/// 40-char commit pins with zero branch/tag pins or manifest/lock drift.
pub(crate) fn dist_pins(root: &Path) -> Outcome {
    let manifest = std::fs::read_to_string(root.join(PIN_MANIFEST))
        .map_err(|error| format!("{PIN_MANIFEST}: {error}"))?;
    let lock = std::fs::read_to_string(root.join(PIN_LOCK))
        .map_err(|error| format!("{PIN_LOCK}: {error}"))?;
    dist_lock_pin_findings(&manifest, &lock)
}

/// The engine URL spellings a plugin's manifests use: `https://<host>/GetBusbar/busbar`, `<host>` either host of
/// [`ENGINE_URLS`] (any case), closed by a quote, `.git` and a trailing `/` dropped; both hosts when none is named.
pub(crate) fn engine_urls<'t>(manifests: impl Iterator<Item = &'t str>) -> BTreeSet<String> {
    let mut urls = BTreeSet::new();
    for text in manifests {
        let lower = text.to_ascii_lowercase();
        for prefix in [
            "https://github.com/getbusbar/busbar",
            "https://github.com/getbusbar/busbar",
        ] {
            for (at, _) in lower.match_indices(prefix) {
                let mut end = at + prefix.len();
                if lower[end..].starts_with(".git") {
                    end += 4;
                }
                if lower[end..].starts_with('/') {
                    end += 1;
                }
                if !lower[end..].starts_with('"') && !lower[end..].starts_with('\'') {
                    continue;
                }
                let url = text[at..end].trim_end_matches('/');
                let url = url.strip_suffix(".git").unwrap_or(url);
                urls.insert(url.to_owned());
            }
        }
    }
    if urls.is_empty() {
        urls.extend(ENGINE_URLS.iter().map(|url| (*url).to_owned()));
    }
    urls
}

/// A TOML basic string.
fn toml_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The `--config` file patching every engine crate to its directory, once per URL spelling.
pub(crate) fn render_patch(urls: &BTreeSet<String>, crates: &[(String, PathBuf)]) -> String {
    let mut out = String::new();
    for url in urls {
        out.push_str(&format!("[patch.{}]\n", toml_string(url)));
        for (name, dir) in crates {
            out.push_str(&format!(
                "{} = {{ path = {} }}\n",
                toml_string(name),
                toml_string(&dir.to_string_lossy())
            ));
        }
        out.push('\n');
    }
    out
}

/// The first compiler error of a cargo log (`error[E0308]: ...`, `file: error: ...`), ANSI colour
/// stripped, the `could not compile` summary skipped; else the log's last line. At most 300 chars.
pub(crate) fn first_error(log: &str) -> String {
    let clean = strip_ansi(log);
    let is_error = |line: &str| {
        if line.starts_with("error: could not compile") {
            return false;
        }
        let mut starts = std::iter::once(0).chain(line.match_indices(": ").map(|(at, _)| at + 2));
        starts.any(|at| {
            let Some(rest) = line[at..].strip_prefix("error") else {
                return false;
            };
            let rest = match rest.strip_prefix("[E") {
                Some(code) => {
                    let digits = code.bytes().take_while(u8::is_ascii_digit).count();
                    if digits == 0 {
                        return false;
                    }
                    match code[digits..].strip_prefix(']') {
                        Some(rest) => rest,
                        None => return false,
                    }
                }
                None => rest,
            };
            rest.starts_with(": ")
        })
    };
    let line = clean
        .lines()
        .find(|line| is_error(line))
        .or_else(|| clean.lines().rev().find(|line| !line.trim().is_empty()))
        .unwrap_or("no output");
    let line: String = line
        .chars()
        .map(|c| if matches!(c, '\t' | '\r') { ' ' } else { c })
        .take(300)
        .collect();
    line.trim().to_owned()
}

fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// How a plugin's type-check ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Compiled {
    Clean,
    /// It does not type-check: the first error.
    Failed(String),
}

/// The side effects of the fan-out, so its decision is tested without a network or a compiler.
pub(crate) trait Fleet {
    /// Checks the repository out at the pin; its directory.
    fn checkout(&mut self, pin: &PluginPin) -> Result<PathBuf, String>;
    /// One of `CHECKS` over the checkout.
    fn check(&mut self, check: &str, dir: &Path) -> Outcome;
    /// `cargo check` of the checkout against this engine.
    fn compile(&mut self, pin: &PluginPin, dir: &Path) -> Result<Compiled, String>;
    /// Drops the checkout.
    fn done(&mut self, dir: &Path);
}

/// One plugin's row: `(repo, rev, OK|FAIL, first problem or -)`.
pub(crate) type Row = (String, String, &'static str, String);

/// Runs every pin through the checks and the type-check; the findings and one row per plugin.
pub(crate) fn run_fleet(pins: &[PluginPin], fleet: &mut dyn Fleet) -> (Vec<String>, Vec<Row>) {
    let (mut findings, mut rows) = (Vec::new(), Vec::new());
    for pin in pins {
        let label = pin.label();
        let mut problems = Vec::new();
        match fleet.checkout(pin) {
            Err(error) => problems.push(format!(
                "checkout of {} at {} failed: {error}",
                pin.url, pin.rev
            )),
            Ok(dir) => {
                for check in CHECKS {
                    match fleet.check(check, &dir) {
                        Ok(hits) => {
                            problems.extend(hits.into_iter().map(|hit| format!("{check}: {hit}")))
                        }
                        Err(error) => problems.push(format!("{check} could not run: {error}")),
                    }
                }
                match fleet.compile(pin, &dir) {
                    Ok(Compiled::Clean) => {}
                    Ok(Compiled::Failed(first)) => {
                        problems.push(format!("does not type-check against this engine: {first}"))
                    }
                    Err(error) => problems.push(format!("cargo check could not run: {error}")),
                }
                fleet.done(&dir);
            }
        }
        let result = if problems.is_empty() { "OK" } else { "FAIL" };
        println!(
            "fleet-compile: {label} {result} (the engine links {})",
            pin.crates.join(", ")
        );
        let first = problems.first().map_or_else(
            || "-".to_owned(),
            |problem| problem.replace(['\t', '\n', '\r'], " "),
        );
        rows.push((pin.repo.clone(), pin.rev.clone(), result, first));
        findings.extend(
            problems
                .into_iter()
                .map(|problem| format!("fleet-compile: {label}: {problem}")),
        );
    }
    (findings, rows)
}

// ---- side effects --------------------------------------------------------------------------------

fn run_git(args: &[&str], dir: &Path) -> Result<(), String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Every `Cargo.toml` under `dir` outside `target/` and `.git/`.
fn manifests_under(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("{}: {error}", dir.display()))?
            .path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "target" && name != ".git" {
                manifests_under(&path, out)?;
            }
        } else if name == "Cargo.toml" {
            out.push(path);
        }
    }
    Ok(())
}

/// The engine workspace's crates: `(package name, directory)`, from `cargo metadata --no-deps`.
fn engine_crates(root: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let metadata = crate::host_link::run_cargo(
        root,
        &["metadata", "--no-deps", "--format-version", "1", "--locked"],
    )?;
    let metadata: json::Value = json::parse_value(metadata.as_bytes())
        .map_err(|error| format!("cargo metadata: {error}"))?;
    let mut crates = Vec::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let (Some(name), Some(manifest)) =
            (package["name"].as_str(), package["manifest_path"].as_str())
        else {
            continue;
        };
        if let Some(dir) = Path::new(manifest).parent() {
            crates.push((name.to_owned(), dir.to_path_buf()));
        }
    }
    crates.sort();
    if crates.is_empty() {
        return Err("cargo metadata named no engine crate".to_owned());
    }
    Ok(crates)
}

/// The first engine crate the checked lock still takes from a source: cargo only warns about a patch it
/// does not use, and the plugin then type-checked against some other engine.
pub(crate) fn unpatched(
    lock: &str,
    what: &str,
    crates: &[(String, PathBuf)],
) -> Result<Option<String>, String> {
    Ok(super::forks::lock_sources(lock, what)?
        .into_iter()
        .find(|(name, _)| crates.iter().any(|(known, _)| known == name))
        .map(|(name, source)| {
            format!("{name} resolved from {source}, not this engine: the [patch] was not used")
        }))
}

/// Runs `command` for at most `limit`; `None` when it was cut off. It leads its own process group, so
/// the cut takes its children too (a rustc left running would hold the shared target directory).
pub(crate) fn run_bounded(
    command: &mut Command,
    limit: Duration,
) -> Result<Option<ExitStatus>, String> {
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(command, 0);
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Ok(None) if Instant::now() >= deadline => {
                #[cfg(unix)]
                let _ = Command::new("kill")
                    .args(["-KILL", "--"])
                    .arg(format!("-{}", child.id()))
                    .status();
                let _ = child.kill();
                let _ = child.wait();
                return Ok(None);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(500)),
            Err(error) => return Err(error.to_string()),
        }
    }
}

/// A new directory under `base` that only this user may enter. One that already exists is never
/// adopted: a `.cargo/config.toml` planted in it would run code in the job.
pub(crate) fn fresh_work_dir(base: &Path) -> Result<PathBuf, String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    for n in 0..100 {
        let dir = base.join(format!("busbar-fleet-compile-{}-{n}", std::process::id()));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("{}: {error}", dir.display())),
        }
    }
    Err(format!(
        "{}: no free busbar-fleet-compile-* name",
        base.display()
    ))
}

/// The real fan-out: git, the plugin checks, cargo.
struct Forge<'r> {
    root: &'r Path,
    work: PathBuf,
    reports: PathBuf,
    target_dir: PathBuf,
    each: Duration,
    crates: Option<Vec<(String, PathBuf)>>,
}

impl Forge<'_> {
    fn crates(&mut self) -> Result<&[(String, PathBuf)], String> {
        if self.crates.is_none() {
            self.crates = Some(engine_crates(self.root)?);
        }
        Ok(self.crates.as_deref().unwrap_or_default())
    }
}

impl Fleet for Forge<'_> {
    fn checkout(&mut self, pin: &PluginPin) -> Result<PathBuf, String> {
        let dir = self.work.join("src").join(&pin.repo);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        run_git(&["init", "-q"], &dir)?;
        run_git(
            &[
                "fetch",
                "-q",
                "--depth",
                "1",
                "--no-tags",
                pin.url.as_str(),
                pin.rev.as_str(),
            ],
            &dir,
        )?;
        run_git(
            &[
                "-c",
                "advice.detachedHead=false",
                "checkout",
                "-q",
                "--detach",
                "FETCH_HEAD",
            ],
            &dir,
        )?;
        Ok(dir)
    }

    fn check(&mut self, check: &str, dir: &Path) -> Outcome {
        let args = [dir.to_string_lossy().into_owned()];
        match check {
            "plugin-rules" => crate::plugin_rules::plugin_rules(&args),
            "plugin-boundary" => crate::boundary::plugin_boundary(self.root, &args),
            "no-host-link" => crate::host_link::no_host_link(&args),
            other => Err(format!("unknown plugin check `{other}`")),
        }
    }

    fn compile(&mut self, pin: &PluginPin, dir: &Path) -> Result<Compiled, String> {
        let mut paths = Vec::new();
        manifests_under(dir, &mut paths)?;
        let mut texts = Vec::new();
        for path in &paths {
            texts.push(
                std::fs::read_to_string(path)
                    .map_err(|error| format!("{}: {error}", path.display()))?,
            );
        }
        let urls = engine_urls(texts.iter().map(String::as_str));
        let patch = render_patch(&urls, self.crates()?);
        let patch_file = self.work.join(format!("{}.patch.toml", pin.repo));
        std::fs::write(&patch_file, patch)
            .map_err(|error| format!("{}: {error}", patch_file.display()))?;
        let log_path = self.reports.join(format!("{}.log", pin.repo));
        let log =
            File::create(&log_path).map_err(|error| format!("{}: {error}", log_path.display()))?;
        let log_err = log
            .try_clone()
            .map_err(|error| format!("{}: {error}", log_path.display()))?;
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        println!(
            "fleet-compile: {}: cargo check --workspace --all-targets --all-features --keep-going --config {} (output: {})",
            pin.label(),
            patch_file.display(),
            log_path.display()
        );
        let mut command = Command::new(cargo);
        command
            .current_dir(dir)
            .args([
                "check",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--keep-going",
                "--message-format=short",
                "--config",
            ])
            .arg(&patch_file)
            .env("CARGO_TARGET_DIR", &self.target_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        let ended = run_bounded(&mut command, self.each)
            .map_err(|error| format!("cargo check: {error}"))?;
        let Some(status) = ended else {
            let text = std::fs::read_to_string(&log_path).unwrap_or_default();
            return Ok(Compiled::Failed(format!(
                "timed out after {} s; last: {}",
                self.each.as_secs(),
                first_error(&text)
            )));
        };
        if status.success() {
            let lock_path = dir.join("Cargo.lock");
            let what = lock_path.display().to_string();
            let lock =
                std::fs::read_to_string(&lock_path).map_err(|error| format!("{what}: {error}"))?;
            return Ok(
                unpatched(&lock, &what, self.crates()?)?.map_or(Compiled::Clean, Compiled::Failed)
            );
        }
        let text = std::fs::read_to_string(&log_path)
            .map_err(|error| format!("{}: {error}", log_path.display()))?;
        Ok(Compiled::Failed(format!(
            "{status}: {}",
            first_error(&text)
        )))
    }

    fn done(&mut self, dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// `fleet-compile` (no arguments).
pub(crate) fn run(root: &Path, args: &[String]) -> Outcome {
    if let Some(arg) = args.first() {
        return Err(format!("unexpected argument `{arg}`; usage: fleet-compile"));
    }
    let manifest = std::fs::read_to_string(root.join(PIN_MANIFEST))
        .map_err(|error| format!("{PIN_MANIFEST}: {error}"))?;
    let lock = std::fs::read_to_string(root.join(PIN_LOCK))
        .map_err(|error| format!("{PIN_LOCK}: {error}"))?;
    let (pins, _) = plugin_pins(&manifest)?;
    let mut findings = dist_lock_pin_findings(&manifest, &lock)?;
    println!(
        "fleet-compile: {} plugin repositories pinned by {PIN_MANIFEST}",
        pins.len()
    );
    let each = match std::env::var("FLEET_COMPILE_EACH") {
        Ok(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("FLEET_COMPILE_EACH={value} is not a number of seconds"))?,
        Err(_) => EACH_DEFAULT,
    };
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|dir| !dir.is_empty())
        .map_or_else(
            || root.join("target").join("fleet-compile").join("target"),
            |dir| root.join(dir),
        );
    let reports = root.join("ci-reports").join("fleet-compile");
    std::fs::create_dir_all(&reports).map_err(|error| format!("{}: {error}", reports.display()))?;
    // Outside the engine's tree: cargo would take a checkout beneath it for a member of the engine workspace.
    let work = fresh_work_dir(&std::env::temp_dir())?;
    let mut forge = Forge {
        root,
        work: work.clone(),
        reports,
        target_dir,
        each: Duration::from_secs(each),
        crates: None,
    };
    let (fleet_findings, rows) = run_fleet(&pins, &mut forge);
    findings.extend(fleet_findings);
    let mut table = String::from("plugin\trev\tresult\tfirst problem\n");
    for (repo, rev, result, first) in &rows {
        table.push_str(&format!("{repo}\t{rev}\t{result}\t{first}\n"));
    }
    let table_path = root.join("ci-reports").join("fleet-compile.tsv");
    std::fs::write(&table_path, table)
        .map_err(|error| format!("{}: {error}", table_path.display()))?;
    let failed = rows.iter().filter(|row| row.2 != "OK").count();
    println!(
        "fleet-compile: {} plugins: {} OK, {failed} FAIL (table: {})",
        rows.len(),
        rows.len() - failed,
        table_path.display()
    );
    let _ = std::fs::remove_dir_all(&work);
    Ok(findings)
}
