// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Change-based selection (CI speed mechanism 10, STEP0-DESIGN section 4.4): which units a change
//! reaches, and which repository paths each gate job reads.
//!
//! A unit is a root workspace member (named by its package), or one of [`EXTRA_WORKSPACES`] as a
//! whole (named by its directory), or a crate one of them reaches by a `path` dependency or a
//! `[patch]` row (named by its package). These are the units engine `lint` deals to its shards.
//!
//! The graph comes from `cargo metadata --no-deps` (every dependency kind: normal, build and dev,
//! since tests are what CI runs), the `[patch]` tables (a patched crate is a dependency of every
//! unit of the workspace that patches it), and a scan of each unit's tracked Rust sources:
//! - compile reads outside the unit: `include_str!`/`include_bytes!`/`include!` of a literal or of
//!   `concat!(env!("CARGO_MANIFEST_DIR"), ...)`, and `#[path = ...]`. Any other include form (not
//!   `OUT_DIR`), or a build script that walks out of its package, leaves the unit compile-unbounded;
//! - run-time reads outside the unit: a string literal holding `..`, or `parent()`/`ancestors()` in
//!   a file that names `CARGO_MANIFEST_DIR` or `current_dir`, leaves the unit run-unbounded.
//!
//! A unit declares what it reads to bound itself: `[package.metadata.busbar.select] reads = [...]`
//! (run time) and `build-reads = [...]` (its build script), repository-relative paths.
//! `inputs --dep-info <target-dir>` checks the index against rustc's own dep-info (`deps/*.d`) and
//! the build scripts' `rerun-if-changed` lines after a build: a compiled file the index does not
//! list is a finding.
//!
//! Fail-safe everywhere: a global path ([`GLOBAL`]) or a graph that cannot be read selects every
//! unit; an unbounded unit is selected by any change and its jobs read the whole tree (`.`).
//!
//! - `affected --base <rev> [--head <rev>] [--mode compile|run]`: prints `*` (everything), or the
//!   affected units one per line: the changed units and every unit that depends on one.
//! - `inputs [--write] [--dep-info <target-dir>]`: the per-job input paths of [`JOBS`] as
//!   [`INPUTS`] (`job<TAB>path`, `.` for the whole tree), checked against the committed file
//!   (`--write` rewrites it). ci-dispatch keys a job's result on those paths' content (owner #24,
//!   the `DISPATCH_INPUTS` contract).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

use crate::Outcome;

/// Paths every unit's build reads: a change to one selects everything.
pub(crate) const GLOBAL: [&str; 11] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "rust-toolchain",
    ".cargo",
    ".config",
    "clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "deny.toml",
    "clippy-crate-wide",
];

/// The workspaces beside the root one that the engine's CI builds, each one unit.
pub(crate) const EXTRA_WORKSPACES: [&str; 2] = ["dist/default", "tools/system-hammer"];

/// The gate jobs and their roots: `job<TAB>compile|run<TAB>roots<TAB>extra paths`.
pub(crate) const JOBS: &str = "ci/inputs-jobs.tsv";
/// The generated per-job inputs: `job<TAB>path`.
pub(crate) const INPUTS: &str = "ci/inputs.tsv";

/// What a job does with its units: compiles them, or also runs their tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Compile,
    Run,
}

impl Mode {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        match text {
            "compile" => Ok(Self::Compile),
            "run" => Ok(Self::Run),
            other => Err(format!("mode `{other}` is not compile or run")),
        }
    }
}

/// One unit of the graph.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Unit {
    /// Repository-relative directory, `/`-separated, no trailing slash.
    pub(crate) dir: String,
    /// Unit keys this unit depends on (every kind).
    pub(crate) deps: BTreeSet<String>,
    /// Paths outside `dir` its compile reads.
    pub(crate) compile_reads: BTreeSet<String>,
    /// Paths outside `dir` its tests read at run time (declared).
    pub(crate) run_reads: BTreeSet<String>,
    /// Why its compile reads cannot be bounded, if they cannot.
    pub(crate) compile_unbounded: Option<String>,
    /// Why its run-time reads cannot be bounded, if they cannot.
    pub(crate) run_unbounded: Option<String>,
}

impl Unit {
    fn unbounded(&self, mode: Mode) -> Option<&str> {
        match mode {
            Mode::Compile => self.compile_unbounded.as_deref(),
            Mode::Run => self
                .compile_unbounded
                .as_deref()
                .or(self.run_unbounded.as_deref()),
        }
    }

    fn reads(&self, mode: Mode) -> impl Iterator<Item = &String> {
        let run = match mode {
            Mode::Compile => None,
            Mode::Run => Some(self.run_reads.iter()),
        };
        self.compile_reads.iter().chain(run.into_iter().flatten())
    }
}

/// The selection a change makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Selection {
    /// Every unit, and why.
    All(String),
    /// Exactly these units.
    Units(BTreeSet<String>),
}

/// The unit graph.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Graph {
    pub(crate) units: BTreeMap<String, Unit>,
    /// Crate and target names (`-` as `_`) to the units and package directories that have one,
    /// for dep-info (`busbar` names a target of two packages).
    pub(crate) crates: BTreeMap<String, BTreeSet<(String, String)>>,
}

/// `entry` is `path` or one of its parent directories (`.` covers everything).
pub(crate) fn covers(entry: &str, path: &str) -> bool {
    entry == "."
        || path == entry
        || path
            .strip_prefix(entry)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl Graph {
    /// The unit whose directory is the longest one holding `path`.
    pub(crate) fn owner(&self, path: &str) -> Option<&str> {
        self.units
            .iter()
            .filter(|(_, unit)| covers(&unit.dir, path))
            .max_by_key(|(_, unit)| unit.dir.len())
            .map(|(key, _)| key.as_str())
    }

    /// The units a change to `changed` (repository-relative paths) reaches in `mode`.
    pub(crate) fn affected(&self, changed: &[String], mode: Mode) -> Selection {
        let mut hit = BTreeSet::new();
        for path in changed {
            if let Some(global) = GLOBAL.iter().find(|global| covers(global, path)) {
                return Selection::All(format!("{path} is a global input ({global})"));
            }
            if let Some(owner) = self.owner(path) {
                hit.insert(owner.to_owned());
            }
            for (key, unit) in &self.units {
                if unit.reads(mode).any(|read| covers(read, path)) {
                    hit.insert(key.clone());
                }
            }
        }
        if !changed.is_empty() {
            for (key, unit) in &self.units {
                if unit.unbounded(mode).is_some() {
                    hit.insert(key.clone());
                }
            }
        }
        Selection::Units(self.dependents(hit))
    }

    /// `seeds` and every unit that depends on one of them, directly or not.
    pub(crate) fn dependents(&self, seeds: BTreeSet<String>) -> BTreeSet<String> {
        let mut out = seeds;
        loop {
            let more: Vec<String> = self
                .units
                .iter()
                .filter(|(key, unit)| {
                    !out.contains(*key) && unit.deps.iter().any(|d| out.contains(d))
                })
                .map(|(key, _)| key.clone())
                .collect();
            if more.is_empty() {
                return out;
            }
            out.extend(more);
        }
    }

    /// `roots` and every unit they depend on, directly or not.
    pub(crate) fn closure(&self, roots: &BTreeSet<String>) -> Result<BTreeSet<String>, String> {
        let mut out = BTreeSet::new();
        let mut queue: VecDeque<String> = roots.iter().cloned().collect();
        while let Some(key) = queue.pop_front() {
            let unit = self
                .units
                .get(&key)
                .ok_or_else(|| format!("`{key}` is not a unit of the graph"))?;
            if out.insert(key.clone()) {
                queue.extend(unit.deps.iter().cloned());
            }
        }
        Ok(out)
    }

    /// The paths a job over `roots` in `mode` reads, `extra` included, minimised against `tracked`
    /// (a directory every tracked file of which is listed is listed instead): `["."]` when a unit of
    /// its closure is unbounded.
    pub(crate) fn job_inputs(
        &self,
        roots: &BTreeSet<String>,
        mode: Mode,
        extra: &[String],
        tracked: &[String],
    ) -> Result<Vec<String>, String> {
        let closure = self.closure(roots)?;
        let mut paths: BTreeSet<String> = BTreeSet::new();
        for key in &closure {
            let unit = &self.units[key];
            if unit.unbounded(mode).is_some() {
                return Ok(vec![".".to_owned()]);
            }
            paths.insert(unit.dir.clone());
            paths.extend(unit.reads(mode).cloned());
        }
        paths.extend(GLOBAL.iter().map(|g| (*g).to_owned()));
        paths.extend(extra.iter().cloned());
        if paths.contains(".") {
            return Ok(vec![".".to_owned()]);
        }
        Ok(minimise(paths, tracked))
    }
}

/// Drops every path a listed parent covers, then lists a directory below the top level instead of
/// its children when every tracked file under it is covered. Paths no tracked file is under drop.
pub(crate) fn minimise(paths: BTreeSet<String>, tracked: &[String]) -> Vec<String> {
    let present: BTreeSet<String> = paths
        .into_iter()
        .filter(|p| tracked.iter().any(|t| covers(p, t)))
        .collect();
    let mut set = present;
    loop {
        // Directories (below the top level) whose every tracked file is covered by the set.
        let mut parents: BTreeSet<String> = BTreeSet::new();
        for path in &set {
            if let Some((parent, _)) = path.rsplit_once('/') {
                parents.insert(parent.to_owned());
            }
        }
        let full: Vec<String> = parents
            .into_iter()
            .filter(|parent| !set.contains(parent))
            .filter(|parent| {
                tracked
                    .iter()
                    .filter(|t| covers(parent, t))
                    .all(|t| set.iter().any(|p| covers(p, t)))
            })
            .collect();
        if full.is_empty() {
            break;
        }
        set.extend(full);
    }
    let all: Vec<String> = set.iter().cloned().collect();
    all.iter()
        .filter(|p| !all.iter().any(|q| q != *p && covers(q, p)))
        .cloned()
        .collect()
}

// ---- the graph from cargo metadata -----------------------------------------------------------

/// One package of a `cargo metadata --no-deps` document, its paths repository-relative.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Package {
    pub(crate) name: String,
    pub(crate) dir: String,
    /// Directories of its path dependencies inside the repository.
    pub(crate) path_deps: BTreeSet<String>,
    /// `[package.metadata.busbar.select] reads`, if declared.
    pub(crate) reads: Option<Vec<String>>,
    /// `[package.metadata.busbar.select] build-reads`, if declared.
    pub(crate) build_reads: Option<Vec<String>>,
    /// Its target names, `-` as `_` (dep-info file stems).
    pub(crate) targets: Vec<String>,
    /// Its build scripts (`custom-build` targets), repository-relative.
    pub(crate) build_scripts: Vec<String>,
    /// Its target sources outside its directory (`build = "../.."`, `[[bin]] path = "../.."`).
    pub(crate) outside: Vec<String>,
}

/// The packages of a `cargo metadata --no-deps --format-version 1` document. `rel` maps an
/// absolute path to a repository-relative one (`None`: outside the repository).
pub(crate) fn packages(
    text: &str,
    rel: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<Package>, String> {
    let doc = json::parse_value(text).map_err(|error| format!("cargo metadata: {error}"))?;
    let list = doc["packages"]
        .as_array()
        .ok_or_else(|| "cargo metadata has no packages".to_owned())?;
    let strings = |value: &json::Value| -> Option<Vec<String>> {
        value.as_array().map(|items| {
            items
                .into_iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
    };
    let mut out = Vec::new();
    for package in list {
        let name = package["name"]
            .as_str()
            .ok_or_else(|| "a package has no name".to_owned())?
            .to_owned();
        let manifest = package["manifest_path"]
            .as_str()
            .ok_or_else(|| format!("{name} has no manifest_path"))?;
        let Some(manifest) = rel(manifest) else {
            continue;
        };
        let dir = manifest
            .rsplit_once('/')
            .map_or_else(String::new, |(dir, _)| dir.to_owned());
        let mut path_deps = BTreeSet::new();
        if let Some(deps) = package["dependencies"].as_array() {
            for dep in deps {
                if let Some(dir) = dep["path"].as_str().and_then(rel) {
                    path_deps.insert(dir);
                }
            }
        }
        let select = &package["metadata"]["busbar"]["select"];
        let mut targets = Vec::new();
        let mut build_scripts = Vec::new();
        let mut outside = Vec::new();
        if let Some(list) = package["targets"].as_array() {
            for target in list {
                if let Some(name) = target["name"].as_str() {
                    targets.push(name.replace('-', "_"));
                }
                let Some(src) = target["src_path"].as_str().and_then(rel) else {
                    continue;
                };
                let build = target["kind"].as_array().is_some_and(|kinds| {
                    kinds
                        .into_iter()
                        .any(|kind| kind.as_str() == Some("custom-build"))
                });
                if build {
                    build_scripts.push(src.clone());
                }
                if !dir.is_empty() && !covers(&dir, &src) {
                    outside.push(src);
                }
            }
        }
        targets.push(name.replace('-', "_"));
        targets.sort();
        targets.dedup();
        out.push(Package {
            dir,
            path_deps,
            reads: strings(&select["reads"]),
            build_reads: strings(&select["build-reads"]),
            targets,
            build_scripts,
            outside,
            name,
        });
    }
    Ok(out)
}

/// The directories of the `path` rows of a manifest's `[patch.*]` tables, relative to it.
pub(crate) fn patch_paths(manifest: &str) -> Result<Vec<String>, String> {
    let doc = toml_edit::ImDocument::parse(manifest).map_err(|error| error.to_string())?;
    let mut out = Vec::new();
    if let Some(patch) = doc.get("patch").and_then(toml_edit::Item::as_table_like) {
        for (_, source) in patch.iter() {
            let Some(source) = source.as_table_like() else {
                continue;
            };
            for (_, row) in source.iter() {
                if let Some(path) = row
                    .as_table_like()
                    .and_then(|row| row.get("path"))
                    .and_then(toml_edit::Item::as_str)
                {
                    out.push(path.to_owned());
                }
            }
        }
    }
    Ok(out)
}

/// `dir/..`-free join of a repository-relative directory and a relative path; `None` when it
/// leaves the repository.
pub(crate) fn join(dir: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// Builds the graph of the repository at `root` (cargo metadata, the patch tables, the scan).
pub(crate) fn load(root: &Path) -> Result<Graph, String> {
    let canonical = root
        .canonicalize()
        .map_err(|error| format!("{}: {error}", root.display()))?;
    let rel = |abs: &str| -> Option<String> {
        let path = Path::new(abs);
        let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let stripped = path.strip_prefix(&canonical).ok()?;
        Some(stripped.to_string_lossy().replace('\\', "/"))
    };
    let tracked = tracked_files(root)?;
    let mut graph = Graph::default();
    // unit key per package directory, and each unit's package directories with their declarations
    let mut dir_unit: BTreeMap<String, String> = BTreeMap::new();
    let mut members: BTreeMap<String, Vec<Package>> = BTreeMap::new();
    let mut patches: Vec<(Vec<String>, String)> = Vec::new();
    let mut queue: VecDeque<(String, Option<String>)> = VecDeque::new();
    queue.push_back((String::new(), None));
    for extra in EXTRA_WORKSPACES {
        if root.join(extra).join("Cargo.toml").is_file() {
            queue.push_back((extra.to_owned(), Some(extra.to_owned())));
        }
    }
    let mut seen = BTreeSet::new();
    while let Some((dir, collapse)) = queue.pop_front() {
        if dir_unit.contains_key(&dir) || !seen.insert(dir.clone()) {
            continue;
        }
        let manifest = if dir.is_empty() {
            root.join("Cargo.toml")
        } else {
            root.join(&dir).join("Cargo.toml")
        };
        let output = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()))
            .args([
                "metadata",
                "--no-deps",
                "--format-version",
                "1",
                "--offline",
                "--manifest-path",
            ])
            .arg(&manifest)
            .current_dir(root)
            .output()
            .map_err(|error| format!("cargo metadata {}: {error}", manifest.display()))?;
        if !output.status.success() {
            return Err(format!(
                "cargo metadata {}: {}",
                manifest.display(),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let found = packages(&String::from_utf8_lossy(&output.stdout), &rel)?;
        let text = std::fs::read_to_string(&manifest)
            .map_err(|error| format!("{}: {error}", manifest.display()))?;
        let mut keys = Vec::new();
        for package in found {
            let key = collapse.clone().unwrap_or_else(|| package.name.clone());
            dir_unit.insert(package.dir.clone(), key.clone());
            for dep in &package.path_deps {
                if !dir_unit.contains_key(dep) {
                    queue.push_back((dep.clone(), None));
                }
            }
            keys.push(key.clone());
            members.entry(key).or_default().push(package);
        }
        keys.sort();
        keys.dedup();
        for patch in patch_paths(&text)? {
            let Some(target) = join(&dir, &patch) else {
                return Err(format!(
                    "{}: a patch path leaves the repository",
                    manifest.display()
                ));
            };
            queue.push_back((target.clone(), None));
            patches.push((keys.clone(), target));
        }
    }
    for (key, packages) in &members {
        let dir = match packages
            .iter()
            .map(|p| p.dir.as_str())
            .min_by_key(|d| d.len())
        {
            Some(dir) => dir.to_owned(),
            None => continue,
        };
        let mut unit = Unit {
            dir,
            ..Unit::default()
        };
        for package in packages {
            for dep in &package.path_deps {
                if let Some(dep_key) = dir_unit.get(dep) {
                    if dep_key != key {
                        unit.deps.insert(dep_key.clone());
                    }
                }
            }
            for target in &package.targets {
                graph
                    .crates
                    .entry(target.clone())
                    .or_default()
                    .insert((key.clone(), package.dir.clone()));
            }
        }
        graph.units.insert(key.clone(), unit);
    }
    for (keys, target) in patches {
        let Some(patched) = dir_unit.get(&target).cloned() else {
            return Err(format!("patch path {target} is not a package"));
        };
        for key in keys {
            if key != patched {
                if let Some(unit) = graph.units.get_mut(&key) {
                    unit.deps.insert(patched.clone());
                }
            }
        }
    }
    // A target whose source is another unit's file (dist/default builds crates/busbar's main.rs with
    // its build script) depends on that unit; one in no unit is a compile read.
    for (key, packages) in &members {
        for src in packages.iter().flat_map(|p| p.outside.iter()) {
            let owner = graph.owner(src).map(str::to_owned);
            let Some(unit) = graph.units.get_mut(key) else {
                continue;
            };
            match owner {
                Some(owner) if owner != *key => {
                    unit.deps.insert(owner);
                }
                Some(_) => {}
                None => {
                    unit.compile_reads.insert(src.clone());
                }
            }
        }
    }
    let unit_dirs: BTreeSet<String> = graph.units.values().map(|u| u.dir.clone()).collect();
    for (key, packages) in &members {
        let Some(unit) = graph.units.get_mut(key) else {
            continue;
        };
        let own: Vec<&String> = tracked
            .iter()
            .filter(|t| covers(&unit.dir, t))
            .filter(|t| {
                // not a nested unit's file
                !unit_dirs
                    .iter()
                    .any(|d| d.len() > unit.dir.len() && covers(&unit.dir, d) && covers(d, t))
            })
            .collect();
        let package_dirs: Vec<&str> = packages.iter().map(|p| p.dir.as_str()).collect();
        let mut files = Vec::new();
        for file in own {
            if file.ends_with(".rs") {
                let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
                files.push((file.clone(), text));
            }
        }
        let build_scripts: Vec<&str> = packages
            .iter()
            .flat_map(|p| p.build_scripts.iter().map(String::as_str))
            .collect();
        scan_unit(unit, &package_dirs, &build_scripts, &files);
        declare(unit, packages);
    }
    Ok(graph)
}

/// Applies a unit's declarations: declared run reads bound its run-time reads, declared build
/// reads its build scripts.
pub(crate) fn declare(unit: &mut Unit, packages: &[Package]) {
    let reads: Vec<&Vec<String>> = packages.iter().filter_map(|p| p.reads.as_ref()).collect();
    if !reads.is_empty() && reads.len() == packages.len() {
        unit.run_unbounded = None;
        unit.run_reads.extend(
            reads
                .into_iter()
                .flatten()
                .filter(|r| !covers(&unit.dir, r))
                .cloned(),
        );
    }
    let build: Vec<&Vec<String>> = packages
        .iter()
        .filter_map(|p| p.build_reads.as_ref())
        .collect();
    if !build.is_empty()
        && build.len() == packages.len()
        && unit
            .compile_unbounded
            .as_deref()
            .is_some_and(|why| why.starts_with("build script"))
    {
        unit.compile_unbounded = None;
        unit.compile_reads.extend(
            build
                .into_iter()
                .flatten()
                .filter(|r| !covers(&unit.dir, r))
                .cloned(),
        );
    }
}

/// The tracked files of the repository, `/`-separated (git ls-files).
pub(crate) fn tracked_files(root: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git ls-files: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|f| !f.is_empty())
        .map(str::to_owned)
        .collect())
}

// ---- the source scan ---------------------------------------------------------------------------

/// A token of Rust source, as far as the scan needs one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
}

/// Rust source as tokens: comments dropped, string literals (plain, raw, byte, C) as their text,
/// char literals and lifetimes skipped, numbers dropped.
pub(crate) fn tokens(src: &str) -> Vec<Tok> {
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let ident_start = |ch: char| ch.is_alphabetic() || ch == '_';
    let ident_char = |ch: char| ch.is_alphanumeric() || ch == '_';
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if let Some((text, end)) = raw_string(&c, i) {
            out.push(Tok::Str(text));
            i = end;
        } else if ch == '"' || ((ch == 'b' || ch == 'c') && next == Some('"')) {
            let mut j = if ch == '"' { i + 1 } else { i + 2 };
            let mut text = String::new();
            while j < c.len() && c[j] != '"' {
                if c[j] == '\\' && j + 1 < c.len() {
                    text.push(c[j + 1]);
                    j += 2;
                } else {
                    text.push(c[j]);
                    j += 1;
                }
            }
            out.push(Tok::Str(text));
            i = j + 1;
        } else if ch == '\'' || (ch == 'b' && next == Some('\'')) {
            let q = if ch == '\'' { i } else { i + 1 };
            if c.get(q + 1) == Some(&'\\') {
                let mut j = q + 3; // past the backslash and the escaped char
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                i = j + 1;
            } else if c.get(q + 2) == Some(&'\'') {
                i = q + 3;
            } else {
                i = q + 1; // a lifetime or label
            }
        } else if ident_start(ch) {
            let mut j = i;
            while j < c.len() && ident_char(c[j]) {
                j += 1;
            }
            out.push(Tok::Ident(c[i..j].iter().collect()));
            i = j;
        } else if ch.is_ascii_digit() {
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
        } else {
            out.push(Tok::Punct(ch));
            i += 1;
        }
    }
    out
}

/// A raw string literal (`r"…"`, `r#"…"#`, `br"…"`, `cr"…"`) starting at `i`: its text and end.
fn raw_string(c: &[char], i: usize) -> Option<(String, usize)> {
    let mut j = i;
    if matches!(c.get(j), Some('b' | 'c')) {
        j += 1;
    }
    if c.get(j) != Some(&'r') {
        return None;
    }
    if i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_') {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while c.get(j) == Some(&'#') {
        hashes += 1;
        j += 1;
    }
    if c.get(j) != Some(&'"') {
        return None;
    }
    j += 1;
    let start = j;
    while j < c.len() {
        if c[j] == '"' && (1..=hashes).all(|k| c.get(j + k) == Some(&'#')) {
            return Some((c[start..j].iter().collect(), j + 1 + hashes));
        }
        j += 1;
    }
    Some((c[start..].iter().collect(), c.len()))
}

/// What one file reads outside its unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reads {
    /// Repository paths its compile reads (resolved; may be inside the unit).
    pub(crate) compile: BTreeSet<String>,
    /// Why its compile reads cannot be bounded.
    pub(crate) compile_unbounded: Option<String>,
    /// Why its run-time reads cannot be bounded.
    pub(crate) run_unbounded: Option<String>,
}

/// Scans one file at repository path `file` of the package at `package_dir`.
pub(crate) fn scan_file(file: &str, package_dir: &str, src: &str) -> Reads {
    let toks = tokens(src);
    let file_dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut reads = Reads::default();
    let mut include_args: BTreeSet<usize> = BTreeSet::new();
    let names_manifest = toks.iter().any(|t| {
        matches!(t, Tok::Str(s) if s == "CARGO_MANIFEST_DIR")
            || matches!(t, Tok::Ident(s) if s == "CARGO_MANIFEST_DIR" || s == "current_dir")
    });
    for (i, tok) in toks.iter().enumerate() {
        let Tok::Ident(name) = tok else { continue };
        let is_include = matches!(name.as_str(), "include_str" | "include_bytes" | "include")
            && toks.get(i + 1) == Some(&Tok::Punct('!'))
            && toks.get(i + 2) == Some(&Tok::Punct('('));
        if is_include {
            let mut depth = 0usize;
            let mut args = Vec::new();
            for (j, t) in toks.iter().enumerate().skip(i + 2) {
                match t {
                    Tok::Punct('(') => depth += 1,
                    Tok::Punct(')') => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                if j > i + 2 {
                    args.push((j, t));
                }
            }
            for (j, _) in &args {
                include_args.insert(*j);
            }
            let strs: Vec<&str> = args
                .iter()
                .filter_map(|(_, t)| match t {
                    Tok::Str(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect();
            let idents: Vec<&str> = args
                .iter()
                .filter_map(|(_, t)| match t {
                    Tok::Ident(s) => Some(s.as_str()),
                    _ => None,
                })
                .collect();
            let resolved = if strs.contains(&"OUT_DIR") {
                continue;
            } else if idents.is_empty() && strs.len() == 1 {
                join(file_dir, strs[0])
            } else if idents == ["concat", "env"] && strs.first() == Some(&"CARGO_MANIFEST_DIR") {
                join(package_dir, &strs[1..].concat())
            } else {
                reads.compile_unbounded = Some(format!(
                    "{file}: an {name}! whose path the scan cannot read"
                ));
                continue;
            };
            match resolved {
                Some(path) => {
                    reads.compile.insert(path);
                }
                None => {
                    reads.compile_unbounded =
                        Some(format!("{file}: an {name}! outside the repository"));
                }
            }
            continue;
        }
        if name == "path"
            && i > 0
            && matches!(toks[i - 1], Tok::Punct('[') | Tok::Punct(','))
            && toks.get(i + 1) == Some(&Tok::Punct('='))
        {
            if let Some(Tok::Str(path)) = toks.get(i + 2) {
                include_args.insert(i + 2);
                match join(file_dir, path) {
                    Some(path) => {
                        reads.compile.insert(path);
                    }
                    None => {
                        reads.compile_unbounded =
                            Some(format!("{file}: a #[path] outside the repository"));
                    }
                }
            }
            continue;
        }
        if names_manifest
            && (name == "parent" || name == "ancestors")
            && i > 0
            && toks[i - 1] == Tok::Punct('.')
            && toks.get(i + 1) == Some(&Tok::Punct('('))
            && reads.run_unbounded.is_none()
        {
            reads.run_unbounded =
                Some(format!("{file}: {name}() from the manifest or current dir"));
        }
    }
    if reads.run_unbounded.is_none() {
        for (i, tok) in toks.iter().enumerate() {
            if let Tok::Str(s) = tok {
                if !include_args.contains(&i)
                    && (s == ".." || s.contains("../") || s.contains("/.."))
                {
                    reads.run_unbounded = Some(format!("{file}: the path literal \"{s}\""));
                    break;
                }
            }
        }
    }
    reads
}

/// Scans a unit's Rust files (`(path, text)`); `package_dirs` are its packages' directories and
/// `build_scripts` their build scripts. A build script that walks out of its package leaves the unit
/// compile-unbounded.
pub(crate) fn scan_unit(
    unit: &mut Unit,
    package_dirs: &[&str],
    build_scripts: &[&str],
    files: &[(String, String)],
) {
    for (file, text) in files {
        let package_dir = package_dirs
            .iter()
            .filter(|d| covers(d, file) || d.is_empty())
            .max_by_key(|d| d.len())
            .copied()
            .unwrap_or(unit.dir.as_str());
        let reads = scan_file(file, package_dir, text);
        let is_build = build_scripts.contains(&file.as_str());
        for path in reads.compile {
            if !covers(&unit.dir, &path) {
                unit.compile_reads.insert(path);
            }
        }
        if unit.compile_unbounded.is_none() {
            unit.compile_unbounded = reads.compile_unbounded;
        }
        if let Some(why) = reads.run_unbounded {
            if is_build {
                if unit.compile_unbounded.is_none() {
                    unit.compile_unbounded = Some(format!("build script {why}"));
                }
            } else if unit.run_unbounded.is_none() {
                unit.run_unbounded = Some(why);
            }
        }
    }
}

// ---- the job table and the index ---------------------------------------------------------------

/// One row of [`JOBS`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Job {
    pub(crate) name: String,
    pub(crate) mode: Mode,
    /// Unit keys, or `*` for every unit.
    pub(crate) roots: Vec<String>,
    pub(crate) extra: Vec<String>,
}

/// The rows of a [`JOBS`] file (`#` comments and blank lines skipped).
pub(crate) fn jobs(text: &str) -> Result<Vec<Job>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 || cols.len() > 4 {
            return Err(format!("{JOBS}:{}: not job, mode, roots[, extra]", n + 1));
        }
        let words = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        out.push(Job {
            name: cols[0].to_owned(),
            mode: Mode::parse(cols[1]).map_err(|e| format!("{JOBS}:{}: {e}", n + 1))?,
            roots: words(cols[2]),
            extra: cols.get(3).copied().map(words).unwrap_or_default(),
        });
    }
    Ok(out)
}

/// The [`INPUTS`] text for `jobs` over `graph`.
pub(crate) fn render(graph: &Graph, jobs: &[Job], tracked: &[String]) -> Result<String, String> {
    let mut out = format!(
        "# Generated by `busbar-ci-checks inputs --write` from {JOBS} and the cargo graph: the paths each gate job reads\n\
         # (ci-dispatch DISPATCH_INPUTS; `.` = the whole tree). Do not edit; the `inputs` check fails when it is stale.\n"
    );
    for job in jobs {
        let roots: BTreeSet<String> = if job.roots.iter().any(|r| r == "*") {
            graph.units.keys().cloned().collect()
        } else {
            job.roots.iter().cloned().collect()
        };
        let paths = graph
            .job_inputs(&roots, job.mode, &job.extra, tracked)
            .map_err(|e| format!("{}: {e}", job.name))?;
        for path in paths {
            out.push_str(&format!("{}\t{path}\n", job.name));
        }
    }
    Ok(out)
}

/// The dep-info check: every repository file a unit's compile read (rustc `deps/*.d`, build
/// scripts' `rerun-if-changed`) under `target` is covered by the index. A file name several units
/// share counts as covered when one of them lists it.
pub(crate) fn dep_info(root: &Path, graph: &Graph, target: &Path) -> Result<Vec<String>, String> {
    let canonical = root
        .canonicalize()
        .map_err(|error| format!("{}: {error}", root.display()))?;
    let target_rel = target.canonicalize().ok().and_then(|t| {
        t.strip_prefix(&canonical)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
    });
    let mut d_files = Vec::new();
    let mut outputs = Vec::new();
    walk_target(target, &mut d_files, &mut outputs);
    let mut findings = BTreeSet::new();
    let mut check = |candidates: &BTreeSet<(String, String)>, path: &Path| {
        let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let Ok(rel) = path.strip_prefix(&canonical) else {
            return;
        };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if target_rel.as_deref().is_some_and(|t| covers(t, &rel)) || covers("target", &rel) {
            return;
        }
        let covered = GLOBAL.iter().any(|g| covers(g, &rel))
            || candidates.iter().any(|(key, _)| {
                graph.units.get(key).is_none_or(|unit| {
                    unit.compile_unbounded.is_some()
                        || covers(&unit.dir, &rel)
                        || unit.compile_reads.iter().any(|r| covers(r, &rel))
                })
            });
        if !covered {
            let keys: Vec<&str> = candidates.iter().map(|(key, _)| key.as_str()).collect();
            findings.insert(format!(
                "{} compiles {rel}, which {INPUTS} does not list for it",
                keys.join("|")
            ));
        }
    };
    for d in &d_files {
        let Some(stem) = d.file_stem().map(|s| s.to_string_lossy().into_owned()) else {
            continue;
        };
        let bare = stem.rsplit_once('-').map_or(stem.as_str(), |(n, _)| n);
        let Some(candidates) = graph
            .crates
            .get(bare)
            .or_else(|| graph.crates.get(bare.strip_prefix("lib").unwrap_or(bare)))
        else {
            continue;
        };
        let text = std::fs::read_to_string(d).unwrap_or_default();
        for line in text.lines() {
            let Some((_, deps)) = line.split_once(": ") else {
                continue;
            };
            for file in split_make_paths(deps) {
                check(candidates, Path::new(&file));
            }
        }
    }
    for output in &outputs {
        let Some(dir) = output.parent().and_then(Path::file_name) else {
            continue;
        };
        let dir = dir.to_string_lossy();
        let package = dir
            .rsplit_once('-')
            .map_or(dir.as_ref(), |(n, _)| n)
            .replace('-', "_");
        let Some(candidates) = graph.crates.get(&package) else {
            continue;
        };
        let text = std::fs::read_to_string(output).unwrap_or_default();
        for line in text.lines() {
            let Some(path) = line
                .strip_prefix("cargo:rerun-if-changed=")
                .or_else(|| line.strip_prefix("cargo::rerun-if-changed="))
            else {
                continue;
            };
            let path = Path::new(path);
            for (key, package_dir) in candidates {
                let abs = if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    canonical.join(package_dir).join(path)
                };
                if path.is_absolute() || abs.exists() {
                    let one: BTreeSet<(String, String)> =
                        [(key.clone(), package_dir.clone())].into_iter().collect();
                    check(&one, &abs);
                    break;
                }
            }
        }
    }
    Ok(findings.into_iter().collect())
}

/// The paths of a make-style dependency list (`a b\ c`).
pub(crate) fn split_make_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars.peek() == Some(&' ') => {
                cur.push(' ');
                chars.next();
            }
            ' ' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn walk_target(dir: &Path, d_files: &mut Vec<PathBuf>, outputs: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            walk_target(&path, d_files, outputs);
        } else if path.extension().is_some_and(|e| e == "d")
            && path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "deps")
        {
            d_files.push(path);
        } else if path.file_name().is_some_and(|n| n == "output")
            && path
                .parent()
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .is_some_and(|n| n == "build")
        {
            outputs.push(path);
        }
    }
}

// ---- the commands ------------------------------------------------------------------------------

/// `inputs [--write] [--dep-info <target-dir>]`.
pub(crate) fn inputs(root: &Path, args: &[String]) -> Outcome {
    let mut write = false;
    let mut target = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--write" => write = true,
            "--dep-info" => {
                target = Some(PathBuf::from(
                    rest.next().ok_or("--dep-info needs a target directory")?,
                ));
            }
            other => return Err(format!("inputs: unknown argument `{other}`")),
        }
    }
    let table = std::fs::read_to_string(root.join(JOBS)).map_err(|e| format!("{JOBS}: {e}"))?;
    let graph = load(root)?;
    let tracked = tracked_files(root)?;
    let text = render(&graph, &jobs(&table)?, &tracked)?;
    let mut findings = Vec::new();
    if write {
        std::fs::write(root.join(INPUTS), &text).map_err(|e| format!("{INPUTS}: {e}"))?;
        println!("inputs: wrote {INPUTS}");
    } else {
        let committed = std::fs::read_to_string(root.join(INPUTS)).unwrap_or_default();
        if committed != text {
            let old: BTreeSet<&str> = committed.lines().collect();
            let new: BTreeSet<&str> = text.lines().collect();
            findings.push(format!(
                "{INPUTS} is stale: run `busbar-ci-checks inputs --write` (generated below)"
            ));
            for line in old.difference(&new) {
                findings.push(format!("- {line}"));
            }
            for line in new.difference(&old) {
                findings.push(format!("+ {line}"));
            }
            findings.push(format!("generated {INPUTS}:\n{text}"));
        }
    }
    if let Some(target) = target {
        findings.extend(dep_info(root, &graph, &target)?);
    }
    for (key, unit) in &graph.units {
        if let Some(why) = &unit.compile_unbounded {
            println!("inputs: {key} compile-unbounded: {why}");
        } else if let Some(why) = &unit.run_unbounded {
            println!("inputs: {key} run-unbounded: {why}");
        }
    }
    Ok(findings)
}

/// `affected --base <rev> [--head <rev>] [--mode compile|run]`: `*` or the units, one per line.
/// Never fails: an error selects everything (`*`), with the reason on stderr.
pub(crate) fn affected_cli(root: &Path, args: &[String]) -> String {
    match affected_units(root, args) {
        Ok(Selection::Units(units)) => units.into_iter().map(|u| u + "\n").collect(),
        Ok(Selection::All(why)) => {
            eprintln!("affected: everything: {why}");
            "*\n".to_owned()
        }
        Err(error) => {
            eprintln!("affected: everything: {error}");
            "*\n".to_owned()
        }
    }
}

fn affected_units(root: &Path, args: &[String]) -> Result<Selection, String> {
    let mut base = None;
    let mut head = "HEAD".to_owned();
    let mut mode = Mode::Compile;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let mut value = || {
            rest.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        match arg.as_str() {
            "--base" => base = Some(value()?),
            "--head" => head = value()?,
            "--mode" => mode = Mode::parse(&value()?)?,
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    let base = base.ok_or("no --base")?;
    let output = Command::new("git")
        .args(["diff", "--name-only", "--no-renames", "-z", &base, &head])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git diff: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git diff {base} {head}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let changed: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|f| !f.is_empty())
        .map(str::to_owned)
        .collect();
    let graph = load(root)?;
    let selection = graph.affected(&changed, mode);
    eprintln!(
        "affected: {} changed path(s) between {base} and {head}, {:?} mode",
        changed.len(),
        mode
    );
    Ok(selection)
}
