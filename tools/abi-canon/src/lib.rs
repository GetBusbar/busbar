// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The canonical contract text of the plugin ABI (SDK-CRATE-DESIGN §4): rendered from the sdk's own source
//! (its `mechanism!`, `vocab!` and `kind!` blocks), language-neutral, one C section per part:
//!
//! - `generic`: identity, describe, settings, lifecycle and the call / record / answer mechanism every kind
//!   speaks (`GENERIC_FP`);
//!   the vocabularies two or three kinds share are part of it (one alphabet, `VOCAB_<NAME>_` names); a kind
//!   names the vocabulary it uses and never folds its value;
//! - `<kind>`: that kind's calls, records, tags and constants (`<kind>::FP`);
//! - `<kind>.added`: its ADDED items with their `since` (`<kind>::ADDITIONS_FP`).
//!
//! Each section is the file `include/busbar/<section>.h` of the sdk, and each fingerprint is the FNV-1a 64 of
//! that file's non-whitespace bytes (`fp::fp_text`), so a C (Go, JS) plugin recomputes every fingerprint from
//! the header alone. The renderer reads source text only, so it renders the contract as of any engine sha
//! (`abi-canon render --rev <sha>`), and two renderings diff as text (`abi-canon diff`).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub mod classify;
pub mod diff;
pub mod lex;
pub mod parse;
pub mod render;

use std::path::Path;
use std::process::Command;

pub use render::{fp, joined, Section, KINDS};

/// Where the sdk's source lives, before and after the crate split (busbar-plugin-abi + busbar-ffi, then
/// busbar-plugin-sdk).
pub const ROOTS: [&str; 3] = [
    "crates/busbar-plugin-sdk/src/",
    "crates/busbar-plugin-abi/src/",
    "crates/busbar-ffi/src/",
];

/// Whether a source file holds a contract block: a line that opens `mechanism! {` or `vocab! {`, or a
/// top-level `crate::kind! {` (a kind's own file; the macro's tests nest theirs).
pub fn holds_blocks(text: &str) -> bool {
    text.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("mechanism! {")
            || t.starts_with("vocab! {")
            || l.starts_with("crate::kind! {")
    })
}

fn wanted(path: &str) -> bool {
    path.ends_with(".rs")
        && ROOTS.iter().any(|r| path.starts_with(r))
        && !path.ends_with("_tests.rs")
        && !path.contains("/tests/")
}

/// Renders the contract from `(path, text)` source files (repository-relative paths).
pub fn contract(sources: &[(String, String)]) -> Result<Vec<Section>, String> {
    render::render(&found(sources)?)
}

/// The record and view layouts of kind `number` as its section states them, in the order of `kind!`'s
/// `POD_LAYOUT` (per pod: size, align, then per field its offset, size, align) and `VIEW_LAYOUT` (per view,
/// per field: size, align), so a test holds the Rust layouts equal to the text.
pub fn kind_layouts(
    sources: &[(String, String)],
    number: u64,
) -> Result<(Vec<u64>, Vec<Vec<u64>>), String> {
    render::kind_layouts(&found(sources)?, number)
}

/// The contract blocks of `sources`.
pub fn found(sources: &[(String, String)]) -> Result<parse::Found, String> {
    let mut sorted: Vec<&(String, String)> = sources
        .iter()
        .filter(|(p, t)| wanted(p) && holds_blocks(t))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut found = parse::Found::default();
    for (path, text) in sorted {
        let toks = lex::lex(text).map_err(|e| format!("{path}: {e}"))?;
        parse::scan(&toks, &mut found).map_err(|e| format!("{path}: {e}"))?;
    }
    if found.generic.is_empty() || found.kinds.len() != KINDS.len() {
        return Err(format!(
            "expected the mechanism blocks and {} kinds, found {} blocks and {} kinds",
            KINDS.len(),
            found.generic.len(),
            found.kinds.len()
        ));
    }
    Ok(found)
}

/// The contract of the working tree at `root` (a repository checkout).
pub fn from_dir(root: &Path) -> Result<Vec<Section>, String> {
    contract(&sources_in(root)?)
}

/// The sdk's source files in the working tree at `root`, as `(repository-relative path, text)`.
pub fn sources_in(root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut sources = Vec::new();
    for r in ROOTS {
        collect(root, &root.join(r), &mut sources)?;
    }
    Ok(sources)
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect(root, &p, out)?;
        } else if p.extension().is_some_and(|e| e == "rs") {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            out.push((rel, text));
        }
    }
    Ok(())
}

fn git(repo: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| e.to_string())
}

/// The contract as of commit `rev` of the repository at `repo`, read with `git show` (no checkout).
pub fn from_rev(repo: &Path, rev: &str) -> Result<Vec<Section>, String> {
    let mut sources = Vec::new();
    // `-z`: paths as they are, never quoted.
    let args = ["ls-tree", "-r", "-z", "--name-only", rev, "--", "crates"];
    let list = git(repo, &args)?;
    for path in list.split('\0').filter(|p| wanted(p)) {
        let text = git(repo, &["show", &format!("{rev}:{path}")])?;
        sources.push((path.to_string(), text));
    }
    contract(&sources)
}

/// The sdk directory of a checkout (after or before the split).
pub fn sdk_dir(root: &Path) -> std::path::PathBuf {
    let new = root.join("crates/busbar-plugin-sdk");
    if new.is_dir() {
        new
    } else {
        root.join("crates/busbar-plugin-abi")
    }
}

/// The header file of a section, relative to the sdk directory.
pub fn section_file(name: &str) -> String {
    format!("include/busbar/{name}.h")
}

/// The names of the `on_disk` sections the rendering no longer has.
pub fn stale(rendered: &[Section], on_disk: &[Section]) -> Vec<String> {
    let gone = |d: &&Section| !rendered.iter().any(|r| r.name == d.name);
    let stale = on_disk.iter().filter(gone);
    stale.map(|d| d.name.clone()).collect()
}
