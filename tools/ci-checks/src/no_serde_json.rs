// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `no-serde-json` (DEP-3, SERDE-JSON-EXIT §4 MR 6/7, #162): JSON is sonic-rs through
//! `busbar_contract::json`, so no first-party Rust file under the first-party source trees (crates, dist, the repo's utility crates,
//! testing) names the `serde_json` crate (production and tests alike), and no first-party manifest
//! there depends on it. A third-party crate may still pull serde_json in; cargo-deny's `wrappers`
//! row governs that, not this check.
//!
//! The check is a ratchet. `ci/serde-json-w3.allow` lists exactly the paths that still name it, each
//! tagged with the slice that removes it (`W3-D-<task>`: wave 3 deletes it; `D`: the #162 exit
//! converts it). A use outside the list is a finding, so no new use lands; an entry without a slice tag
//! is a finding; and the list only shrinks: an entry whose file is gone, or under which no file names
//! serde_json any more, is itself a finding that says which, so the line goes with the code.
//!
//! One row may carry `# oracle` instead (RULING NO-SERDE-JSON-LEFTOVERS (a)): the single integration
//! test that holds the facade against serde_json. The check proves it stays out of production: the
//! file is under a crate's `tests/`, no `[lib]` or `[[bin]]` of that crate builds from it, and the
//! crate lists serde_json as a dev-dependency. The oracle licenses that dev-dependency row and no
//! other: a normal or build dependency on serde_json in the same crate still needs its own row.
//!
//! The scan reads tokens, not text: a comment, a doc comment or a string literal that spells
//! `serde_json` (a test fixture's `$serde_json::private::Number` key) is not a use. A file that does
//! not lex is scanned line by line instead, so it is never skipped.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use proc_macro2::{TokenStream, TokenTree};

use super::{rel, sorted_entries, Outcome};

/// The allowlist of wave-3 paths, relative to the repository root.
pub(crate) const ALLOW_FILE: &str = "ci/serde-json-w3.allow";

/// The trees scanned for first-party code: crates, dist, testing, and the top-level tree that holds this
/// checker crate (the repo's utility crates), named by where the crate lives, as `repo_root` does.
fn roots() -> [&'static str; 4] {
    let home = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::file_name)
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    ["crates", "dist", home, "testing"]
}

/// The crate name the check refuses.
const CRATE: &str = "serde_json";

pub(crate) fn no_serde_json(root: &Path) -> Outcome {
    let allow_text = std::fs::read_to_string(root.join(ALLOW_FILE))
        .map_err(|error| format!("{ALLOW_FILE}: {error}"))?;
    let allow = allow_entries(&allow_text);
    let mut findings: Vec<String> = untagged(&allow_text)
        .into_iter()
        .map(|entry| {
            format!(
                "{ALLOW_FILE}: `{entry}` names no slice; \
                 end the line with `# W3-D-<task>`, `# D` or `# oracle`"
            )
        })
        .collect();
    let oracle = oracle_rows(&allow_text);
    let mut licensed_manifest = None;
    for (at, entry) in oracle.iter().enumerate() {
        match oracle_crate(root, entry) {
            Err(why) => findings.push(format!("{ALLOW_FILE}: `{entry}` # oracle: {why}")),
            Ok(manifest) if at == 0 => licensed_manifest = Some(manifest),
            Ok(_) => {}
        }
        if at > 0 {
            findings.push(format!(
                "{ALLOW_FILE}: `{entry}` is a second # oracle row; the oracle exemption is ONE file \
                 (RULING NO-SERDE-JSON-LEFTOVERS (a))"
            ));
        }
    }
    let mut files = Vec::new();
    for dir in roots() {
        let dir = root.join(dir);
        if dir.is_dir() {
            first_party_files(&dir, &mut files)?;
        }
    }
    let mut used = vec![false; allow.len()];
    for file in files {
        let path = rel(root, &file);
        let text = std::fs::read_to_string(&file).map_err(|error| format!("{path}: {error}"))?;
        let lines = if file.extension().is_some_and(|ext| ext == "rs") {
            rust_uses(&text)
        } else {
            let rows = manifest_rows(&text).map_err(|error| format!("{path}: {error}"))?;
            // The oracle's crate may read serde_json as a dev-dependency, and only so: its normal
            // and build rows still need their own allow row, which shrinks.
            let oracle_dev = licensed_manifest.as_deref() == Some(path.as_str());
            rows.into_iter()
                .filter(|&(_, dev)| !(oracle_dev && dev))
                .map(|(line, _)| line)
                .collect()
        };
        if lines.is_empty() {
            continue;
        }
        if let Some(at) = allow.iter().position(|entry| covers(entry, &path)) {
            used[at] = true;
            continue;
        }
        for line in lines {
            findings.push(format!(
                "{path}:{line}: names serde_json; JSON is busbar_contract::json (sonic-rs, DEP-3)"
            ));
        }
    }
    for (entry, used) in allow.iter().zip(used) {
        if !used {
            let what = match (entry.ends_with('/'), root.join(entry).exists()) {
                (true, false) => "a directory that no longer exists",
                (false, false) => "a file that no longer exists",
                (true, true) => "a directory in which no file names serde_json any more",
                (false, true) => "a file that no longer names serde_json",
            };
            findings.push(format!(
                "{ALLOW_FILE}: `{entry}` names {what}; delete the line (the list only shrinks)"
            ));
        }
    }
    Ok(findings)
}

/// The allowlist entries tagged `# oracle`, in list order.
pub(crate) fn oracle_rows(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let (entry, comment) = line.split_once('#')?;
            let slice = comment.split_whitespace().next().unwrap_or_default();
            let entry = entry.trim();
            (!entry.is_empty() && slice.trim_end_matches(':') == "oracle").then(|| entry.to_owned())
        })
        .collect()
}

/// The manifest an oracle row's dev-dependency lives in, once the row is proved to stay out of every
/// production target (RULING NO-SERDE-JSON-LEFTOVERS (a)): one `.rs` file under a crate's `tests/`
/// (an integration test, built only for tests), no `[lib]` or `[[bin]]` of that crate built from it,
/// and serde_json in the crate's dev-dependencies.
fn oracle_crate(root: &Path, entry: &str) -> Result<String, String> {
    let production = || {
        "names no integration test: the oracle is one file under a crate's tests/, \
         never production code"
            .to_owned()
    };
    let (krate, test) = entry.split_once("/tests/").ok_or_else(production)?;
    let manifest = format!("{krate}/Cargo.toml");
    if entry.ends_with('/') || !test.ends_with(".rs") || !root.join(&manifest).is_file() {
        return Err(production());
    }
    let text = std::fs::read_to_string(root.join(&manifest))
        .map_err(|error| format!("{manifest}: {error}"))?;
    let doc = toml_edit::ImDocument::parse(text.as_str())
        .map_err(|error| format!("{manifest}: {error}"))?;
    let source = format!("tests/{test}");
    let names_source = |path: Option<&toml_edit::Item>| {
        path.and_then(toml_edit::Item::as_str)
            .is_some_and(|path| path.trim_start_matches("./") == source)
    };
    let lib = names_source(doc.get("lib").and_then(|lib| lib.get("path")));
    let bins = doc
        .get("bin")
        .and_then(toml_edit::Item::as_array_of_tables)
        .is_some_and(|bins| bins.iter().any(|bin| names_source(bin.get("path"))));
    if lib || bins {
        return Err(format!(
            "is the source of a production target in {manifest}"
        ));
    }
    let rows = manifest_rows(&text).map_err(|error| format!("{manifest}: {error}"))?;
    if !rows.iter().any(|&(_, dev)| dev) {
        return Err(format!(
            "{manifest} lists serde_json as no dev-dependency; \
             the oracle reads it as a dev-dependency only"
        ));
    }
    Ok(manifest)
}

/// The allowlist's path prefixes: one per line, `#` starts a comment.
pub(crate) fn allow_entries(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The allowlist entries whose line names no removing slice: its comment must start with `D`,
/// `W3-D-<task>` or `oracle`.
pub(crate) fn untagged(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let (entry, comment) = line.split_once('#').unwrap_or((line, ""));
            let entry = entry.trim();
            let slice = comment.split_whitespace().next().unwrap_or_default();
            let tagged = slice == "D"
                || slice.trim_end_matches(':') == "oracle"
                || slice
                    .strip_prefix("W3-D-")
                    .is_some_and(|task| !task.is_empty());
            (!entry.is_empty() && !tagged).then(|| entry.to_owned())
        })
        .collect()
}

/// Whether an allowlist entry covers a repository path: the file itself, or a directory entry
/// (ending in `/`) above it.
pub(crate) fn covers(entry: &str, path: &str) -> bool {
    if entry.ends_with('/') {
        path.starts_with(entry)
    } else {
        path == entry
    }
}

/// Every `.rs` file and `Cargo.toml` under `dir`, in path order, skipping build output.
fn first_party_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for path in sorted_entries(dir)? {
        if path.is_dir() {
            if !path.file_name().is_some_and(|name| name == "target") {
                first_party_files(&path, out)?;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs")
            || path.file_name().is_some_and(|name| name == "Cargo.toml")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// The lines of a Rust source on which the `serde_json` identifier appears as code.
pub(crate) fn rust_uses(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    match TokenStream::from_str(text) {
        Ok(tokens) => idents(tokens, &mut lines),
        Err(_) => {
            for (index, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if !code.starts_with("//") && code.contains(CRATE) {
                    lines.push(index + 1);
                }
            }
        }
    }
    lines.dedup();
    lines
}

fn idents(tokens: TokenStream, lines: &mut Vec<usize>) {
    for token in tokens {
        match token {
            TokenTree::Ident(ident) if ident == CRATE => lines.push(ident.span().start().line),
            TokenTree::Group(group) => idents(group.stream(), lines),
            _ => {}
        }
    }
}

/// Source lines of Cargo dependencies on the restricted package, including aliases.
#[cfg(test)] // the tests read the line numbers alone; the check uses manifest_rows
pub(crate) fn manifest_uses(text: &str) -> Result<Vec<usize>, toml_edit::TomlError> {
    let mut lines: Vec<usize> = manifest_rows(text)?
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    lines.dedup();
    Ok(lines)
}

/// `manifest_uses` with each line told apart: `true` for a `dev-dependencies` row (built for tests
/// only), `false` for a normal or build dependency (built into a production target).
pub(crate) fn manifest_rows(text: &str) -> Result<Vec<(usize, bool)>, toml_edit::TomlError> {
    let doc = toml_edit::ImDocument::parse(text)?;
    let mut lines = Vec::new();
    let mut check_group = |group: &toml_edit::Item| {
        for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
            let Some(dependencies) = group.get(kind).and_then(toml_edit::Item::as_table_like)
            else {
                continue;
            };
            for (name, spec) in dependencies.iter() {
                if name == CRATE
                    || spec.get("package").and_then(toml_edit::Item::as_str) == Some(CRATE)
                {
                    if let Some(span) = dependencies
                        .get_key_value(name)
                        .and_then(|(key, _)| key.span())
                    {
                        lines.push((
                            1 + text.as_bytes()[..span.start]
                                .iter()
                                .filter(|&&byte| byte == b'\n')
                                .count(),
                            kind == "dev-dependencies",
                        ));
                    }
                }
            }
        }
    };
    check_group(doc.as_item());
    if let Some(workspace) = doc.get("workspace") {
        check_group(workspace);
    }
    if let Some(targets) = doc.get("target").and_then(toml_edit::Item::as_table_like) {
        for (_, target) in targets.iter() {
            check_group(target);
        }
    }
    lines.sort_unstable();
    lines.dedup();
    Ok(lines)
}

#[cfg(test)]
#[path = "no_serde_json_tests.rs"]
mod no_serde_json_tests;
