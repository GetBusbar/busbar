// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `no-sonic-rs` (DEP-3, single-JSON stack): JSON is `serde_json` through `busbar_plugin_sdk::json`
//! / `busbar_contract::json`, so no first-party Rust file under the first-party source trees
//! (crates, dist, the repo's utility crates, testing) names `sonic_rs`, `sonic_number`,
//! `sonic_simd`, or `faststr` (production and tests alike), and no first-party manifest there (nor
//! the root or fuzz manifests) depends on or patches `sonic-rs`, `sonic-number`, `sonic-simd`, or
//! `faststr`. Zero allowlist.
//!
//! The scan reads tokens, not text: a comment, a doc comment, or a string literal that spells one
//! of those crate names is not a use. A file that does not lex is scanned line by line instead, so
//! it is never skipped.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use proc_macro2::{TokenStream, TokenTree};

use super::{rel, sorted_entries, Outcome};

/// The trees scanned for first-party code: crates, dist, testing, and the top-level tree that holds
/// this checker crate (the repo's utility crates), named by where the crate lives, as `repo_root`
/// does.
fn roots() -> [&'static str; 4] {
    let home = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::file_name)
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default();
    ["crates", "dist", home, "testing"]
}

/// Rust crate identifiers refused in first-party `.rs` files.
const RUST_CRATES: [&str; 4] = ["sonic_rs", "sonic_number", "sonic_simd", "faststr"];

/// Cargo package names refused in first-party `Cargo.toml` manifests.
const MANIFEST_CRATES: [&str; 4] = ["sonic-rs", "sonic-number", "sonic-simd", "faststr"];

pub(crate) fn no_sonic_rs(root: &Path) -> Outcome {
    let mut files = Vec::new();
    for top in ["Cargo.toml", "fuzz/Cargo.toml"] {
        let manifest = root.join(top);
        if manifest.is_file() {
            files.push(manifest);
        }
    }
    for dir in roots() {
        let dir = root.join(dir);
        if dir.is_dir() {
            first_party_files(&dir, &mut files)?;
        }
    }
    let mut findings = Vec::new();
    for file in files {
        let path = rel(root, &file);
        let text = std::fs::read_to_string(&file).map_err(|error| format!("{path}: {error}"))?;
        let lines = if file.extension().is_some_and(|ext| ext == "rs") {
            rust_uses(&text)
        } else {
            manifest_uses(&text).map_err(|error| format!("{path}: {error}"))?
        };
        for line in lines {
            findings.push(format!(
                "{path}:{line}: names banned sonic-rs stack; JSON is busbar_plugin_sdk::json (serde_json, DEP-3)"
            ));
        }
    }
    Ok(findings)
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

/// The lines of a Rust source on which any banned crate identifier appears as code.
pub(crate) fn rust_uses(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    match TokenStream::from_str(text) {
        Ok(tokens) => idents(tokens, &mut lines),
        Err(_) => {
            for (index, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if !code.starts_with("//") && RUST_CRATES.iter().any(|krate| code.contains(krate)) {
                    lines.push(index + 1);
                }
            }
        }
    }
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn idents(tokens: TokenStream, lines: &mut Vec<usize>) {
    for token in tokens {
        match token {
            TokenTree::Ident(ident) if RUST_CRATES.iter().any(|krate| ident == krate) => {
                lines.push(ident.span().start().line);
            }
            TokenTree::Group(group) => idents(group.stream(), lines),
            _ => {}
        }
    }
}

fn line_number(text: &str, offset: usize) -> usize {
    1 + text.as_bytes()[..offset]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
}

/// Source lines of Cargo dependencies or patch entries on the restricted packages, including
/// renamed dependencies (`package = "..."`).
pub(crate) fn manifest_uses(text: &str) -> Result<Vec<usize>, toml_edit::TomlError> {
    let doc = toml_edit::ImDocument::parse(text)?;
    let mut lines = Vec::new();
    let mut check_table = |table: &dyn toml_edit::TableLike| {
        for (name, spec) in table.iter() {
            let renamed = spec
                .get("package")
                .and_then(toml_edit::Item::as_str)
                .is_some_and(|pkg| MANIFEST_CRATES.contains(&pkg));
            if MANIFEST_CRATES.contains(&name) || renamed {
                if let Some(span) = table.get_key_value(name).and_then(|(key, _)| key.span()) {
                    lines.push(line_number(text, span.start));
                }
            }
        }
    };
    let mut check_group = |group: &toml_edit::Item| {
        for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
            if let Some(dependencies) = group.get(kind).and_then(toml_edit::Item::as_table_like) {
                check_table(dependencies);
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
    if let Some(patches) = doc.get("patch").and_then(toml_edit::Item::as_table_like) {
        for (_, patch_table) in patches.iter() {
            if let Some(entries) = patch_table.as_table_like() {
                check_table(entries);
            }
        }
    }
    lines.sort_unstable();
    lines.dedup();
    Ok(lines)
}

#[cfg(test)]
#[path = "no_sonic_rs_tests.rs"]
mod no_sonic_rs_tests;
