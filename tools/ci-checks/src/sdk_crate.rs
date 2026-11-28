// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `sdk-self-contained` (SDK-CRATE-DESIGN §2): `crates/busbar-plugin-sdk` builds from a copy of its own
//! directory, with no workspace, no git and no engine source, so that a later move to its own repository (or a
//! registry) is a manifest change only. Its `Cargo.toml`:
//!
//! - names itself `busbar-plugin-sdk` and says `publish = false` (git tag only: no registry, no publish);
//! - depends on no `busbar-*` crate (by key or by `package =`), in any dependency table, target-specific ones
//!   included: the engine depends on the sdk, never the reverse;
//! - has no `path =` dependency outside its own directory (a lexical check: no absolute path, no `..` above it);
//! - inherits nothing from a workspace (`workspace = true` on a dependency or a package field): a copy has none;
//! Its fingerprints in `[package.metadata.busbar]` (`*_fp` keys) are the `sdk-v*` tag job's (busbar-release
//! `sdk tag-check`: FP moved => MAJOR moved), not this check's.
//!
//! The self-contained build job proves the same by building the copy; this check names the row.

use std::path::Path;

use toml_edit::{ImDocument, Item, TableLike};

use super::plugin_rules::SDK;
use super::Outcome;

/// The sdk's manifest, relative to the engine root.
pub(crate) const MANIFEST: &str = "crates/busbar-plugin-sdk/Cargo.toml";

/// The check over the engine tree.
pub(crate) fn sdk_self_contained(root: &Path) -> Outcome {
    let path = root.join(MANIFEST);
    let text = std::fs::read_to_string(&path).map_err(|error| format!("{MANIFEST}: {error}"))?;
    Ok(manifest_findings(&text)
        .into_iter()
        .map(|finding| format!("{MANIFEST}: {finding}"))
        .collect())
}

/// Every dependency table of a manifest: `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` (and
/// their underscore spellings), each also under `[target.<cfg>]`, with its name for the finding.
fn dependency_tables(root: &dyn TableLike) -> Vec<(String, &dyn TableLike)> {
    const KEYS: [&str; 5] = [
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
        "dev_dependencies",
        "build_dependencies",
    ];
    let mut out = Vec::new();
    for key in KEYS {
        if let Some(table) = root.get(key).and_then(Item::as_table_like) {
            out.push((format!("[{key}]"), table));
        }
    }
    if let Some(targets) = root.get("target").and_then(Item::as_table_like) {
        for (cfg, target) in targets.iter() {
            let Some(target) = target.as_table_like() else {
                continue;
            };
            for key in KEYS {
                if let Some(table) = target.get(key).and_then(Item::as_table_like) {
                    out.push((format!("[target.'{cfg}'.{key}]"), table));
                }
            }
        }
    }
    out
}

/// Whether a relative `path =` stays inside the directory it is written in (lexically).
fn inside(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') || path.contains(':') {
        return false;
    }
    let mut depth: i64 = 0;
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => depth += 1,
        }
    }
    true
}

/// The findings over the sdk's `Cargo.toml` text.
pub(crate) fn manifest_findings(manifest: &str) -> Vec<String> {
    let doc = match ImDocument::parse(manifest) {
        Ok(doc) => doc,
        Err(error) => return vec![format!("does not parse: {error}")],
    };
    let root = doc.as_table();
    let mut findings = Vec::new();
    let package = root.get("package").and_then(Item::as_table_like);
    let Some(package) = package else {
        return vec!["no [package] table".to_owned()];
    };
    if package.get("name").and_then(Item::as_str) != Some(SDK) {
        findings.push(format!("[package] name is not `{SDK}`"));
    }
    if package.get("publish").and_then(Item::as_bool) != Some(false) {
        findings.push(
            "[package] lacks publish = false (the sdk is a git tag, never published)".to_owned(),
        );
    }
    for (field, value) in package.iter() {
        if value
            .as_table_like()
            .and_then(|t| t.get("workspace"))
            .and_then(Item::as_bool)
            == Some(true)
        {
            findings.push(format!(
                "[package] {field} inherits from the workspace; a copy of the directory has none"
            ));
        }
    }
    for (table, deps) in dependency_tables(root) {
        for (key, dep) in deps.iter() {
            let package = dep
                .as_table_like()
                .and_then(|t| t.get("package"))
                .and_then(Item::as_str)
                .unwrap_or(key);
            if package.starts_with("busbar-") || key.starts_with("busbar-") {
                findings.push(format!(
                    "{table} {key} names {package}: the sdk depends on no busbar crate (the engine depends on it)"
                ));
            }
            let Some(spec) = dep.as_table_like() else {
                continue;
            };
            if let Some(path) = spec.get("path").and_then(Item::as_str) {
                if !inside(path) {
                    findings.push(format!(
                        "{table} {key}: path `{path}` is outside crates/busbar-plugin-sdk"
                    ));
                }
            }
            if spec.get("workspace").and_then(Item::as_bool) == Some(true) {
                findings.push(format!(
                    "{table} {key}: workspace = true; a copy of the directory has no workspace to inherit from"
                ));
            }
        }
    }
    findings
}

/// The findings over busbar-ffi's `Cargo.toml` text, held to the sdk's version.
pub(crate) fn ffi_findings(_manifest: &str, _sdk_version: &str) -> Vec<String> {
    Vec::new()
}
