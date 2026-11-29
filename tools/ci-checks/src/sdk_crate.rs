// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `sdk-self-contained` (SDK-CRATE-DESIGN §2): `crates/busbar-plugin-sdk` builds from a copy of its own
//! directory, with no workspace, no git and no engine source, so that a later move to its own repository (or a
//! registry) is a manifest change only. Its `Cargo.toml`:
//!
//! - names itself `busbar-plugin-sdk` and says `publish = false` (git tag only: no registry, no publish);
//! - depends on no `busbar-*` crate (by key or by `package =`), in any dependency table, target-specific ones
//!   included (the engine depends on the sdk, never the reverse), but exactly one: busbar-ffi beside it,
//!   `busbar-ffi = { path = "../busbar-ffi", version = "=<the sdk's version>" }` (the one-unsafe-crate ruling,
//!   SDK-CRATE-DESIGN §10), whose own manifest is held to the same rules (no busbar crate at all);
//! - has no `path =` dependency outside its own directory (a lexical check: no absolute path, no `..` above it);
//! - inherits nothing from a workspace (`workspace = true` on a dependency or a package field): a copy has none.
//!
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
/// The one crate beside the sdk it may name (SDK-CRATE-DESIGN §10).
const FFI: &str = "busbar-ffi";
/// Its manifest, relative to the engine root.
const FFI_MANIFEST: &str = "crates/busbar-ffi/Cargo.toml";

/// The check over the engine tree.
pub(crate) fn sdk_self_contained(root: &Path) -> Outcome {
    let path = root.join(MANIFEST);
    let text = std::fs::read_to_string(&path).map_err(|error| format!("{MANIFEST}: {error}"))?;
    let mut findings: Vec<String> = manifest_findings(&text)
        .into_iter()
        .map(|finding| format!("{MANIFEST}: {finding}"))
        .collect();
    // busbar-ffi, when the sdk names it, is held to the same rules at the sdk's version.
    let doc = ImDocument::parse(text.as_str()).map_err(|error| format!("{MANIFEST}: {error}"))?;
    let names_ffi = doc
        .as_table()
        .get("dependencies")
        .and_then(|d| d.get(FFI))
        .is_some();
    if names_ffi {
        let version = doc
            .as_table()
            .get("package")
            .and_then(|p| p.get("version"))
            .and_then(Item::as_str)
            .unwrap_or("");
        let ffi = std::fs::read_to_string(root.join(FFI_MANIFEST))
            .map_err(|error| format!("{FFI_MANIFEST}: {error}"))?;
        findings.extend(
            ffi_findings(&ffi, version)
                .into_iter()
                .map(|finding| format!("{FFI_MANIFEST}: {finding}")),
        );
    }
    Ok(findings)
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
    let version = package.get("version").and_then(Item::as_str).unwrap_or("");
    findings.extend(dependency_findings(
        root,
        "crates/busbar-plugin-sdk",
        Some(version),
    ));
    findings
}

/// The sdk's one busbar dependency (the one-unsafe-crate ruling, SDK-CRATE-DESIGN §10): busbar-ffi beside it, pinned
/// to the sdk's own version, so a copy of the two directories builds alone and plugins get both from one tag.
fn ffi_row(version: &str) -> String {
    format!("{FFI} = {{ path = \"../{FFI}\", version = \"={version}\" }}")
}

/// Whether `dep` is exactly [`ffi_row`] at `version` (extra keys such as `features` or `optional` aside).
fn is_ffi_row(dep: &Item, version: &str) -> bool {
    dep.as_table_like().is_some_and(|spec| {
        spec.get("package").is_none()
            && spec.get("git").is_none()
            && spec.get("workspace").is_none()
            && spec.get("path").and_then(Item::as_str) == Some(format!("../{FFI}").as_str())
            && spec.get("version").and_then(Item::as_str) == Some(format!("={version}").as_str())
    })
}

/// The dependency rules of a self-contained crate in `dir`: no busbar crate, no path outside the directory, no
/// workspace inheritance. `ffi` (the sdk's version) admits exactly [`ffi_row`] in `[dependencies]`.
fn dependency_findings(root: &toml_edit::Table, dir: &str, ffi: Option<&str>) -> Vec<String> {
    let mut findings = Vec::new();
    for (table, deps) in dependency_tables(root) {
        for (key, dep) in deps.iter() {
            let package = dep
                .as_table_like()
                .and_then(|t| t.get("package"))
                .and_then(Item::as_str)
                .unwrap_or(key);
            if let Some(version) = ffi {
                if key == FFI || package == FFI {
                    if table != "[dependencies]" || key != FFI || !is_ffi_row(dep, version) {
                        findings.push(format!(
                            "{table} {key}: the sdk takes busbar-ffi exactly as `{}` in [dependencies]",
                            ffi_row(version)
                        ));
                    }
                    continue;
                }
            }
            if package.starts_with("busbar-") || key.starts_with("busbar-") {
                findings.push(format!(
                    "{table} {key} names {package}: {dir} depends on no busbar crate (the engine depends on it)"
                ));
            }
            let Some(spec) = dep.as_table_like() else {
                continue;
            };
            if let Some(path) = spec.get("path").and_then(Item::as_str) {
                if !inside(path) {
                    findings.push(format!("{table} {key}: path `{path}` is outside {dir}"));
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

/// The findings over busbar-ffi's `Cargo.toml` text: it is busbar-ffi, at the sdk's version (one tag carries both),
/// never published, and as self-contained as the sdk (no busbar crate at all, no outside path, no workspace row).
pub(crate) fn ffi_findings(manifest: &str, sdk_version: &str) -> Vec<String> {
    let doc = match ImDocument::parse(manifest) {
        Ok(doc) => doc,
        Err(error) => return vec![format!("does not parse: {error}")],
    };
    let root = doc.as_table();
    let Some(package) = root.get("package").and_then(Item::as_table_like) else {
        return vec!["no [package] table".to_owned()];
    };
    let mut findings = Vec::new();
    if package.get("name").and_then(Item::as_str) != Some(FFI) {
        findings.push(format!("[package] name is not `{FFI}`"));
    }
    if package.get("version").and_then(Item::as_str) != Some(sdk_version) {
        findings.push(format!(
            "[package] version is not the sdk's {sdk_version} (one sdk tag carries both crates)"
        ));
    }
    if package.get("publish").and_then(Item::as_bool) != Some(false) {
        findings
            .push("[package] lacks publish = false (it travels with the sdk's git tag)".to_owned());
    }
    findings.extend(dependency_findings(root, "crates/busbar-ffi", None));
    findings
}
