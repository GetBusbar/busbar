// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE JSON SCHEMA SEAM (AIK bit-vec CVE-2026-68510): every shipped JSON Schema check goes through
//! the plugin sdk's `json::SchemaCheck` (`crates/busbar-plugin-sdk/src/json/schema.rs` and its
//! `schema/` submodules): compile (`new`, or `with_settings_profile` for Busbar's own keywords),
//! `is_valid`, `validate`, `validation_paths`; refusals are the facade's own `json::Error`, text and
//! JSON pointers. No other production source names a JSON Schema engine, and no other manifest takes
//! one as a normal dependency, so the engine behind the seam is replaced in that module alone.
//! Test code (tests, `#[cfg(test)]`, dev-dependencies), the dev-only harness crate and `tools/`
//! may keep a third-party engine as an oracle.

use std::path::Path;

use crate::walk;

/// The third-party engines behind the seam, as a Rust path segment and as a crate name.
const ENGINES: &[(&str, &str)] = &[("jsonschema", "jsonschema"), ("fancy_regex", "fancy-regex")];

/// The seam's own source: its module file and its submodule directory.
const SEAM_SOURCE: &[&str] = &[
    "crates/busbar-plugin-sdk/src/json/schema.rs",
    "crates/busbar-plugin-sdk/src/json/schema/",
];

/// The seam's manifest: the sdk's feature `json-schema` takes the engine.
const SEAM_MANIFEST: &str = "crates/busbar-plugin-sdk/Cargo.toml";

/// The dev-only plugin test harness: a dev edge only (`test_seal_is_dev_only`), never shipped, so
/// it may check vendor documents with a third-party engine.
const HARNESS: &str = "crates/busbar-plugin-test/";

#[test]
fn no_production_source_but_the_seam_names_a_json_schema_engine() {
    let mut found = Vec::new();
    for source in walk::production(&["crates"]) {
        if SEAM_SOURCE.iter().any(|seam| source.rel.starts_with(seam))
            || source.rel.starts_with(HARNESS)
        {
            continue;
        }
        for item in walk::items(&source.file.items) {
            let idents = walk::idents(&walk::tokens(item));
            for (engine, _) in ENGINES {
                if idents.iter().any(|ident| ident == engine) {
                    found.push(format!(
                        "{}:{} names `{engine}`",
                        source.rel,
                        walk::line_of(item)
                    ));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "JSON Schema goes through busbar_plugin_sdk::json::SchemaCheck only; call the seam:\n{}",
        found.join("\n")
    );
}

/// Whether a dependency in the `[..]` table `section` ships: a `dependencies` table (plain, under a
/// target, or one dependency's own table), never dev, build or the workspace's version list.
fn ships(section: &str) -> bool {
    let name = section.trim_matches(|c| c == '[' || c == ']');
    !name.starts_with("workspace") && name.split('.').any(|part| part == "dependencies")
}

fn manifests(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
        let path = entry.path();
        if path.is_dir() {
            if entry.file_name() != "target" {
                manifests(&path, out);
            }
        } else if entry.file_name() == "Cargo.toml" {
            out.push(path);
        }
    }
}

/// The lines of one manifest that ship an engine.
fn shipped_engine_lines(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut section = String::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            section = line.to_string();
        }
        let key = line
            .split(['=', ' '])
            .next()
            .unwrap_or("")
            .trim_matches('"');
        for (_, krate) in ENGINES {
            let header = line.starts_with('[') && line.ends_with(&format!(".{krate}]"));
            let named = !line.starts_with('[')
                && (key == *krate || line.contains(&format!("package = \"{krate}\"")));
            if (ships(&section) && (header || named))
                || line.contains(&format!("\"dep:{krate}\""))
                || line.contains(&format!("\"{krate}/"))
            {
                found.push((index + 1, line.to_string()));
            }
        }
    }
    found
}

#[test]
fn no_manifest_but_the_seam_ships_a_json_schema_engine() {
    let repo = walk::repo();
    let mut files = Vec::new();
    manifests(&repo.join("crates"), &mut files);
    files.push(repo.join("dist/default/Cargo.toml"));
    assert!(files.len() > 10, "the crate manifests were not found");
    let mut found = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(&repo)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SEAM_MANIFEST
            || rel.starts_with(HARNESS)
            || walk::is_plugin_crate(&rel)
            || walk::is_test_path(&rel)
        {
            continue;
        }
        let text = std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{rel}: {error}"));
        for (line, entry) in shipped_engine_lines(&text) {
            found.push(format!("{rel}:{line} {entry}"));
        }
    }
    assert!(
        found.is_empty(),
        "only the seam (busbar-plugin-sdk feature `json-schema`) takes a JSON Schema engine as a \
         shipped dependency; depend on the sdk's `json-schema` feature instead:\n{}",
        found.join("\n")
    );
}

#[test]
fn a_shipped_engine_is_told_from_a_test_one() {
    let manifest = r#"
[features]
pack = ["dep:jsonschema"]
[dependencies]
jsonschema = { workspace = true, optional = true }
[target.'cfg(unix)'.dependencies]
renamed = { package = "fancy-regex", version = "0.16" }
[dependencies.fancy-regex]
version = "0.16"
[dev-dependencies]
jsonschema = { workspace = true }
[workspace.dependencies]
jsonschema = { version = "0.49" }
# jsonschema = "0.49"
"#;
    let lines: Vec<usize> = shipped_engine_lines(manifest)
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    assert_eq!(lines, [3, 5, 7, 8]);
}
