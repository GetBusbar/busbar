// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THREAT_MODEL.md T7: no request-path regex, and the runtime client does no decompression. Both
//! are read from what core links: the regular-expression and decompression libraries each core
//! crate names as a normal (non-dev, non-build) dependency, and where core's source uses them.

use std::collections::BTreeSet;
use std::path::Path;

use crate::walk;

const REGEX: &[&str] = &[
    "regex",
    "regex-lite",
    "regex-automata",
    "regex-syntax",
    "fancy-regex",
    "onig",
    "pcre2",
];

const DECOMPRESSION: &[&str] = &[
    "flate2",
    "async-compression",
    "brotli",
    "brotli-decompressor",
    "zstd",
    "zstd-safe",
    "libflate",
    "miniz_oxide",
    "inflate",
    "lz4",
    "lz4_flex",
    "snap",
    "xz2",
    "bzip2",
];

/// The `(crate directory, library)` pairs where a core crate under `crates/` names one of `libs` in a
/// normal dependency table: `[dependencies]`, `[dependencies.<name>]` or a target-specific
/// `[target.'..'.dependencies]`. A renamed dependency counts by its `package`.
fn normal_users(libs: &[&str]) -> BTreeSet<(String, String)> {
    let crates = walk::repo().join("crates");
    let mut users = BTreeSet::new();
    let mut dirs: Vec<_> = std::fs::read_dir(&crates)
        .unwrap_or_else(|error| panic!("{}: {error}", crates.display()))
        .map(|entry| entry.expect("a crates/ entry").path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    dirs.sort();
    for dir in dirs {
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("a crate directory name")
            .to_string();
        let manifest = std::fs::read_to_string(dir.join("Cargo.toml"))
            .unwrap_or_else(|error| panic!("{name}/Cargo.toml: {error}"));
        let mut normal = false;
        for raw in manifest.lines() {
            let line = raw.trim();
            if line.starts_with('[') {
                let header = line.trim_matches(|c| c == '[' || c == ']');
                let table = header.rsplit_once('.').map_or(header, |(head, _)| head);
                let is_normal = |section: &str| {
                    section == "dependencies"
                        || (section.starts_with("target.") && section.ends_with(".dependencies"))
                };
                normal = is_normal(header);
                // `[dependencies.<name>]`: the table itself names the dependency.
                if !normal && is_normal(table) {
                    let dep = header.rsplit('.').next().unwrap_or_default();
                    if libs.contains(&dep) {
                        users.insert((name.clone(), dep.to_string()));
                    }
                }
                continue;
            }
            if !normal || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().trim_matches('"');
            let package = value
                .split_once("package")
                .and_then(|(_, rest)| rest.split('"').nth(1))
                .unwrap_or(key);
            if libs.contains(&package) {
                users.insert((name.clone(), package.to_string()));
            }
        }
    }
    users
}

/// Every non-test `.rs` file under `dir`, repo-relative, whose text contains `needle`.
fn sources_naming(dir: &Path, needle: &str, out: &mut BTreeSet<String>) {
    let root = walk::repo();
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let path = entry.expect("a source entry").path();
        if path.is_dir() {
            sources_naming(&path, needle, out);
            continue;
        }
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if walk::is_test_path(&rel) {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a readable source file");
        if text.contains(needle) {
            out.insert(rel);
        }
    }
}

#[test]
fn core_matches_no_request_with_a_regular_expression() {
    let users = normal_users(REGEX);
    assert_eq!(
        users,
        BTreeSet::from([("busbar-plugin-sdk".to_string(), "regex".to_string())]),
        "a regular-expression library is linked only by the plugin SDK's JSON Schema check"
    );
    // The SDK links it only for its `json-schema` feature (the closed JSON Schema subset whose
    // `pattern` keyword judges configuration documents), never by default.
    let sdk = std::fs::read_to_string(walk::repo().join("crates/busbar-plugin-sdk/Cargo.toml"))
        .expect("the sdk manifest");
    assert!(
        sdk.lines()
            .any(|l| l.trim_start().starts_with("regex") && l.contains("optional = true")),
        "the sdk's regex dependency is optional"
    );
    assert!(
        sdk.lines()
            .any(|l| l.trim_start().starts_with("json-schema") && l.contains("\"dep:regex\"")),
        "only the json-schema feature enables it"
    );
    // And only the schema module names it.
    let mut naming = BTreeSet::new();
    sources_naming(
        &walk::repo().join("crates/busbar-plugin-sdk/src"),
        "regex::",
        &mut naming,
    );
    assert!(
        !naming.is_empty(),
        "the schema check still uses the library"
    );
    for file in &naming {
        assert!(
            file.contains("busbar-plugin-sdk/src/json/schema"),
            "{file} names the regex library outside the JSON Schema module"
        );
    }
}

#[test]
fn the_runtime_client_decompresses_nothing() {
    let pairs = normal_users(DECOMPRESSION);
    // Decompression is linked only to read signed plugin packages and the OpenAPI document the build
    // embeds; the crates on the request path link none.
    assert_eq!(
        pairs,
        BTreeSet::from([
            ("busbar-admin".to_string(), "flate2".to_string()),
            ("busbar-artifact-verifier".to_string(), "flate2".to_string()),
            ("plugin-loader".to_string(), "flate2".to_string()),
        ]),
        "a new decompression dependency must be judged against THREAT_MODEL.md T7"
    );
    let users: BTreeSet<&str> = pairs.iter().map(|(krate, _)| krate.as_str()).collect();
    for request_path in [
        "busbar",
        "busbar-config",
        "busbar-host",
        "busbar-engine",
        "busbar-contract",
        "busbar-plugin-sdk",
    ] {
        assert!(!users.contains(request_path), "{request_path}");
    }
    let mut naming = BTreeSet::new();
    sources_naming(
        &walk::repo().join("crates/busbar-admin/src"),
        "flate2::",
        &mut naming,
    );
    assert!(
        !naming.is_empty(),
        "busbar-admin still inflates the embedded OpenAPI document"
    );
    // Compressing an answer is fine; only the embedded document is ever inflated.
    for src in walk::production(&["crates/busbar-admin/src"]) {
        for item in walk::items(&src.file.items) {
            for ident in walk::idents(&walk::tokens(item)) {
                assert!(
                    src.rel.ends_with("busbar-admin/src/openapi.rs")
                        || !(ident.contains("Decoder") || ident.contains("Decompress")),
                    "{} names {ident}: it inflates outside the embedded OpenAPI module",
                    src.rel
                );
            }
        }
    }
    let openapi_src =
        std::fs::read_to_string(walk::repo().join("crates/busbar-admin/src/openapi.rs"))
            .expect("read busbar-admin/src/openapi.rs");
    let code_calls: Vec<&str> = openapi_src
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//") && line.contains("flate2::"))
        .collect();
    assert_eq!(
        code_calls,
        vec!["flate2::read::GzDecoder::new(OPENAPI_GZ)"],
        "busbar-admin may only inflate the embedded OPENAPI_GZ asset"
    );
}
