// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::super::repo_root;
use super::{allow_entries, covers, manifest_uses, no_serde_json, rust_uses, untagged, ALLOW_FILE};

/// The real tree (#162, DEP-3): outside the wave-3 allowlist no first-party file names serde_json,
/// and every allowlist line still covers a file that does.
#[test]
fn no_first_party_code_names_serde_json_outside_the_wave_3_list() {
    let findings = no_serde_json(&repo_root()).expect("the trees scan");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

#[test]
fn code_uses_are_found_and_comments_and_literals_are_not() {
    let source = r#"
//! serde_json in a module doc
use serde_json::Value;
// serde_json::json! in a comment
/// serde_json in an item doc
const KEY: &str = "$serde_json::private::Number";
fn f() -> String {
    let raw = r"serde_json::to_string";
    format!("{}", ::serde_json::json!({ "k": raw }))
}
"#;
    assert_eq!(rust_uses(source), [3, 9]);
}

#[test]
fn an_unlexable_file_is_scanned_by_line() {
    let source = "fn broken( {\n    serde_json::to_vec(&1);\n// serde_json\n";
    assert_eq!(rust_uses(source), [2]);
}

#[test]
fn manifest_rows_are_found() {
    let manifest = r#"[dependencies]
serde = { workspace = true }
serde_json = { workspace = true }
serde_json_canonicalizer = "0.4"
[build-dependencies]
serde_json.workspace = true

[dev-dependencies.serde_json]
version = "1"
"#;
    assert_eq!(manifest_uses(manifest).expect("manifest"), [3, 6, 8]);
}

#[test]
fn manifest_rows_find_renamed_dependencies() {
    let manifest = r#"[workspace.dependencies]
wire = { package = "serde_json", version = "1" }
[package.metadata.publisher]
package = "serde_json"
[target.'cfg(unix)'.dev-dependencies.codec]
package = 'serde_json'
version = '1'
"#;
    assert_eq!(manifest_uses(manifest).expect("manifest"), [2, 5]);
}

#[test]
fn allowlist_entries_cover_files_and_directories() {
    let entries =
        allow_entries("# wave 3\ncrates/a/src/abi/   # W3-D-CONTRACT\n\ncrates/b/src/x.rs\n");
    assert_eq!(entries, ["crates/a/src/abi/", "crates/b/src/x.rs"]);
    assert!(covers(&entries[0], "crates/a/src/abi/sdk/mod.rs"));
    assert!(!covers(&entries[0], "crates/a/src/abix.rs"));
    assert!(covers(&entries[1], "crates/b/src/x.rs"));
    assert!(!covers(&entries[1], "crates/b/src/x.rs.bak"));
}

/// The ratchet: every allowlist line names the slice that removes its path.
#[test]
fn an_allowlist_entry_without_a_removing_slice_is_found() {
    let text = "# header\ncrates/a/src/abi/   # W3-D-CONTRACT\ncrates/b/x.rs # D\ncrates/c/y.rs\n\
                crates/d/z.rs # wave 3\ncrates/e/w.rs # W3-D-\n\n";
    assert_eq!(
        untagged(text),
        ["crates/c/y.rs", "crates/d/z.rs", "crates/e/w.rs"]
    );
}

/// A fresh scratch tree under the system temp directory, removed first if a previous run left it.
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-no-serde-json-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch tree");
    dir
}

fn put(root: &std::path::Path, path: &str, text: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().expect("parent")).expect("dirs");
    std::fs::write(file, text).expect("file");
}

/// A crate `crates/c` whose manifest names serde_json in the given tables, and one integration test
/// that reads it.
fn oracle_crate(root: &std::path::Path, manifest_tables: &str) {
    put(
        root,
        "crates/c/Cargo.toml",
        &format!("[package]\nname = \"c\"\n{manifest_tables}"),
    );
    put(root, "crates/c/src/lib.rs", "pub fn f() {}\n");
    put(
        root,
        "crates/c/tests/oracle.rs",
        "#[test]\nfn same() {\n    let _ = serde_json::to_vec(&1);\n}\n",
    );
}

const DEV_ONLY: &str = "[dev-dependencies]\nserde_json = \"1\"\n";

/// RULING NO-SERDE-JSON-LEFTOVERS (a): one integration test that holds the facade against serde_json
/// is allowed as `# oracle`, and the oracle licenses the crate's serde_json dev-dependency with it.
#[test]
fn an_oracle_row_licenses_one_integration_test_and_its_crates_dev_dependency() {
    let root = scratch("oracle-ok");
    oracle_crate(&root, DEV_ONLY);
    put(
        &root,
        ALLOW_FILE,
        "crates/c/tests/oracle.rs # oracle: the facade against serde_json\n",
    );
    let findings = no_serde_json(&root).expect("the trees scan");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

/// (a): the oracle never reaches production: not a source file of a library or binary, not a
/// normal or build dependency, not a crate that has no serde_json dev-dependency, and ONE file.
#[test]
fn an_oracle_row_never_licenses_production() {
    fn has(findings: &[String], needle: &str) -> bool {
        findings.iter().any(|f| f.contains(needle))
    }

    let root = scratch("oracle-src");
    oracle_crate(&root, DEV_ONLY);
    put(
        &root,
        "crates/c/src/lib.rs",
        "pub fn f() { let _ = serde_json::to_vec(&1); }\n",
    );
    put(
        &root,
        ALLOW_FILE,
        "crates/c/tests/oracle.rs # oracle\ncrates/c/src/lib.rs # oracle\n",
    );
    let findings = no_serde_json(&root).expect("the trees scan");
    assert!(
        has(&findings, "`crates/c/src/lib.rs` # oracle"),
        "an oracle row on production source is refused: {findings:?}"
    );

    let root = scratch("oracle-prod-dep");
    oracle_crate(
        &root,
        "[dependencies]\nserde_json = \"1\"\n[dev-dependencies]\nserde_json = \"1\"\n",
    );
    put(&root, ALLOW_FILE, "crates/c/tests/oracle.rs # oracle\n");
    let findings = no_serde_json(&root).expect("the trees scan");
    assert_eq!(
        findings,
        ["crates/c/Cargo.toml:4: names serde_json; JSON is busbar_contract::json (sonic-rs, DEP-3)"],
        "the oracle licenses the dev-dependency only, never a production dependency"
    );

    let root = scratch("oracle-no-dev-dep");
    oracle_crate(&root, "[dependencies]\nserde_json = \"1\"\n");
    put(
        &root,
        ALLOW_FILE,
        "crates/c/Cargo.toml # D\ncrates/c/tests/oracle.rs # oracle\n",
    );
    let findings = no_serde_json(&root).expect("the trees scan");
    assert!(
        has(&findings, "`crates/c/tests/oracle.rs` # oracle: crates/c/Cargo.toml lists serde_json as no dev-dependency"),
        "an oracle whose crate reads serde_json outside dev-dependencies is refused: {findings:?}"
    );

    let root = scratch("oracle-bin");
    oracle_crate(
        &root,
        "[[bin]]\nname = \"o\"\npath = \"tests/oracle.rs\"\n[dev-dependencies]\nserde_json = \"1\"\n",
    );
    put(&root, ALLOW_FILE, "crates/c/tests/oracle.rs # oracle\n");
    let findings = no_serde_json(&root).expect("the trees scan");
    assert!(
        has(&findings, "is the source of a production target"),
        "an oracle file that a binary builds from is refused: {findings:?}"
    );

    let root = scratch("oracle-two");
    oracle_crate(&root, DEV_ONLY);
    put(
        &root,
        "crates/c/tests/second.rs",
        "#[test]\nfn same() {\n    let _ = serde_json::to_vec(&2);\n}\n",
    );
    put(
        &root,
        ALLOW_FILE,
        "crates/c/tests/oracle.rs # oracle\ncrates/c/tests/second.rs # oracle\n",
    );
    let findings = no_serde_json(&root).expect("the trees scan");
    assert!(
        has(
            &findings,
            "`crates/c/tests/second.rs` is a second # oracle row"
        ),
        "the oracle exemption is ONE file: {findings:?}"
    );
}

/// RULING NO-SERDE-JSON-LEFTOVERS (d): the list only shrinks. A row whose file is gone, or whose file
/// no longer names serde_json, is a finding that says which.
#[test]
fn an_allow_row_whose_file_is_gone_or_clean_is_a_finding() {
    let root = scratch("gone");
    put(&root, "crates/a/src/clean.rs", "pub fn f() {}\n");
    put(
        &root,
        ALLOW_FILE,
        "crates/a/src/gone.rs # W3-D-CONTRACT\ncrates/a/src/clean.rs # D\ncrates/b/ # D\n",
    );
    let findings = no_serde_json(&root).expect("the trees scan");
    assert_eq!(
        findings,
        [
            "ci/serde-json-w3.allow: `crates/a/src/gone.rs` names a file that no longer exists; delete the line (the list only shrinks)",
            "ci/serde-json-w3.allow: `crates/a/src/clean.rs` names a file that no longer names serde_json; delete the line (the list only shrinks)",
            "ci/serde-json-w3.allow: `crates/b/` names a directory that no longer exists; delete the line (the list only shrinks)",
        ]
    );
}
