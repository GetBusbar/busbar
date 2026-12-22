// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::super::repo_root;
use super::{manifest_uses, no_sonic_rs, rust_uses};

/// The real tree (DEP-3, single-JSON stack): no first-party Rust source or manifest names any
/// crate from the retired sonic-rs stack.
#[test]
fn no_first_party_code_names_sonic_rs() {
    let findings = no_sonic_rs(&repo_root()).expect("the trees scan");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

#[test]
fn code_uses_are_found_and_comments_and_literals_are_not() {
    let source = r#"
//! sonic_rs in a module doc
use sonic_rs::Value;
// sonic_rs::json! in a comment
/// faststr in an item doc
const KEY: &str = "$sonic_rs::private::JsonNumber";
fn f() -> String {
    let raw = r"sonic_number::parse";
    let _ = sonic_simd::bits();
    format!("{}", ::faststr::FastStr::new(raw))
}
"#;
    assert_eq!(rust_uses(source), [3, 9, 10]);
}

#[test]
fn an_unlexable_file_is_scanned_by_line() {
    let source = "fn broken( {\n    sonic_rs::to_vec(&1);\n// sonic_rs\n";
    assert_eq!(rust_uses(source), [2]);
}

#[test]
fn manifest_rows_are_found() {
    let manifest = r#"[dependencies]
serde = { workspace = true }
sonic-rs = { workspace = true }
serde_json = "1"
[build-dependencies]
sonic-number = "0.1"

[dev-dependencies.faststr]
version = "0.2"

[patch.crates-io]
sonic-rs = { git = "https://example.invalid/sonic-rs", rev = "0000000" }
"#;
    assert_eq!(manifest_uses(manifest).expect("manifest"), [3, 6, 8, 12]);
}

#[test]
fn manifest_rows_find_renamed_dependencies() {
    let manifest = r#"[workspace.dependencies]
wire = { package = "sonic-rs", version = "0.5" }
[package.metadata.publisher]
package = "sonic-rs"
[target.'cfg(unix)'.dev-dependencies.codec]
package = 'sonic-simd'
version = '0.1'
"#;
    assert_eq!(manifest_uses(manifest).expect("manifest"), [2, 5]);
}

/// A fresh scratch tree under the system temp directory, removed first if a previous run left it.
fn scratch(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("busbar-no-sonic-rs-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch tree");
    dir
}

fn put(root: &std::path::Path, path: &str, text: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().expect("parent")).expect("dirs");
    std::fs::write(file, text).expect("file");
}

#[test]
fn any_first_party_sonic_rs_use_is_refused() {
    let root = scratch("refused");
    put(
        &root,
        "crates/a/Cargo.toml",
        "[package]\nname = \"a\"\n[dependencies]\nsonic-rs = \"0.5\"\n",
    );
    put(
        &root,
        "crates/a/src/lib.rs",
        "pub fn f() { let _ = sonic_rs::to_vec(&1); }\n",
    );
    let findings = no_sonic_rs(&root).expect("the trees scan");
    assert_eq!(
        findings,
        [
            "crates/a/Cargo.toml:4: names banned sonic-rs stack; JSON is busbar_plugin_sdk::json (serde_json, DEP-3)",
            "crates/a/src/lib.rs:1: names banned sonic-rs stack; JSON is busbar_plugin_sdk::json (serde_json, DEP-3)",
        ]
    );
}

#[cfg(unix)]
#[test]
fn fix1_a_symlink_in_a_first_party_tree_is_refused() {
    let outside = scratch("symlink-outside");
    put(&outside, "codec/mod.rs", "use sonic_rs::Value;\n");
    for (name, target) in [("codec.rs", "codec/mod.rs"), ("codec", "codec")] {
        let root = scratch("symlink");
        put(&root, "crates/a/src/lib.rs", "mod codec;\n");
        let link = root.join("crates/a/src").join(name);
        std::os::unix::fs::symlink(outside.join(target), &link).expect("symlink");
        let refused = no_sonic_rs(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.starts_with(&format!("crates/a/src/{name}: symlink"))),
            "{refused:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn fix1_replace_rows_are_found() {
    let manifest = "[replace]\n\"sonic-rs:0.5.0\" = { git = \"https://x/y\" }\n\
                    \"serde:1.0.0\" = { path = \"s\" }\n\
                    \"https://x/index#faststr@0.2.0\" = { path = \"f\" }\n";
    assert_eq!(manifest_uses(manifest).expect("manifest"), [2, 4]);
}

#[test]
fn raw_identifiers_legacy_tables_src_target_dirs_and_empty_roots_are_caught() {
    // Raw identifiers like r#sonic_rs must be caught.
    assert_eq!(
        rust_uses("use r#sonic_rs::Value;\nlet _ = r#faststr::FastStr::new(\"\");\n"),
        [1, 2]
    );
    // Legacy Cargo dependency table spellings must be checked.
    let legacy =
        "[dev_dependencies]\nsonic-rs = \"0.5\"\n[build_dependencies]\nfaststr = \"0.2\"\n";
    assert_eq!(manifest_uses(legacy).expect("legacy manifest"), [2, 4]);
    // Legitimate first-party `src/target/` module directory is scanned, while crate-root `target/` is skipped.
    let root = scratch("src-target");
    put(&root, "crates/a/Cargo.toml", "[package]\nname = \"a\"\n");
    put(
        &root,
        "crates/a/src/target/mod.rs",
        "pub fn bad() { let _ = sonic_rs::to_vec(&1); }\n",
    );
    put(
        &root,
        "crates/a/target/debug/gen.rs",
        "pub fn ignored() { let _ = sonic_rs::to_vec(&1); }\n",
    );
    let findings = no_sonic_rs(&root).expect("scan src/target");
    assert_eq!(
        findings,
        ["crates/a/src/target/mod.rs:1: names banned sonic-rs stack; JSON is busbar_plugin_sdk::json (serde_json, DEP-3)"]
    );
    // Empty root with no manifests or source trees must error instead of silently returning clean.
    let empty = scratch("empty-root");
    assert!(
        no_sonic_rs(&empty).is_err(),
        "empty scan root must fail instead of returning clean"
    );
}
