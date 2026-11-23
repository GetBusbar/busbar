// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `no-uncompiled-tests`: fixture trees the check must flag or pass, and the real tree.

use std::path::{Path, PathBuf};

use super::repo_root;
use super::uncompiled_tests::no_uncompiled_tests;

/// A fresh scratch tree under the system temp directory, removed first if a previous run left it.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-uncompiled-tests-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch tree");
    dir
}

fn write(root: &Path, path: &str, text: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("directory");
    std::fs::write(file, text).expect("file");
}

const AUTO: &str = "[package]\nname = \"x\"\n";
const MANUAL: &str = "[package]\nname = \"x\"\nautotests = false\n";

#[test]
fn an_auto_discovered_target_and_its_modules_are_compiled() {
    let root = scratch("auto");
    write(&root, "dist/default/Cargo.toml", AUTO);
    write(&root, "dist/default/tests/a.rs", "mod common;\n");
    write(&root, "dist/default/tests/common/mod.rs", "mod inner;\n");
    write(&root, "dist/default/tests/common/inner.rs", "");
    assert_eq!(no_uncompiled_tests(&root), Ok(Vec::new()));
}

#[test]
fn a_file_in_a_subdirectory_no_target_declares_is_a_finding() {
    let root = scratch("orphan");
    write(&root, "dist/default/Cargo.toml", AUTO);
    write(&root, "dist/default/tests/a.rs", "");
    write(&root, "dist/default/tests/product/stale.rs", "");
    let findings = no_uncompiled_tests(&root).expect("the tree reads");
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].starts_with("dist/default/tests/product/stale.rs: "),
        "{findings:?}"
    );
}

#[test]
fn a_top_level_file_is_a_finding_when_auto_discovery_is_off_and_no_test_entry_names_it() {
    let root = scratch("manual");
    write(
        &root,
        "crates/c/Cargo.toml",
        &format!("{MANUAL}\n[[test]]\nname = \"listed\"\npath = \"tests/listed.rs\"\n"),
    );
    write(&root, "crates/c/tests/listed.rs", "");
    write(&root, "crates/c/tests/unlisted.rs", "");
    let findings = no_uncompiled_tests(&root).expect("the tree reads");
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].starts_with("crates/c/tests/unlisted.rs: "),
        "{findings:?}"
    );
}

#[test]
fn a_path_attribute_from_a_source_file_compiles_a_test_file() {
    let root = scratch("path");
    write(&root, "crates/c/Cargo.toml", MANUAL);
    write(
        &root,
        "crates/c/src/lib.rs",
        "#[cfg(test)]\n#[path = \"../tests/shared.rs\"]\nmod shared;\n",
    );
    write(&root, "crates/c/tests/shared.rs", "");
    assert_eq!(no_uncompiled_tests(&root), Ok(Vec::new()));
}

#[test]
fn a_test_file_named_by_an_include_literal_is_compiled() {
    let root = scratch("include");
    write(&root, "crates/c/Cargo.toml", AUTO);
    write(
        &root,
        "crates/c/tests/a.rs",
        "const SRC: &str = include_str!(\"fixtures/probe.rs\");\n",
    );
    write(&root, "crates/c/tests/fixtures/probe.rs", "");
    assert_eq!(no_uncompiled_tests(&root), Ok(Vec::new()));
}

/// The real tree: every test file belongs to a target.
#[test]
fn the_real_tree_has_no_uncompiled_test_file() {
    let findings = no_uncompiled_tests(&repo_root()).expect("the tree reads");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}

#[test]
fn an_example_target_path_compiles_a_test_fixture() {
    let root = scratch("example");
    write(
        &root,
        "crates/c/Cargo.toml",
        &format!("{AUTO}\n[[example]]\nname = \"probe\"\npath = \"tests/fixtures/probe.rs\"\n"),
    );
    write(&root, "crates/c/tests/a.rs", "");
    write(&root, "crates/c/tests/fixtures/probe.rs", "");
    assert_eq!(no_uncompiled_tests(&root), Ok(Vec::new()));
}

#[test]
fn an_example_target_root_declares_its_modules_beside_it() {
    let root = scratch("example-mod");
    write(
        &root,
        "crates/c/Cargo.toml",
        &format!("{AUTO}\n[[example]]\nname = \"probe_image\"\npath = \"tests/fixtures/probe_image.rs\"\n"),
    );
    write(&root, "crates/c/tests/a.rs", "");
    write(
        &root,
        "crates/c/tests/fixtures/probe_image.rs",
        "mod probe;\n",
    );
    write(&root, "crates/c/tests/fixtures/probe.rs", "");
    assert_eq!(no_uncompiled_tests(&root), Ok(Vec::new()));
}
