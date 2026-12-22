// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `no-stubs`: fixture trees the check must refuse, ones it must pass.

use std::path::{Path, PathBuf};

use super::no_stubs::{findings_for, no_stubs, ALLOWED_IGNORES};

/// A fresh scratch tree under the system temp directory, removed first if a previous run left it.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-no-stubs-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch tree");
    dir
}

fn put(root: &Path, path: &str, text: &str) {
    let file = root.join(path);
    std::fs::create_dir_all(file.parent().expect("parent")).expect("dirs");
    std::fs::write(file, text).expect("file");
}

#[test]
fn a_todo_in_a_crate_is_a_finding() {
    let root = scratch("todo");
    put(
        &root,
        "crates/a/tests/x.rs",
        "#[test]\nfn t() {\n    todo!(\"later\");\n}\n",
    );
    let found = no_stubs(&root).expect("the tree reads");
    let mine: Vec<_> = found
        .iter()
        .filter(|f| f.starts_with("crates/a/"))
        .collect();
    assert_eq!(mine.len(), 1, "{found:?}");
    assert!(mine[0].starts_with("crates/a/tests/x.rs:3: "), "{found:?}");
    assert!(mine[0].contains("todo!"), "{found:?}");
}

#[test]
fn an_unimplemented_in_tools_is_a_finding() {
    let root = scratch("unimpl");
    put(&root, "tools/t/src/lib.rs", "fn f() { unimplemented!() }\n");
    let found = no_stubs(&root).expect("the tree reads");
    let mine: Vec<_> = found.iter().filter(|f| f.starts_with("tools/t/")).collect();
    assert_eq!(mine.len(), 1, "{found:?}");
    assert!(mine[0].contains("unimplemented!"), "{found:?}");
}

#[test]
fn an_ignore_in_a_crate_is_a_finding_but_not_in_tools() {
    let root = scratch("ignore");
    put(
        &root,
        "crates/a/src/lib.rs",
        "#[test]\n#[ignore = \"x\"]\nfn t() {}\n",
    );
    put(
        &root,
        "crates/a/src/b.rs",
        "#[cfg_attr(unix, ignore)]\nfn t() {}\n",
    );
    put(&root, "tools/t/src/lib.rs", "#[ignore]\nfn t() {}\n");
    let found = no_stubs(&root).expect("the tree reads");
    assert_eq!(
        found
            .iter()
            .filter(|f| f.starts_with("crates/a/src/"))
            .count(),
        2,
        "{found:?}"
    );
    assert!(
        !found.iter().any(|f| f.starts_with("tools/t/")),
        "{found:?}"
    );
}

#[test]
fn text_that_only_spells_the_words_is_clean() {
    let root = scratch("clean");
    put(
        &root,
        "crates/a/src/lib.rs",
        "// todo!( later\n/// unimplemented!( docs\nfn f() -> &'static str { \"todo!( #[ignore]\" }\nfn todo() {}\n",
    );
    let found = no_stubs(&root).expect("the tree reads");
    assert!(
        !found.iter().any(|f| f.starts_with("crates/a/")),
        "{found:?}"
    );
}

#[test]
fn a_stub_inside_a_macro_body_is_found() {
    let root = scratch("macro");
    put(
        &root,
        "crates/a/src/lib.rs",
        "macro_rules! m { () => { todo!() }; }\n",
    );
    let found = no_stubs(&root).expect("reads");
    assert_eq!(
        found.iter().filter(|f| f.starts_with("crates/a/")).count(),
        1,
        "{found:?}"
    );
}

#[test]
fn a_file_that_does_not_lex_is_scanned_by_line() {
    let found = findings_for("crates/a/src/x.rs", "fn f() { todo!(\n  \"unterminated\n");
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn fix1_comparing_a_binding_named_todo_is_not_a_stub() {
    let compared = "fn f(todo: u8, done: u8) -> bool { todo != done }";
    let found = findings_for("crates/a/src/x.rs", compared);
    assert!(found.is_empty(), "{found:?}");
    for call in ["todo!()", "todo![]", "unimplemented!{}"] {
        let found = findings_for("crates/a/src/x.rs", &format!("fn f() {{ {call} }}"));
        assert_eq!(found.len(), 1, "{call}: {found:?}");
    }
}

#[test]
fn a_named_cost_measurement_ignore_is_allowed_once() {
    let root = scratch("allowed");
    let (path, _) = ALLOWED_IGNORES[0];
    put(&root, path, "#[test]\n#[ignore = \"cost\"]\nfn t() {}\n");
    let found = no_stubs(&root).expect("reads");
    assert!(!found.iter().any(|f| f.starts_with(path)), "{found:?}");
    // A second ignore in the allowed file is not covered.
    put(&root, path, "#[ignore]\nfn a() {}\n#[ignore]\nfn b() {}\n");
    let found = no_stubs(&root).expect("reads");
    assert_eq!(
        found.iter().filter(|f| f.starts_with(path)).count(),
        1,
        "{found:?}"
    );
}

#[test]
fn an_allowed_entry_without_an_ignore_is_stale() {
    let root = scratch("stale");
    std::fs::create_dir_all(root.join("crates")).expect("crates");
    let found = no_stubs(&root).expect("reads");
    assert_eq!(found.len(), ALLOWED_IGNORES.len(), "{found:?}");
    assert!(found.iter().all(|f| f.contains("stale")), "{found:?}");
}
