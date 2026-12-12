// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests of the `core-lines` ratchet's counter (count2.sh's rule) and comparison.

use std::collections::BTreeMap;

use crate::core_lines::{compare, core_lines, count_lines, counted_path, parse_baseline};
use crate::repo_root;

fn map(rows: &[(&str, usize)]) -> BTreeMap<String, usize> {
    rows.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect()
}

#[test]
fn blank_and_comment_lines_are_not_counted() {
    let text = "fn a() {}\n\n   \n// line\n    /// doc\n  //! inner\nlet x = 1; // trailing\n";
    assert_eq!(count_lines(text), 2);
}

#[test]
fn cfg_test_fn_is_skipped() {
    let text = "fn a() {}\n#[cfg(test)]\nfn t() {\n    assert!(true);\n}\nfn b() {}\n";
    assert_eq!(count_lines(text), 2);
}

#[test]
fn cfg_test_mod_with_nested_braces_is_skipped() {
    let text = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {\n        if true {\n            let _ = 1;\n        }\n    }\n    mod inner {\n        fn u() {}\n    }\n}\nfn b() {}\n";
    assert_eq!(count_lines(text), 2);
}

#[test]
fn cfg_test_use_line_is_skipped() {
    let text = "use a::b;\n#[cfg(test)]\nuse c::d;\nfn x() {}\n";
    assert_eq!(count_lines(text), 2);
}

#[test]
fn attributes_after_cfg_test_belong_to_the_skipped_item() {
    let text = "#[cfg(test)]\n#[allow(dead_code)]\n#[derive(Debug)]\nstruct S {\n    a: u8,\n}\nstruct T;\n";
    assert_eq!(count_lines(text), 1);
}

#[test]
fn braces_in_a_trailing_comment_do_not_count_while_skipping() {
    let text = "#[cfg(test)]\nfn t() { // {{{\n}\nfn b() {}\n";
    assert_eq!(count_lines(text), 1);
}

#[test]
fn indented_cfg_test_is_skipped() {
    let text = "impl X {\n    #[cfg(test)]\n    fn t(&self) {\n        let _ = 1;\n    }\n    fn p(&self) {}\n}\n";
    assert_eq!(count_lines(text), 3);
}

#[test]
fn other_cfg_attributes_are_counted() {
    let text = "#[cfg(feature = \"x\")]\nfn a() {}\n#[cfg(not(test))]\nfn b() {}\n";
    assert_eq!(count_lines(text), 4);
}

#[test]
fn test_files_and_dirs_are_not_counted() {
    for skipped in [
        "tests.rs",
        "a/tests.rs",
        "a_tests.rs",
        "a/b_test.rs",
        "build.rs",
        "tests/x.rs",
        "a/tests/x.rs",
        "notes.txt",
        "a/target/x.rs",
    ] {
        assert!(!counted_path(skipped), "{skipped}");
    }
    for kept in ["lib.rs", "a/b.rs", "contest.rs", "latest.rs", "a/mod.rs"] {
        assert!(counted_path(kept), "{kept}");
    }
}

#[test]
fn baseline_parses_rows_and_skips_comments() {
    let parsed = parse_baseline("# c\n\nbusbar\t10\ntotal\t10\n").expect("parses");
    assert_eq!(parsed, map(&[("busbar", 10), ("total", 10)]));
    assert!(parse_baseline("busbar\tx\n").is_err());
    assert!(parse_baseline("busbar\n").is_err());
}

#[test]
fn equal_counts_are_clean() {
    let rows = map(&[("a", 5), ("total", 5)]);
    assert_eq!(compare(&rows, &rows), (Vec::new(), Vec::new()));
}

#[test]
fn the_total_above_baseline_fails_naming_both_numbers() {
    let (findings, _) = compare(
        &map(&[("a", 5), ("b", 3), ("total", 8)]),
        &map(&[("a", 7), ("b", 3), ("total", 10)]),
    );
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("total") && findings[0].contains('8') && findings[0].contains("10")
    );
    assert!(findings[0].contains(
        "a ratchet only goes down: delete code or justify the line in pm/designs/CORE-SIZE-PLAN.md"
    ));
}

#[test]
fn a_crate_above_its_row_only_warns_when_the_total_holds() {
    let (findings, warnings) = compare(
        &map(&[("a", 5), ("b", 3), ("total", 8)]),
        &map(&[("a", 7), ("b", 1), ("total", 8)]),
    );
    assert!(findings.is_empty(), "{findings:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("`a`") && w.contains("above")),
        "{warnings:?}"
    );
}

#[test]
fn a_row_whose_crate_is_gone_says_drop_row() {
    let (findings, warnings) = compare(
        &map(&[("a", 5), ("gone", 3), ("total", 8)]),
        &map(&[("a", 5), ("total", 5)]),
    );
    assert!(findings.is_empty(), "{findings:?}");
    assert!(
        warnings.iter().any(|w| w.contains("drop row gone")),
        "{warnings:?}"
    );
}

#[test]
fn a_crate_not_in_the_baseline_fails() {
    let (findings, _) = compare(
        &map(&[("a", 5), ("total", 5)]),
        &map(&[("a", 5), ("new", 1), ("total", 6)]),
    );
    assert!(findings.iter().any(|f| f.contains("new")), "{findings:?}");
}

#[test]
fn a_crate_below_baseline_warns_to_lower() {
    let (findings, warnings) = compare(
        &map(&[("a", 5), ("total", 5)]),
        &map(&[("a", 4), ("total", 4)]),
    );
    assert!(findings.is_empty());
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("lower ci/size/core-lines.tsv to 4")),
        "{warnings:?}"
    );
}

/// The committed baseline is the tree: the real ratchet is clean at the commit that lands it.
#[test]
fn the_tree_is_at_or_below_its_baseline() {
    assert_eq!(
        core_lines(&repo_root()).expect("runs"),
        Vec::<String>::new()
    );
    let baseline =
        std::fs::read_to_string(repo_root().join("ci/size/core-lines.tsv")).expect("baseline");
    let rows = parse_baseline(&baseline).expect("parses");
    assert!(rows.contains_key("total") && rows.len() >= 15, "{rows:?}");
}
