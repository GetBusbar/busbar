// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `affected` and `inputs` (change-based selection): the graph's selection over a small synthetic
//! engine, the scan, the metadata and table readers, and the real tree.

use std::collections::BTreeSet;

use super::select::{
    covers, jobs, minimise, packages, patch_paths, render, scan_file, scan_unit, split_make_paths,
    tokens, Graph, Mode, Package, Selection, Tok, Unit,
};

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn unit(dir: &str, deps: &[&str]) -> Unit {
    Unit {
        dir: dir.to_owned(),
        deps: set(deps),
        ..Unit::default()
    }
}

/// contract <- kernel <- busbar <- dist/default; ci-checks <- contract only; migrate <- kernel.
fn engine() -> Graph {
    let mut graph = Graph::default();
    for (key, dir, deps) in [
        ("busbar-contract", "crates/busbar-contract", &[][..]),
        (
            "busbar-kernel",
            "crates/busbar-kernel",
            &["busbar-contract"][..],
        ),
        (
            "busbar-migrate",
            "crates/busbar-migrate",
            &["busbar-kernel"][..],
        ),
        ("busbar", "crates/busbar", &["busbar-kernel"][..]),
        (
            "dist/default",
            "dist/default",
            &["busbar", "busbar-migrate"][..],
        ),
        (
            "busbar-ci-checks",
            "tools/ci-checks",
            &["busbar-contract"][..],
        ),
    ] {
        graph.units.insert(key.to_owned(), unit(dir, deps));
    }
    graph
}

fn tracked() -> Vec<String> {
    strings(&[
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "crates/busbar-contract/src/lib.rs",
        "crates/busbar-kernel/src/lib.rs",
        "crates/busbar-migrate/src/lib.rs",
        "crates/busbar/src/main.rs",
        "dist/default/Cargo.toml",
        "tools/ci-checks/src/main.rs",
        "docs/admin.md",
        "docs/other.md",
        "tickets/T-1.md",
    ])
}

fn units(selection: Selection) -> BTreeSet<String> {
    match selection {
        Selection::Units(units) => units,
        Selection::All(why) => panic!("expected a unit set, got everything: {why}"),
    }
}

#[test]
fn a_tool_crate_change_selects_only_that_tool() {
    let graph = engine();
    let got = units(graph.affected(&strings(&["tools/ci-checks/src/main.rs"]), Mode::Compile));
    assert_eq!(got, set(&["busbar-ci-checks"]));
}

#[test]
fn a_leaf_change_selects_it_and_its_dependents_not_the_kernel() {
    let graph = engine();
    let got = units(graph.affected(&strings(&["crates/busbar-migrate/src/lib.rs"]), Mode::Run));
    assert_eq!(got, set(&["busbar-migrate", "dist/default"]));
}

#[test]
fn a_contract_change_reaches_every_dependent() {
    let graph = engine();
    let got = units(graph.affected(
        &strings(&["crates/busbar-contract/src/lib.rs"]),
        Mode::Compile,
    ));
    assert_eq!(got, graph.units.keys().cloned().collect::<BTreeSet<_>>());
}

#[test]
fn a_global_path_selects_everything() {
    let graph = engine();
    for path in [
        "Cargo.lock",
        "Cargo.toml",
        ".cargo/config.toml",
        "rust-toolchain.toml",
        "clippy.toml",
    ] {
        assert!(
            matches!(
                graph.affected(&strings(&[path]), Mode::Compile),
                Selection::All(_)
            ),
            "{path} must select everything"
        );
    }
}

#[test]
fn a_docs_change_no_unit_reads_selects_no_unit() {
    let graph = engine();
    let got = units(graph.affected(&strings(&["docs/other.md", "tickets/T-1.md"]), Mode::Run));
    assert!(got.is_empty(), "{got:?}");
}

#[test]
fn a_file_a_unit_includes_selects_that_unit_and_its_dependents() {
    let mut graph = engine();
    graph
        .units
        .get_mut("busbar-kernel")
        .expect("kernel")
        .compile_reads
        .insert("docs/admin.md".to_owned());
    let got = units(graph.affected(&strings(&["docs/admin.md"]), Mode::Compile));
    assert_eq!(
        got,
        set(&["busbar-kernel", "busbar-migrate", "busbar", "dist/default"])
    );
}

#[test]
fn a_run_unbounded_unit_is_selected_by_any_change_in_run_mode_only() {
    let mut graph = engine();
    graph
        .units
        .get_mut("busbar-ci-checks")
        .expect("tool")
        .run_unbounded = Some("reads ../".to_owned());
    let run = units(graph.affected(&strings(&["docs/other.md"]), Mode::Run));
    assert_eq!(run, set(&["busbar-ci-checks"]));
    let compile = units(graph.affected(&strings(&["docs/other.md"]), Mode::Compile));
    assert!(compile.is_empty(), "{compile:?}");
    let nothing = units(graph.affected(&[], Mode::Run));
    assert!(nothing.is_empty(), "no change selects nothing: {nothing:?}");
}

#[test]
fn a_job_reads_its_closure_and_the_global_paths() {
    let graph = engine();
    let got = graph
        .job_inputs(&set(&["busbar-kernel"]), Mode::Run, &[], &tracked())
        .expect("inputs");
    assert_eq!(
        got,
        strings(&[
            "Cargo.lock",
            "Cargo.toml",
            "crates/busbar-contract",
            "crates/busbar-kernel",
            "rust-toolchain.toml",
        ])
    );
}

#[test]
fn a_job_over_an_unbounded_unit_reads_the_whole_tree() {
    let mut graph = engine();
    graph
        .units
        .get_mut("busbar-contract")
        .expect("contract")
        .run_unbounded = Some("reads ../".to_owned());
    let run = graph
        .job_inputs(&set(&["busbar-kernel"]), Mode::Run, &[], &tracked())
        .expect("inputs");
    assert_eq!(run, strings(&["."]));
    let compile = graph
        .job_inputs(&set(&["busbar-kernel"]), Mode::Compile, &[], &tracked())
        .expect("inputs");
    assert_ne!(
        compile,
        strings(&["."]),
        "run-time reads do not bound a compile"
    );
}

#[test]
fn a_job_over_an_unknown_unit_is_an_error() {
    let graph = engine();
    assert!(graph
        .job_inputs(&set(&["no-such"]), Mode::Compile, &[], &tracked())
        .is_err());
}

#[test]
fn minimise_lists_a_directory_whose_every_file_is_covered() {
    let tracked = strings(&["crates/a/x.rs", "crates/b/y.rs", "docs/z.md", "top.md"]);
    let got = minimise(
        set(&["crates/a", "crates/b", "crates/a/x.rs", "missing"]),
        &tracked,
    );
    assert_eq!(got, strings(&["crates"]));
    let top = minimise(set(&["crates", "docs", "top.md"]), &tracked);
    assert_eq!(
        top,
        strings(&["crates", "docs", "top.md"]),
        "never the whole tree by collapse"
    );
}

#[test]
fn covers_is_a_path_prefix_not_a_string_prefix() {
    assert!(covers("crates/a", "crates/a/src/lib.rs"));
    assert!(covers("crates/a", "crates/a"));
    assert!(!covers("crates/a", "crates/ab/src/lib.rs"));
    assert!(covers(".", "anything"));
}

#[test]
fn the_scan_reads_includes_and_path_attributes() {
    let src = r##"
        //! include_str!("../../../not/this.md") in a comment
        /* "../in/a/block/comment" */
        const A: &str = include_str!("../../../docs/admin.md");
        const B: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../CHANGELOG.md"));
        include!(concat!(env!("OUT_DIR"), "/generated.rs"));
        const C: &str = include_str!("inside.txt");
        #[path = "../../shared/mod.rs"]
        mod shared;
        const D: char = '"';
        fn f<'a>(x: &'a str) -> &'a str { x }
        const E: &str = r#"a "raw" string"#;
    "##;
    let reads = scan_file("crates/k/src/lib.rs", "crates/k", src);
    assert_eq!(
        reads.compile,
        set(&[
            "docs/admin.md",
            "CHANGELOG.md",
            "crates/k/src/inside.txt",
            "crates/shared/mod.rs"
        ])
    );
    assert_eq!(reads.compile_unbounded, None);
    assert_eq!(
        reads.run_unbounded, None,
        "include and path literals are compile reads"
    );
}

#[test]
fn an_include_the_scan_cannot_read_is_compile_unbounded() {
    let reads = scan_file(
        "crates/k/src/lib.rs",
        "crates/k",
        "const A: &str = include_str!(some_path!());",
    );
    assert!(reads.compile_unbounded.is_some());
}

#[test]
fn a_parent_path_literal_or_a_manifest_walk_is_run_unbounded() {
    let literal = scan_file(
        "crates/k/tests/t.rs",
        "crates/k",
        r#"fn t() { std::fs::read_to_string("../../docs/x.md").ok(); }"#,
    );
    assert!(literal.run_unbounded.is_some());
    let walk = scan_file(
        "crates/k/src/t.rs",
        "crates/k",
        r#"fn t() { let r = Path::new(env!("CARGO_MANIFEST_DIR")).parent(); }"#,
    );
    assert!(walk.run_unbounded.is_some());
    let own = scan_file(
        "crates/k/src/t.rs",
        "crates/k",
        r#"fn t() { let r = Path::new(env!("CARGO_MANIFEST_DIR")).join("src"); }"#,
    );
    assert_eq!(own.run_unbounded, None);
}

#[test]
fn a_build_script_that_walks_out_leaves_its_unit_compile_unbounded() {
    let mut walks = unit("crates/b", &[]);
    scan_unit(
        &mut walks,
        &["crates/b"],
        &["crates/b/build.rs"],
        &[(
            "crates/b/build.rs".to_owned(),
            r#"fn main() { read("../../x"); }"#.to_owned(),
        )],
    );
    assert!(walks.compile_unbounded.is_some());
    let mut test_walks = unit("crates/b", &[]);
    scan_unit(
        &mut test_walks,
        &["crates/b"],
        &["crates/b/build.rs"],
        &[(
            "crates/b/tests/t.rs".to_owned(),
            r#"fn t() { read("../../x"); }"#.to_owned(),
        )],
    );
    assert!(test_walks.compile_unbounded.is_none());
    assert!(test_walks.run_unbounded.is_some());
}

#[test]
fn declared_reads_bound_a_unit() {
    let mut walks = unit("crates/k", &[]);
    walks.run_unbounded = Some("reads ../".to_owned());
    let package = Package {
        name: "k".to_owned(),
        dir: "crates/k".to_owned(),
        reads: Some(strings(&["docs", "crates/k/fixtures"])),
        ..Package::default()
    };
    super::select::declare(&mut walks, &[package]);
    assert_eq!(walks.run_unbounded, None);
    assert_eq!(walks.run_reads, set(&["docs"]));
}

#[test]
fn tokens_skip_comments_chars_and_lifetimes() {
    let got = tokens(r#"a /* "x" */ 'b' '\'' 'c: loop {} "s\"t" // "y""#);
    assert_eq!(
        got,
        [
            Tok::Ident("a".to_owned()),
            Tok::Ident("c".to_owned()),
            Tok::Punct(':'),
            Tok::Ident("loop".to_owned()),
            Tok::Punct('{'),
            Tok::Punct('}'),
            Tok::Str("s\"t".to_owned()),
        ]
    );
}

#[test]
fn packages_reads_path_dependencies_declarations_and_targets() {
    let doc = r#"{"packages":[{"name":"busbar-kernel","manifest_path":"/r/crates/busbar-kernel/Cargo.toml",
        "dependencies":[{"name":"busbar-contract","path":"/r/crates/busbar-contract","kind":null},
                        {"name":"serde","kind":null},
                        {"name":"busbar-plugin-loader","path":"/r/crates/plugin-loader","kind":"dev"},
                        {"name":"outside","path":"/elsewhere/outside","kind":"build"}],
        "targets":[{"name":"busbar_kernel","kind":["lib"],"src_path":"/r/crates/busbar-kernel/src/lib.rs"},
                   {"name":"build-script-build","kind":["custom-build"],"src_path":"/r/crates/busbar/build.rs"},
                   {"name":"b-record-write","kind":["bench"],"src_path":"/r/crates/busbar-kernel/benches/b.rs"}],
        "metadata":{"busbar":{"select":{"reads":["docs","CHANGELOG.md"]}}}}]}"#;
    let rel = |abs: &str| abs.strip_prefix("/r/").map(str::to_owned);
    let got = packages(doc, &rel).expect("packages");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].dir, "crates/busbar-kernel");
    assert_eq!(
        got[0].path_deps,
        set(&["crates/busbar-contract", "crates/plugin-loader"])
    );
    assert_eq!(got[0].reads, Some(strings(&["docs", "CHANGELOG.md"])));
    assert_eq!(got[0].build_reads, None);
    assert_eq!(
        got[0].targets,
        strings(&["b_record_write", "build_script_build", "busbar_kernel"])
    );
    assert_eq!(got[0].build_scripts, strings(&["crates/busbar/build.rs"]));
    assert_eq!(
        got[0].outside,
        strings(&["crates/busbar/build.rs"]),
        "a build script that is another package's file"
    );
}

#[test]
fn patch_paths_are_the_path_rows_of_every_patch_table() {
    let manifest = r#"
[patch.crates-io]
dimpl = { path = "third_party/dimpl" }
rustls = { git = "https://example.invalid/rustls", rev = "abc" }
[patch.'https://github.com/GetBusbar/busbar']
busbar-contract = { path = "crates/busbar-contract" }
"#;
    let mut got = patch_paths(manifest).expect("patches");
    got.sort();
    assert_eq!(
        got,
        strings(&["crates/busbar-contract", "third_party/dimpl"])
    );
}

#[test]
fn the_job_table_and_the_index_render() {
    let table = "# comment\nlinux-only-build\tcompile\tbusbar-kernel\nmacos-native\trun\t*\tci/engine-crates.env\n";
    let rows = jobs(table).expect("rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].extra, strings(&["ci/engine-crates.env"]));
    assert!(jobs("a\tbogus\tb\n").is_err());
    let mut graph = engine();
    graph.units.get_mut("busbar").expect("busbar").run_unbounded = Some("walks".to_owned());
    let text = render(&graph, &rows, &tracked()).expect("render");
    let body: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(
        body,
        [
            "linux-only-build\tCargo.lock",
            "linux-only-build\tCargo.toml",
            "linux-only-build\tcrates/busbar-contract",
            "linux-only-build\tcrates/busbar-kernel",
            "linux-only-build\trust-toolchain.toml",
            "macos-native\t.",
        ]
    );
}

#[test]
fn make_paths_keep_escaped_spaces() {
    assert_eq!(
        split_make_paths("/a/b.rs /c/with\\ space.md  /d"),
        strings(&["/a/b.rs", "/c/with space.md", "/d"])
    );
}

/// The real tree: the graph loads (cargo metadata, the patch tables, the scan) with the units
/// engine lint deals, and the committed index is the one the generator writes.
#[test]
fn the_real_tree_graph_has_the_lint_units_and_a_current_index() {
    let root = crate::repo_root();
    let graph = super::select::load(&root).expect("the engine graph loads");
    for key in [
        "busbar-kernel",
        "busbar-contract",
        "busbar",
        "dist/default",
        "tools/system-hammer",
    ] {
        assert!(graph.units.contains_key(key), "no unit {key}");
    }
    let closure = graph
        .closure(&set(&["dist/default"]))
        .expect("dist/default closure");
    assert!(
        closure.contains("busbar-kernel"),
        "dist/default reaches the kernel"
    );
    let findings = super::select::inputs(&root, &[]).expect("inputs runs");
    assert!(findings.is_empty(), "{}", findings.join("\n"));
}
