// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests of the nightly ratchets: each one's decision is a pure function of its facts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::fleet_pins::{
    dist_lock_pin_findings, engine_urls, first_error, plugin_pins, plugin_repo, render_patch,
    run_fleet, Compiled, Fleet, PluginPin, PIN_LOCK, PIN_MANIFEST,
};

use super::binary_size::{
    compare, crate_of, decode, elf_arch, family_key, fn_name, parse_insn, parse_table, Arch, Insn,
    Measured, Tolerance, Walk,
};
use super::forks::{
    drift, fork_findings, is_fixture, lock_sources, patch_pins, tracked_locks, ForkHistory,
    LockFile, SONIC_FIX, SONIC_FORK,
};

// ---- size ------------------------------------------------------------------------------------------

#[test]
fn release_file_limits_are_inclusive_and_independent_of_text_tolerance() {
    use super::binary_size::size_findings;
    let lite = 25 * 1024 * 1024;
    let default = 40 * 1024 * 1024;
    assert!(size_findings(lite, default).is_empty());
    let only_lite = size_findings(lite + 1, default);
    assert_eq!(only_lite.len(), 1);
    assert!(only_lite[0].contains("lite"));
    let only_default = size_findings(lite, default + 1);
    assert_eq!(only_default.len(), 1);
    assert!(only_default[0].contains("default"));
    assert_eq!(size_findings(lite + 1, default + 1).len(), 2);
}

#[test]
fn a_prebuilt_size_check_requires_both_artifacts() {
    for flag in ["--binary", "--lite-binary"] {
        let args = ["--baseline", "base.tsv", flag, "busbar"].map(String::from);
        let err = super::size(Path::new("."), &args).expect_err("missing partner");
        assert!(
            err.contains("--lite-binary") && err.contains("--binary"),
            "{err}"
        );
    }
}

/// ci/size/fixtures/base.tsv: the table the old selftest compared.
const BASE: &str = "# busbar size table v1\n# kind\tname\tbytes\tcopies\narch\taarch64\t0\t0\n\
total\ttext\t1000000\t10\ncrate\tbb:busbar-kernel\t500000\t0\ncrate\tgit:sonic-rs\t300000\t0\n\
family\tcrates/busbar/src/a.rs::f\t100000\t3\n";
/// ci/size/fixtures/grown.tsv: the kernel and the total grew past tolerance, a new 300 KB family.
const GROWN: &str = "# busbar size table v1\n# kind\tname\tbytes\tcopies\narch\taarch64\t0\t0\n\
total\ttext\t1100000\t10\ncrate\tbb:busbar-kernel\t600000\t0\ncrate\tgit:sonic-rs\t300000\t0\n\
family\tcrates/busbar/src/a.rs::f\t100000\t3\nfamily\tcrates/busbar/src/b.rs::g\t300000\t4\n";

fn table(text: &str) -> super::binary_size::Table {
    parse_table(text, "test.tsv").expect("parses")
}

/// BASE with one row's bytes replaced (or the row dropped when `bytes` is `None`) and extra rows added.
fn with(row: &str, bytes: Option<u64>, extra: &str) -> String {
    let mut out = String::new();
    for line in BASE.lines() {
        let mut fields = line.split('\t');
        let key = format!(
            "{}\t{}",
            fields.next().unwrap_or(""),
            fields.next().unwrap_or("")
        );
        if key == row {
            if let Some(bytes) = bytes {
                let copies = line.rsplit('\t').next().unwrap_or("0");
                out.push_str(&format!("{key}\t{bytes}\t{copies}\n"));
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(extra);
    out
}

#[test]
fn a_size_table_parses_with_its_arch_aside() {
    let base = table(BASE);
    assert_eq!(base.arch.as_deref(), Some("aarch64"));
    assert_eq!(base.rows.len(), 4);
    assert_eq!(
        base.rows
            .get(&("crate".to_owned(), "git:sonic-rs".to_owned())),
        Some(&(300_000, 0))
    );
    assert_eq!(
        base.rows
            .get(&("family".to_owned(), "crates/busbar/src/a.rs::f".to_owned())),
        Some(&(100_000, 3))
    );
}

#[test]
fn a_malformed_size_row_is_refused() {
    for bad in ["crate\tx\n", "crate\tx\tmany\t0\n", "crate\tx\t10\tsome\n"] {
        assert!(parse_table(bad, "t").is_err(), "{bad:?} parsed");
    }
}

#[test]
fn the_committed_baseline_parses() {
    let path = crate::repo_root().join("ci/size/baseline-aarch64.tsv");
    let text = std::fs::read_to_string(&path).expect("the baseline is committed");
    let base = parse_table(&text, "baseline-aarch64.tsv").expect("parses");
    assert_eq!(base.arch.as_deref(), Some("aarch64"));
    assert!(base.rows.keys().any(|(kind, _)| kind == "family"));
}

/// The decision table: (case, current table, findings that must appear, shrank rows).
#[test]
fn the_size_ratchet_decides_per_row() {
    let tolerance = Tolerance::default();
    // 500000 * 1.02 + 32768 = 542768: the last byte inside tolerance.
    let cases: Vec<(&str, String, Vec<&str>, usize)> = vec![
        ("unchanged", BASE.to_owned(), vec![], 0),
        (
            "grew inside tolerance",
            with("crate\tbb:busbar-kernel", Some(542_768), ""),
            vec![],
            0,
        ),
        (
            "grew one byte past tolerance",
            with("crate\tbb:busbar-kernel", Some(542_769), ""),
            vec!["GREW\tcrate\tbb:busbar-kernel\t500000 -> 542769 (+42769)"],
            0,
        ),
        (
            "shrank inside slack",
            with("crate\tbb:busbar-kernel", Some(467_232), ""),
            vec![],
            0,
        ),
        (
            "shrank past slack",
            with("crate\tbb:busbar-kernel", Some(400_000), ""),
            vec![],
            1,
        ),
        (
            "a baseline row gone is a shrink",
            with("crate\tgit:sonic-rs", None, ""),
            vec![],
            1,
        ),
        (
            "a new family just under the bar",
            with("", None, "family\tcrates/busbar/src/n.rs::h\t262143\t9\n"),
            vec![],
            0,
        ),
        (
            "a new family at the bar",
            with("", None, "family\tcrates/busbar/src/n.rs::h\t262144\t9\n"),
            vec!["NEW\tfamily\tcrates/busbar/src/n.rs::h\t262144 bytes in 9 copies"],
            0,
        ),
        (
            "a new crate is no family",
            with("", None, "crate\tbb:busbar-new\t9000000\t0\n"),
            vec![],
            0,
        ),
    ];
    for (case, current, want, shrank) in cases {
        let verdict = compare(&table(BASE), &table(&current), tolerance).expect(case);
        let got: Vec<&str> = verdict.findings.iter().map(String::as_str).collect();
        assert_eq!(got, want, "{case}");
        assert_eq!(verdict.shrank.len(), shrank, "{case}: {:?}", verdict.shrank);
    }
}

#[test]
fn a_grown_table_fails_as_the_old_selftest_required() {
    let verdict = compare(&table(BASE), &table(GROWN), Tolerance::default()).expect("compares");
    assert_eq!(verdict.findings.len(), 3, "{:?}", verdict.findings);
    for want in [
        "GREW\tcrate\tbb:busbar-kernel",
        "GREW\ttotal\ttext",
        "NEW\tfamily\tcrates/busbar/src/b.rs::g",
    ] {
        assert!(
            verdict.findings.iter().any(|f| f.starts_with(want)),
            "no `{want}` in {:?}",
            verdict.findings
        );
    }
}

#[test]
fn tables_of_two_architectures_are_refused() {
    let x86 = BASE.replace("arch\taarch64", "arch\tx86_64");
    let error = compare(&table(BASE), &table(&x86), Tolerance::default())
        .expect_err("aarch64 against x86_64");
    assert!(
        error.contains("aarch64") && error.contains("x86_64"),
        "{error}"
    );
    let archless = BASE.replace("arch\taarch64\t0\t0\n", "");
    assert!(compare(&table(&archless), &table(BASE), Tolerance::default()).is_err());
    assert!(compare(&table(BASE), &table(&archless), Tolerance::default()).is_err());
}

#[test]
fn the_tolerances_are_the_old_ratchets() {
    let tolerance = Tolerance::default();
    assert_eq!(tolerance.slack, 32768);
    assert_eq!(tolerance.new_family, 262_144);
    assert!((tolerance.pct - 2.0).abs() < f64::EPSILON);
}

fn elf_header(class: u8, data: u8, machine: u16) -> Vec<u8> {
    let mut header = vec![0u8; 64];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = class;
    header[5] = data;
    header[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
    header
}

#[test]
fn only_a_64_bit_little_endian_aarch64_or_x86_64_elf_is_read() {
    assert_eq!(elf_arch(&elf_header(2, 1, 183)), Ok(Arch::Aarch64));
    assert_eq!(elf_arch(&elf_header(2, 1, 62)), Ok(Arch::X86_64));
    for (case, bytes) in [
        ("not an ELF", b"#!/bin/sh\necho busbar\n".to_vec()),
        ("empty", Vec::new()),
        ("32-bit", elf_header(1, 1, 183)),
        ("big-endian", elf_header(2, 2, 183)),
        ("riscv", elf_header(2, 1, 243)),
    ] {
        assert!(elf_arch(&bytes).is_err(), "{case} was read");
    }
}

#[test]
fn disassembly_lines_parse_in_both_objdump_dialects() {
    assert_eq!(
        parse_insn("  4005d0:      \tadrp\tx0, 0x411000 <anon>"),
        Some((0x4005d0, "adrp", "x0, 0x411000 <anon>"))
    );
    assert_eq!(
        parse_insn("  4005d4:\tbl\t4005f0 <x>"),
        Some((0x4005d4, "bl", "4005f0 <x>"))
    );
    assert_eq!(parse_insn("  4005d8:\tret"), Some((0x4005d8, "ret", "")));
    assert_eq!(parse_insn("00000000004005d0 <.text>:"), None);
    assert_eq!(parse_insn("Disassembly of section .text:"), None);
    assert_eq!(parse_insn(""), None);
}

#[test]
fn instructions_decode_per_architecture() {
    let a = Arch::Aarch64;
    assert_eq!(
        decode(a, "adrp", "x8, 0x9000 <x>"),
        Some(Insn::Page("x8", 0x9000))
    );
    assert_eq!(
        decode(a, "adrp", "x8, 9000"),
        Some(Insn::Page("x8", 0x9000))
    );
    assert_eq!(
        decode(a, "add", "x0, x8, #0x10"),
        Some(Insn::AddPage("x8", 0x10))
    );
    assert_eq!(decode(a, "add", "x0, sp, #0x10"), None);
    assert_eq!(decode(a, "add", "w0, w8, #0x10"), None);
    assert_eq!(decode(a, "bl", "0x2000 <f>"), Some(Insn::Target(0x2000)));
    assert_eq!(decode(a, "b", "2000 <f+0x4>"), Some(Insn::Target(0x2000)));
    assert_eq!(decode(a, "b.ne", "0x2000"), None);
    assert_eq!(decode(a, "ldr", "x0, [x8, #0x10]"), None);
    let x = Arch::X86_64;
    assert_eq!(
        decode(x, "lea", "0x2f(%rip),%rax        # 0x9010 <anon>"),
        Some(Insn::Target(0x9010))
    );
    assert_eq!(
        decode(x, "lea", "rax, [rip + 0x2f]"),
        None,
        "intel syntax names no (%rip)"
    );
    assert_eq!(
        decode(x, "callq", "401100 <f>"),
        Some(Insn::Target(0x401100))
    );
    assert_eq!(
        decode(x, "jmp", "0x401100 <f>"),
        Some(Insn::Target(0x401100))
    );
    assert_eq!(decode(x, "call", "*%rax"), None);
}

#[test]
fn the_walk_votes_for_loaded_locations_and_records_callers() {
    let functions = vec![(0x1000, 0x20), (0x2000, 0x10), (0x3000, 0x10)];
    let records: HashMap<u64, usize> = [(0x9010, 0)].into_iter().collect();
    let mut walk = Walk::new(Arch::Aarch64, &functions, &records);
    for line in [
        "0000000000001000 <.text>:",
        "    1000:      \tadrp\tx0, 0x9000",
        "    1004:      \tadd\tx0, x0, #0x10",
        "    1008:      \tbl\t0x2000 <f1>",
        "    100c:      \tbl\t0x1000 <f0>",
        "    2000:      \tadd\tx1, x0, #0x10",
        "    3000:      \tb\t0x2000 <f1>",
    ] {
        walk.line(line);
    }
    assert_eq!(
        walk.votes[0],
        [(0, 1)].into_iter().collect::<BTreeMap<_, _>>()
    );
    assert!(
        walk.votes[1].is_empty(),
        "a page from another function does not carry over"
    );
    assert!(walk.callers[0].is_empty(), "a self call is no caller");
    assert_eq!(walk.callers[1], [0, 2].into_iter().collect::<BTreeSet<_>>());
}

#[test]
fn crates_are_named_from_location_paths() {
    let checkouts = "/root/.cargo/git/checkouts";
    let registry = "/root/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f";
    let cases = [
        (
            format!("{registry}/hashbrown-0.17.1/src/raw.rs"),
            "hashbrown",
        ),
        (
            format!("{registry}/aws-lc-rs-1.13.0/src/aead.rs"),
            "aws-lc-rs",
        ),
        (
            format!("{checkouts}/sonic-rs-0123456789abcdef/1241c12/src/serde/de.rs"),
            "git:sonic-rs",
        ),
        (
            format!(
                "{checkouts}/busbar-plane-llm-0123456789abcdef/1eca3f6/plane-models/src/lib.rs"
            ),
            "git:busbar-plane-llm/plane-models",
        ),
        (
            format!("{checkouts}/rustls-0123456789abcdef/2530617/rustls/src/conn.rs"),
            "git:rustls/rustls",
        ),
        (
            "crates/busbar-kernel/src/state.rs".to_owned(),
            "bb:busbar-kernel",
        ),
        (
            "/builds/GetBusbar/busbar/crates/busbar/src/main.rs".to_owned(),
            "bb:busbar",
        ),
        (
            "/rustc/0123abcd/library/alloc/src/vec/mod.rs".to_owned(),
            "std:alloc",
        ),
        ("library/core/src/fmt/mod.rs".to_owned(), "std:core"),
        ("src/main.rs".to_owned(), "?src"),
        (
            "/rust/deps/hashbrown-0.17.1/src/raw.rs".to_owned(),
            "?/rust/deps/hashbrown-0.17.1/src/raw.rs",
        ),
    ];
    for (path, want) in cases {
        assert_eq!(crate_of(&path), want, "{path}");
    }
}

#[test]
fn a_source_line_names_its_function() {
    assert_eq!(fn_name("    pub(crate) fn foo_1(x: u8) {"), Some("foo_1"));
    assert_eq!(fn_name("async fn bar<T>()"), Some("bar"));
    assert_eq!(fn_name("let fn_x = 1;"), None);
    assert_eq!(fn_name("fnord();"), None);
    assert_eq!(fn_name("fn 1abc"), None);
    assert_eq!(fn_name("x.map(|v| v) // fn later_one"), Some("later_one"));
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("busbar-ratchets-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

#[test]
fn a_family_is_the_enclosing_source_function() {
    let src = scratch("family");
    std::fs::create_dir_all(src.join("crates/busbar-kernel/src")).expect("dirs");
    std::fs::write(
        src.join("crates/busbar-kernel/src/a.rs"),
        "use x;\nfn alpha() {\n    let v = 1;\n    v.unwrap()\n}\n",
    )
    .expect("source");
    let mut cache = HashMap::new();
    let abs = "/builds/GetBusbar/busbar/crates/busbar-kernel/src/a.rs";
    assert_eq!(
        family_key(&src, abs, 4, &mut cache),
        "crates/busbar-kernel/src/a.rs::alpha"
    );
    assert_eq!(
        family_key(&src, abs, 1, &mut cache),
        "crates/busbar-kernel/src/a.rs:1",
        "no fn at or above the line"
    );
    assert_eq!(
        family_key(&src, abs, 99, &mut cache),
        "crates/busbar-kernel/src/a.rs:99",
        "past the end"
    );
    assert_eq!(
        family_key(&src, "crates/busbar/src/gone.rs", 7, &mut cache),
        "crates/busbar/src/gone.rs:7"
    );
    let _ = std::fs::remove_dir_all(&src);
}

#[test]
fn the_table_attributes_crates_and_families() {
    let src = scratch("table");
    std::fs::create_dir_all(src.join("crates/busbar-kernel/src")).expect("dirs");
    std::fs::write(
        src.join("crates/busbar-kernel/src/a.rs"),
        "fn alpha() {\n    let x = 1;\n    x.unwrap()\n}\n",
    )
    .expect("source");
    let measured = Measured {
        arch: Arch::Aarch64,
        functions: vec![
            (0x1000, 70_000),
            (0x20000, 70_000),
            (0x40000, 100),
            (0x50000, 66_000),
        ],
        locs: vec![
            ("/builds/x/crates/busbar-kernel/src/a.rs".to_owned(), 3),
            ("/rustc/abc123/library/core/src/panic.rs".to_owned(), 1),
            (
                "/r/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/tokio-1.47.1/src/rt.rs"
                    .to_owned(),
                5,
            ),
        ],
        votes: vec![
            // std outvotes the kernel, but a function is never std's when another crate is named.
            [(0, 2), (1, 5)].into_iter().collect(),
            // no Location: inherits its caller's crate.
            BTreeMap::new(),
            // std alone.
            [(1, 1)].into_iter().collect(),
            [(2, 1)].into_iter().collect(),
        ],
        callers: vec![
            BTreeSet::new(),
            [0].into_iter().collect(),
            BTreeSet::new(),
            BTreeSet::new(),
        ],
    };
    let got = measured.table(&src, 60);
    let rows: Vec<&str> = got.lines().skip(1).collect();
    assert_eq!(
        rows,
        vec![
            "# kind\tname\tbytes\tcopies",
            "arch\taarch64\t0\t0",
            "total\ttext\t206100\t4",
            "crate\tbb:busbar-kernel\t140000\t0",
            "crate\ttokio\t66000\t0",
            "family\tcrates/busbar-kernel/src/a.rs::alpha\t70000\t1",
        ],
        "std:core (100 bytes) is under the 64 KiB row floor"
    );
    let reparsed = parse_table(&got, "table").expect("the table parses");
    assert_eq!(reparsed.arch.as_deref(), Some("aarch64"));
    let _ = std::fs::remove_dir_all(&src);
}

// ---- fork-pins -------------------------------------------------------------------------------------

const H2_FORK: &str = "https://github.com/MattJackson/h2";
const H2_REV: &str = "517716ab51dc0113e67d46496de1d622f8042b01";
/// The sonic-rs pin the parse tests read (no history is asked there).
const SONIC_GOOD: &str = "1241c129cef83686109f820825206f56ff470f67";

fn manifest(h2_rev: &str, sonic_rev: &str) -> String {
    format!(
        "[package]\nname = \"w\"\n\n[patch.crates-io]\nh2 = {{ git = \"{H2_FORK}\", rev = \"{h2_rev}\" }}\n\
sonic-rs = {{ git = \"{SONIC_FORK}\", rev = \"{sonic_rev}\" }}\ndimpl = {{ path = \"third_party/dimpl\" }}\n"
    )
}

fn package(name: &str, source: &str) -> String {
    format!("[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\nsource = \"{source}\"\n\n")
}

fn fork_source(git: &str, rev: &str) -> String {
    format!("git+{git}?rev={rev}#{rev}")
}

const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn lock(packages: &[(&str, String)]) -> String {
    let mut out = "version = 4\n\n[[package]]\nname = \"w\"\nversion = \"0.1.0\"\n\n".to_owned();
    for (name, source) in packages {
        out.push_str(&package(name, source));
    }
    out
}

fn lock_file(path: &str, lock: String, manifest: Option<String>) -> LockFile {
    LockFile {
        path: path.to_owned(),
        lock,
        manifest,
    }
}

/// `git -C <at> <args>` with a fixed author and no signing: its trimmed stdout; git refusing is a
/// broken fixture.
fn git(at: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(at)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?} in {}: {}",
        at.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// A real fork repository at `<root>/fork` whose line is `old`, then `fix`, then `good`: `old`
/// lacks the fix, `good` holds it.
struct Fork {
    root: PathBuf,
    old: String,
    fix: String,
    good: String,
}

fn fork(name: &str) -> Fork {
    let root = scratch(name);
    let repo = root.join("fork");
    std::fs::create_dir_all(&repo).expect("fork dir");
    git(&repo, &["init", "-q"]);
    let commit = |message: &str| {
        git(&repo, &["commit", "-q", "--allow-empty", "-m", message]);
        git(&repo, &["rev-parse", "HEAD"])
    };
    let old = commit("old");
    let fix = commit("the iterative skip");
    let good = commit("good");
    Fork {
        root,
        old,
        fix,
        good,
    }
}

impl Fork {
    /// The fork's history as `fork-pins` reads it: a fresh bare clone under `<root>/<clone>`.
    fn history(&self, clone: &str) -> ForkHistory {
        let repo = self.root.join("fork");
        ForkHistory::new(
            repo.to_str().expect("a UTF-8 scratch path"),
            &self.fix,
            self.root.join(clone).join("fork.git"),
        )
    }
}

fn pinned_lock(sonic: &str) -> String {
    lock(&[
        ("h2", fork_source(H2_FORK, H2_REV)),
        ("sonic-rs", fork_source(SONIC_FORK, sonic)),
        ("serde", REGISTRY.to_owned()),
    ])
}

#[test]
fn patch_rows_pinning_a_fork_by_rev_are_read() {
    let pins = patch_pins(&manifest(H2_REV, SONIC_GOOD), "Cargo.toml").expect("parses");
    assert_eq!(pins.len(), 2, "the path patch is no fork pin: {pins:?}");
    assert_eq!(pins["h2"].git, H2_FORK);
    assert_eq!(pins["h2"].rev, H2_REV);
    assert!(patch_pins("[package]\nname = \"x\"\n", "Cargo.toml")
        .expect("parses")
        .is_empty());
    assert!(patch_pins("[patch.crates-io\n", "Cargo.toml").is_err());
}

#[test]
fn lock_sources_are_read() {
    let sources = lock_sources(&pinned_lock(SONIC_GOOD), "Cargo.lock").expect("parses");
    assert_eq!(sources.len(), 3, "the workspace package has no source");
    assert_eq!(sources[0], ("h2".to_owned(), fork_source(H2_FORK, H2_REV)));
}

#[test]
fn test_fixture_locks_are_not_the_engines() {
    assert!(is_fixture(
        "tools/ci-checks/tests/fixtures/crypto-graph/Cargo.lock"
    ));
    assert!(is_fixture("tests/fixtures/x/Cargo.lock"));
    assert!(!is_fixture("dist/default/Cargo.lock"));
    assert!(!is_fixture("Cargo.lock"));
}

/// The decision table: (case, lockfiles, finding prefixes in order), the history a real fork's.
#[test]
fn fork_drift_is_decided_per_lock() {
    let fork = fork("drift");
    let (good, old) = (fork.good.as_str(), fork.old.as_str());
    let other_h2 = "1111111111111111111111111111111111111111";
    let cases: Vec<(&str, Vec<LockFile>, Vec<String>)> = vec![
        (
            "every fork at its pin",
            vec![lock_file(
                "Cargo.lock",
                pinned_lock(good),
                Some(manifest(H2_REV, good)),
            )],
            vec![],
        ),
        (
            "a lock with no manifest and no fork",
            vec![lock_file(
                "tools/x/Cargo.lock",
                lock(&[("serde", REGISTRY.to_owned())]),
                None,
            )],
            vec![],
        ),
        (
            "the lock drifted from its manifest's rev",
            vec![lock_file(
                "Cargo.lock",
                lock(&[
                    ("h2", fork_source(H2_FORK, other_h2)),
                    ("sonic-rs", fork_source(SONIC_FORK, good)),
                ]),
                Some(manifest(H2_REV, good)),
            )],
            vec!["Cargo.lock: h2 resolves".to_owned()],
        ),
        (
            "the lock fell back to crates.io",
            vec![lock_file(
                "Cargo.lock",
                lock(&[
                    ("h2", REGISTRY.to_owned()),
                    ("sonic-rs", fork_source(SONIC_FORK, good)),
                ]),
                Some(manifest(H2_REV, good)),
            )],
            vec!["Cargo.lock: h2 resolves `registry+".to_owned()],
        ),
        (
            "sonic-rs from crates.io",
            vec![lock_file(
                "tools/x/Cargo.lock",
                lock(&[("sonic-rs", REGISTRY.to_owned())]),
                None,
            )],
            vec!["tools/x/Cargo.lock: sonic-rs from `registry+".to_owned()],
        ),
        (
            "sonic-rs on a fork branch, not a rev",
            vec![lock_file(
                "tools/x/Cargo.lock",
                lock(&[("sonic-rs", format!("git+{SONIC_FORK}?branch=main#{good}"))]),
                None,
            )],
            vec!["tools/x/Cargo.lock: sonic-rs from `git+".to_owned()],
        ),
        (
            "the sonic-rs fork without the fix",
            vec![lock_file(
                "Cargo.lock",
                lock(&[
                    ("h2", fork_source(H2_FORK, H2_REV)),
                    ("sonic-rs", fork_source(SONIC_FORK, old)),
                ]),
                Some(manifest(H2_REV, old)),
            )],
            vec![format!(
                "Cargo.lock: the sonic-rs fork at {old} lacks {}",
                fork.fix
            )],
        ),
        (
            "the sonic-rs fork at the fix itself",
            vec![lock_file(
                "Cargo.lock",
                pinned_lock(&fork.fix),
                Some(manifest(H2_REV, &fork.fix)),
            )],
            vec![],
        ),
        (
            "two workspaces pin two revs of one fork",
            vec![
                lock_file(
                    "Cargo.lock",
                    pinned_lock(good),
                    Some(manifest(H2_REV, good)),
                ),
                lock_file(
                    "dist/default/Cargo.lock",
                    lock(&[
                        ("h2", fork_source(H2_FORK, other_h2)),
                        ("sonic-rs", fork_source(SONIC_FORK, good)),
                    ]),
                    Some(manifest(other_h2, good)),
                ),
            ],
            vec!["h2: the engine's workspaces pin different forks".to_owned()],
        ),
    ];
    for (n, (case, files, want)) in cases.into_iter().enumerate() {
        let mut history = fork.history(&format!("case-{n}"));
        let findings = fork_findings(&files, &mut history).expect(case);
        assert_eq!(findings.len(), want.len(), "{case}: {findings:?}");
        for (finding, want) in findings.iter().zip(&want) {
            assert!(
                finding.starts_with(want.as_str()),
                "{case}: `{finding}` is not `{want}...`"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&fork.root);
}

#[test]
fn each_sonic_commit_is_asked_once() {
    let fork = fork("asked-once");
    let good = fork.good.as_str();
    let files = vec![
        lock_file(
            "Cargo.lock",
            pinned_lock(good),
            Some(manifest(H2_REV, good)),
        ),
        lock_file(
            "tools/system-hammer/Cargo.lock",
            lock(&[("sonic-rs", fork_source(SONIC_FORK, good))]),
            Some(manifest(H2_REV, good)),
        ),
    ];
    let mut history = fork.history("clone");
    assert_eq!(fork_findings(&files, &mut history), Ok(Vec::new()));
    assert_eq!(history.asked, 1);
    let _ = std::fs::remove_dir_all(&fork.root);
}

#[test]
fn an_unreadable_fork_history_is_an_error_not_a_pass() {
    let root = scratch("unreadable");
    let files = vec![lock_file(
        "Cargo.lock",
        pinned_lock(SONIC_GOOD),
        Some(manifest(H2_REV, SONIC_GOOD)),
    )];
    let gone = root.join("no-such-fork");
    let mut history = ForkHistory::new(
        gone.to_str().expect("a UTF-8 scratch path"),
        SONIC_FIX,
        root.join("clone").join("fork.git"),
    );
    let refused = fork_findings(&files, &mut history);
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.starts_with("cannot fetch ") && e.contains("no-such-fork")),
        "{refused:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_engines_own_locks_carry_their_fork_pins() {
    let files = tracked_locks(&crate::repo_root()).expect("git ls-files");
    assert!(files.iter().any(|file| file.path == "Cargo.lock"));
    assert!(files
        .iter()
        .any(|file| file.path == "dist/default/Cargo.lock"));
    assert!(files.iter().all(|file| !is_fixture(&file.path)));
    // The fork history is the network's (the `fork-pins` job reads it); here every drift the
    // locks and manifests decide alone.
    let drift = drift(&files).expect("reads");
    assert!(drift.findings.is_empty(), "{:?}", drift.findings);
}

// ---- fleet-compile ---------------------------------------------------------------------------------

const LLM: &str = "https://github.com/GetBusbar/busbar-plane-llm";
const LLM_REV: &str = "1eca3f67df27f8ea80f13cc185a375bef4518619";
const RANKING: &str = "https://github.com/GetBusbar/busbar-hook-ranking";
const RANKING_REV: &str = "e2456140ec76ab702376cfdab44179d81086032c";

#[test]
fn plugin_repositories_are_named_from_their_urls() {
    assert_eq!(plugin_repo(LLM), Some("busbar-plane-llm"));
    assert_eq!(
        plugin_repo(&format!("{RANKING}.git/")),
        Some("busbar-hook-ranking")
    );
    assert_eq!(
        plugin_repo("https://github.com/getbusbar/busbar-x"),
        Some("busbar-x")
    );
    assert_eq!(
        plugin_repo("https://github.com/GetBusbar/busbar"),
        None,
        "the engine"
    );
    assert_eq!(plugin_repo("https://github.com/GetBusbar/busbar-"), None);
    assert_eq!(plugin_repo("https://github.com/MattJackson/busbar-x"), None);
}

fn pins_manifest(llm_rev_again: &str) -> String {
    format!(
        "[package]\nname = \"busbar-default\"\n\n[dependencies]\n\
busbar-plane-models = {{ git = \"{LLM}\", rev = \"{LLM_REV}\" }}\n\
busbar-contract = {{ git = \"https://github.com/GetBusbar/busbar\", rev = \"abc\" }}\n\
serde = \"1\"\n\n\
[target.'cfg(unix)'.dependencies]\n\
busbar-hook-ranking = {{ git = \"{RANKING}\", rev = \"{RANKING_REV}\" }}\n\n\
[workspace.dependencies]\n\
busbar-plane-models-plugin = {{ git = \"{LLM}\", rev = \"{llm_rev_again}\" }}\n\
renamed = {{ package = \"busbar-plane-tools\", git = \"{LLM}\", rev = \"{LLM_REV}\" }}\n"
    )
}

#[test]
fn the_engines_plugin_pins_are_read_from_every_dependency_table() {
    let (pins, findings) = plugin_pins(&pins_manifest(LLM_REV)).expect("parses");
    assert!(findings.is_empty(), "{findings:?}");
    assert_eq!(
        pins,
        vec![
            PluginPin {
                repo: "busbar-hook-ranking".to_owned(),
                url: RANKING.to_owned(),
                rev: RANKING_REV.to_owned(),
                crates: vec!["busbar-hook-ranking".to_owned()],
            },
            PluginPin {
                repo: "busbar-plane-llm".to_owned(),
                url: LLM.to_owned(),
                rev: LLM_REV.to_owned(),
                crates: vec![
                    "busbar-plane-models".to_owned(),
                    "busbar-plane-models-plugin".to_owned(),
                    "busbar-plane-tools".to_owned(),
                ],
            },
        ]
    );
}

#[test]
fn one_repository_pinned_at_two_revs_is_a_finding() {
    let other = "2222222222222222222222222222222222222222";
    let (pins, findings) = plugin_pins(&pins_manifest(other)).expect("parses");
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("busbar-plane-llm") && findings[0].contains(other),
        "{}",
        findings[0]
    );
    assert_eq!(
        pins.iter()
            .filter(|pin| pin.repo == "busbar-plane-llm")
            .count(),
        2,
        "both revs are still checked"
    );
}

#[test]
fn a_manifest_pinning_no_plugin_is_refused() {
    let none = "[package]\nname = \"x\"\n\n[dependencies]\nserde = \"1\"\n\
busbar-contract = { git = \"https://github.com/GetBusbar/busbar\", rev = \"abc\" }\n";
    assert!(plugin_pins(none).is_err());
    assert!(plugin_pins("[dependencies\n").is_err());
}

#[test]
fn the_distribution_pins_its_plugins_at_one_rev_each() {
    let text = std::fs::read_to_string(crate::repo_root().join(PIN_MANIFEST)).expect("manifest");
    let lock = std::fs::read_to_string(crate::repo_root().join(PIN_LOCK)).expect("lock");
    let (pins, findings) = plugin_pins(&text).expect("parses");
    assert!(findings.is_empty(), "{findings:?}");
    assert!(pins.len() >= 10, "{} pins", pins.len());
    assert!(pins.iter().any(|pin| pin.repo == "busbar-plane-llm"
        && pin.crates.iter().any(|name| name == "busbar-plane-models")));
    let lock_findings = dist_lock_pin_findings(&text, &lock).expect("lock checks");
    assert!(lock_findings.is_empty(), "{lock_findings:?}");
}

#[test]
fn branch_tag_missing_and_short_plugin_pins_are_refused() {
    let bad = format!(
        "[package]\nname = \"busbar-default\"\n\n[workspace.dependencies]\n\
busbar-plane-models = {{ git = \"{LLM}\", branch = \"mr/single-json-serde\" }}\n\
busbar-hook-ranking = {{ git = \"{RANKING}\", tag = \"v1.6.0\" }}\n\
busbar-secret-env = {{ git = \"https://github.com/GetBusbar/busbar-secret-env\" }}\n\
busbar-secret-file = {{ git = \"https://github.com/GetBusbar/busbar-secret-file\", rev = \"1c7dd6f4\" }}\n"
    );
    let (_, findings) = plugin_pins(&bad).expect("parses");
    assert_eq!(findings.len(), 4, "{findings:?}");
    assert!(findings[0].contains("branch `mr/single-json-serde`"));
    assert!(findings[1].contains("tag `v1.6.0`"));
    assert!(findings[2].contains("without a `rev`"));
    assert!(findings[3].contains("non-40-hex rev `1c7dd6f4`"));
}

#[test]
fn dist_lock_pin_findings_catches_drift_branch_sources_missing_and_orphaned_plugins() {
    let manifest = pins_manifest(LLM_REV);
    let clean_lock = format!(
        "[[package]]\nname = \"busbar-plane-models\"\nversion = \"1.6.0\"\n\
source = \"git+{LLM}?rev={LLM_REV}#{LLM_REV}\"\n\n\
[[package]]\nname = \"busbar-hook-ranking\"\nversion = \"1.6.0\"\n\
source = \"git+{RANKING}?rev={RANKING_REV}#{RANKING_REV}\"\n"
    );
    assert_eq!(
        dist_lock_pin_findings(&manifest, &clean_lock),
        Ok(Vec::new())
    );

    let drifted = "9999999999999999999999999999999999999999";
    let drifted_lock = format!(
        "[[package]]\nname = \"busbar-plane-models\"\nversion = \"1.6.0\"\n\
source = \"git+{LLM}?rev={drifted}#{drifted}\"\n\n\
[[package]]\nname = \"busbar-hook-ranking\"\nversion = \"1.6.0\"\n\
source = \"git+{RANKING}?branch=mr/tmp#{RANKING_REV}\"\n\n\
[[package]]\nname = \"busbar-secret-env\"\nversion = \"1.6.0\"\n\
source = \"git+https://github.com/GetBusbar/busbar-secret-env?rev={drifted}#{drifted}\"\n"
    );
    let findings = dist_lock_pin_findings(&manifest, &drifted_lock).expect("checks");
    assert_eq!(findings.len(), 3, "{findings:?}");
    assert!(findings[0].contains("manifest/lock drift"));
    assert!(findings[1].contains("not an exact 40-hex `?rev=<sha>#<sha>` pin"));
    assert!(findings[2].contains("unpinned plugin repo busbar-secret-env"));

    let missing_repo_lock = format!(
        "[[package]]\nname = \"busbar-plane-models\"\nversion = \"1.6.0\"\n\
source = \"git+{LLM}?rev={LLM_REV}#{LLM_REV}\"\n"
    );
    let missing = dist_lock_pin_findings(&manifest, &missing_repo_lock).expect("checks");
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(missing[0].contains("resolves no package from busbar-hook-ranking"));
}

#[test]
fn the_engine_urls_a_plugin_names_are_patched() {
    let manifest = "[dependencies]\n\
a = { git = \"https://github.com/GetBusbar/busbar.git\", rev = \"x\" }\n\
b = { git = \"https://github.com/getbusbar/busbar/\", rev = \"x\" }\n\
c = { git = \"https://github.com/GetBusbar/busbar-plugin-x\", rev = \"x\" }\n\
[patch.'https://github.com/GetBusbar/busbar']\n";
    let urls: Vec<String> = engine_urls([manifest].into_iter()).into_iter().collect();
    assert_eq!(
        urls,
        vec![
            "https://github.com/getbusbar/busbar".to_owned(),
            "https://github.com/GetBusbar/busbar".to_owned(),
        ]
    );
    let defaults: Vec<String> = engine_urls(["[package]\n"].into_iter())
        .into_iter()
        .collect();
    assert_eq!(
        defaults,
        vec![
            "https://github.com/GetBusbar/busbar".to_owned(),
            "https://github.com/GetBusbar/busbar".to_owned(),
        ]
    );
}

#[test]
fn the_patch_points_every_engine_crate_at_its_directory() {
    let urls: BTreeSet<String> = ["https://github.com/GetBusbar/busbar".to_owned()]
        .into_iter()
        .collect();
    let crates = vec![
        (
            "busbar-plugin-sdk".to_owned(),
            PathBuf::from("/builds/busbar/crates/busbar-plugin-sdk"),
        ),
        (
            "busbar-plugin-test".to_owned(),
            PathBuf::from("/builds/bus\"bar/crates/busbar-plugin-test"),
        ),
    ];
    assert_eq!(
        render_patch(&urls, &crates),
        "[patch.\"https://github.com/GetBusbar/busbar\"]\n\
\"busbar-plugin-sdk\" = { path = \"/builds/busbar/crates/busbar-plugin-sdk\" }\n\
\"busbar-plugin-test\" = { path = \"/builds/bus\\\"bar/crates/busbar-plugin-test\" }\n\n"
    );
}

#[test]
fn the_first_compiler_error_is_reported() {
    let cases = [
        (
            "\u{1b}[1m\u{1b}[31merror[E0308]\u{1b}[0m: mismatched types\nerror: could not compile `x`\n",
            "error[E0308]: mismatched types",
        ),
        (
            "   Compiling x v0.1.0\nsrc/lib.rs:3:5: error[E0425]: cannot find value `y`\n",
            "src/lib.rs:3:5: error[E0425]: cannot find value `y`",
        ),
        (
            "error: could not compile `x` (lib)\nerror: failed to select a version for `busbar-plugin-abi`\n",
            "error: failed to select a version for `busbar-plugin-abi`",
        ),
        ("warning: unused\n   Finished\n\n", "Finished"),
        ("", "no output"),
    ];
    for (log, want) in cases {
        assert_eq!(first_error(log), want, "{log:?}");
    }
    assert!(
        first_error(&format!("error: {}", "x".repeat(400)))
            .chars()
            .count()
            <= 300
    );
}

/// The fan-out's side effects as data.
#[derive(Default)]
struct FakeFleet {
    unreachable: Vec<&'static str>,
    check_hits: Vec<(&'static str, &'static str, &'static str)>,
    check_errors: Vec<(&'static str, &'static str)>,
    failing: Vec<&'static str>,
    compile_errors: Vec<&'static str>,
    compiled: Vec<String>,
    done: Vec<String>,
}

fn named(list: &[&str], repo: &str) -> bool {
    list.contains(&repo)
}

fn repo_of(dir: &Path) -> String {
    dir.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_owned()
}

impl Fleet for FakeFleet {
    fn checkout(&mut self, pin: &PluginPin) -> Result<PathBuf, String> {
        if named(&self.unreachable, &pin.repo) {
            return Err("fatal: could not read from remote repository".to_owned());
        }
        Ok(PathBuf::from("/work/src").join(&pin.repo))
    }

    fn check(&mut self, check: &str, dir: &Path) -> crate::Outcome {
        let repo = repo_of(dir);
        if self
            .check_errors
            .iter()
            .any(|(r, c)| *r == repo && *c == check)
        {
            return Err("cargo metadata failed".to_owned());
        }
        Ok(self
            .check_hits
            .iter()
            .filter(|(r, c, _)| *r == repo && *c == check)
            .map(|(_, _, hit)| (*hit).to_owned())
            .collect())
    }

    fn compile(&mut self, pin: &PluginPin, _dir: &Path) -> Result<Compiled, String> {
        self.compiled.push(pin.repo.clone());
        if named(&self.compile_errors, &pin.repo) {
            return Err("cargo: not found".to_owned());
        }
        if named(&self.failing, &pin.repo) {
            return Ok(Compiled::Failed(
                "error[E0061]: this function takes 2 arguments but 1 argument was supplied"
                    .to_owned(),
            ));
        }
        Ok(Compiled::Clean)
    }

    fn done(&mut self, dir: &Path) {
        self.done.push(repo_of(dir));
    }
}

fn pin(repo: &str) -> PluginPin {
    PluginPin {
        repo: repo.to_owned(),
        url: format!("https://github.com/GetBusbar/{repo}"),
        rev: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        crates: vec![repo.to_owned()],
    }
}

/// The decision table: (case, the fleet's facts, finding prefixes in order, rows' results).
#[test]
fn the_fleet_fails_per_plugin_and_goes_on() {
    let pins = vec![pin("busbar-a"), pin("busbar-b")];
    let cases: Vec<(&str, FakeFleet, Vec<&str>, Vec<&str>)> = vec![
        ("every plugin clean", FakeFleet::default(), vec![], vec!["OK", "OK"]),
        (
            "a plugin does not type-check",
            FakeFleet {
                failing: vec!["busbar-a"],
                ..FakeFleet::default()
            },
            vec!["fleet-compile: busbar-a@0123456789ab: does not type-check against this engine: error[E0061]"],
            vec!["FAIL", "OK"],
        ),
        (
            "a plugin cannot be fetched",
            FakeFleet {
                unreachable: vec!["busbar-b"],
                ..FakeFleet::default()
            },
            vec!["fleet-compile: busbar-b@0123456789ab: checkout of https://github.com/GetBusbar/busbar-b at"],
            vec!["OK", "FAIL"],
        ),
        (
            "a plugin check finds something",
            FakeFleet {
                check_hits: vec![("busbar-a", "plugin-rules", "Cargo.toml: a vendored tree")],
                ..FakeFleet::default()
            },
            vec!["fleet-compile: busbar-a@0123456789ab: plugin-rules: Cargo.toml: a vendored tree"],
            vec!["FAIL", "OK"],
        ),
        (
            "a plugin check cannot run",
            FakeFleet {
                check_errors: vec![("busbar-b", "no-host-link")],
                ..FakeFleet::default()
            },
            vec!["fleet-compile: busbar-b@0123456789ab: no-host-link could not run: cargo metadata failed"],
            vec!["OK", "FAIL"],
        ),
        (
            "cargo cannot run",
            FakeFleet {
                compile_errors: vec!["busbar-a"],
                ..FakeFleet::default()
            },
            vec!["fleet-compile: busbar-a@0123456789ab: cargo check could not run: cargo: not found"],
            vec!["FAIL", "OK"],
        ),
    ];
    for (case, mut fleet, want, results) in cases {
        let (findings, rows) = run_fleet(&pins, &mut fleet);
        assert_eq!(findings.len(), want.len(), "{case}: {findings:?}");
        for (finding, want) in findings.iter().zip(&want) {
            assert!(
                finding.starts_with(want),
                "{case}: `{finding}` is not `{want}...`"
            );
        }
        let got: Vec<&str> = rows.iter().map(|row| row.2).collect();
        assert_eq!(got, results, "{case}");
        assert_eq!(rows[0].0, "busbar-a", "{case}");
        // Every plugin that checked out was compiled and dropped: a failure never stops the fan-out.
        let fetched: Vec<String> = pins
            .iter()
            .filter(|pin| !named(&fleet.unreachable, &pin.repo))
            .map(|pin| pin.repo.clone())
            .collect();
        assert_eq!(fleet.compiled, fetched, "{case}");
        assert_eq!(fleet.done, fetched, "{case}");
    }
}

#[test]
fn fix1_a_multi_line_problem_stays_in_its_table_row() {
    let mut fleet = FakeFleet {
        check_hits: vec![("busbar-a", "plugin-rules", "a\r\nb\tc")],
        ..FakeFleet::default()
    };
    let (_, rows) = run_fleet(&[pin("busbar-a")], &mut fleet);
    assert!(!rows[0].3.contains(['\n', '\r', '\t']), "{:?}", rows[0].3);
}

#[test]
fn fix1_a_renamed_patch_row_pins_its_package() {
    let manifest =
        "[patch.crates-io]\nfoo2 = { package = \"foo\", git = \"https://g/foo\", rev = \"abc\" }\n";
    let file = lock_file(
        "Cargo.lock",
        lock(&[("foo", REGISTRY.to_owned())]),
        Some(manifest.to_owned()),
    );
    let findings = drift(&[file]).expect("the files parse").findings;
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].contains("foo resolves"), "{findings:?}");
}

#[test]
fn a_lock_that_ignored_the_patch_is_reported() {
    use super::fleet_pins::unpatched;
    let crates = [("busbar-plugin-sdk".to_owned(), PathBuf::from("/e/sdk"))];
    let tagged = "git+https://github.com/GetBusbar/busbar.git?tag=sdk-v1.0.0#0123";
    let found = unpatched(
        &lock(&[("busbar-plugin-sdk", tagged.to_owned())]),
        "Cargo.lock",
        &crates,
    );
    assert!(
        found.is_ok_and(|f| f.is_some_and(|f| f.contains("busbar-plugin-sdk resolved from git+"))),
        "a crate still from its tag is not this engine's"
    );
    let patched = "[[package]]\nname = \"busbar-plugin-sdk\"\nversion = \"1.0.0\"\n\n".to_owned()
        + &package("serde", REGISTRY);
    assert_eq!(unpatched(&patched, "Cargo.lock", &crates), Ok(None));
}

#[cfg(unix)]
#[test]
fn a_command_cut_off_takes_its_children_with_it() {
    use super::fleet_pins::run_bounded;
    use std::time::Duration;
    let late = scratch("bounded").join("late");
    let mut command = Command::new("sh");
    command
        .args(["-c", "(sleep 3; : > \"$0\") & wait"])
        .arg(&late);
    let ended = run_bounded(&mut command, Duration::from_secs(1)).expect("sh runs");
    assert!(ended.is_none(), "{ended:?}");
    std::thread::sleep(Duration::from_secs(4));
    assert!(!late.exists(), "the shell's child outlived the cut");
}

#[test]
fn the_work_directory_is_never_one_that_was_there() {
    use super::fleet_pins::fresh_work_dir;
    let base = scratch("work");
    let planted = base.join(format!("busbar-fleet-compile-{}-0", std::process::id()));
    std::fs::create_dir_all(planted.join(".cargo")).expect("planted dir");
    std::fs::write(planted.join(".cargo/config.toml"), "").expect("planted config");
    let work = fresh_work_dir(&base).expect("another name is free");
    assert_ne!(work, planted);
    assert_eq!(std::fs::read_dir(&work).expect("it exists").count(), 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&work).expect("metadata").permissions();
        assert_eq!(mode.mode() & 0o777, 0o700);
    }
}
