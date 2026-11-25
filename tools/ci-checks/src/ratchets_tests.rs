// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests of the nightly ratchets: each one's decision is a pure function of its facts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

use super::binary_size::{
    compare, crate_of, decode, elf_arch, family_key, fn_name, parse_insn, parse_table, Arch, Insn,
    Measured, Tolerance, Walk,
};

// ---- size ------------------------------------------------------------------------------------------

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
