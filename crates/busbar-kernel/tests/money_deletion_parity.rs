// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test parity of the money deletion (designer 1A-SWITCH, DEL-2 BLOCKER A; freeze bar 8).
//!
//! `tools/money-deletion/d1-d5.sh` deletes the custody pipeline's files whole (every `rm_file`
//! line), and DEL-SELECTED step 2 deletes `unit_checkpoint_{selected,cost,size}_tests.rs`. Every test
//! fn in those files has ONE row in `tools/money-deletion/parity.tsv`: `ported <file>::<fn>` (a test
//! that exists outside the deleted files) or `retired: mechanism <the deleted mechanism>`. A row
//! still marked `PORT?` is an open question and fails here. The script runs the same check and
//! refuses to delete while it fails. A test deleted from a file that stays (DEL-SELECTED step 2,
//! the script's MANUAL cuts) has its row in `tools/money-deletion/parity-partial.tsv`.
//!
//! The guard checks completeness against BASE, not against the tip's tree: `tools/money-deletion/base-tests.tsv`
//! (FROZEN, written by `tools/money-deletion/base-tests.sh` from the deletion commits' parents) lists every
//! test fn of every file the deletion removed a test from, as it stood before. Each one is still a test of its file
//! at the tip or has a row in one of the two tables; a deleted file's tests are read from that list once the file
//! is gone, so a deleted test with no row is red.
//!
//! The last test keeps the switch's red markers out of the money tests: a test the switch
//! turned green is green on the frozen branch, and its comment must say what it proves, not
//! that it once failed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// The table, beside the script.
const TABLE: &str = "tools/money-deletion/parity.tsv";
/// The deletion script whose `rm_file` lines name the deleted files.
const SCRIPT: &str = "tools/money-deletion/d1-d5.sh";
/// Deleted by DEL-SELECTED step 2, not by the script: in the table all the same.
const EXTRA: &[&str] = &[
    "crates/busbar-kernel/src/governance/tests/unit_checkpoint_selected_tests.rs",
    "crates/busbar-kernel/src/governance/tests/unit_checkpoint_cost_tests.rs",
    "crates/busbar-kernel/src/governance/tests/unit_checkpoint_size_tests.rs",
];
/// Tests deleted outside the whole-file set (DEL-SELECTED step 2's from kept files, the script's
/// MANUAL cuts inside kept files): one row each, the same verdicts.
const PARTIAL: &str = "tools/money-deletion/parity-partial.tsv";
/// The FROZEN list: `<file> <base sha> <line at base> <fn>`, one line per test fn a file the deletion
/// removed a test from held before that deletion.
const BASE: &str = "tools/money-deletion/base-tests.tsv";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> Option<String> {
    std::fs::read_to_string(root().join(rel)).ok()
}

/// The files the deletion removes whole: the script's `rm_file` paths (`$K` and `$R` expanded),
/// then [`EXTRA`].
fn deleted_paths() -> Vec<String> {
    let script = read(SCRIPT).expect("tools/money-deletion/d1-d5.sh is in the tree");
    let mut out = Vec::new();
    for line in script.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("rm_file ") else {
            continue;
        };
        let path = rest
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"');
        let path = path
            .replace("$K/", "crates/busbar-kernel/src/")
            .replace("$R/", "crates/busbar/src/root/");
        if path.is_empty() || path.contains('$') {
            continue;
        }
        out.push(path);
    }
    assert!(
        out.len() > 30,
        "read {} rm_file paths from {SCRIPT}",
        out.len()
    );
    out.extend(EXTRA.iter().map(|p| String::from(*p)));
    out
}

/// The names of the `#[test]` / `#[tokio::test]` fns of a source text.
fn test_fns(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut armed = false;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("#[test]") || t.starts_with("#[tokio::test") {
            armed = true;
            continue;
        }
        if !armed {
            continue;
        }
        if t.is_empty() || t.starts_with("#[") || t.starts_with("//") {
            continue;
        }
        if let Some(at) = t.find("fn ") {
            let name: String = t[at + 3..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            out.push(name);
        }
        armed = false;
    }
    out
}

/// One row of the table: (old file, old fn) -> verdict.
fn table() -> BTreeMap<(String, String), String> {
    let text = read(TABLE).expect("tools/money-deletion/parity.tsv is in the tree");
    let mut rows = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert!(
            cols.len() >= 4,
            "{TABLE}:{}: want <old file> <line> <fn> <verdict> [note]",
            n + 1
        );
        let key = (String::from(cols[0]), String::from(cols[2]));
        let dup = rows.insert(key, String::from(cols[3]));
        assert!(
            dup.is_none(),
            "{TABLE}:{}: a second row for {}::{}",
            n + 1,
            cols[0],
            cols[2]
        );
    }
    rows
}

/// The frozen list's lines: (file, fn, "<base sha>:<line>"), in file order.
fn base_list() -> Vec<(String, String, String)> {
    let text = read(BASE).expect("tools/money-deletion/base-tests.tsv is in the tree");
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert!(
            cols.len() == 4 && !cols[3].is_empty(),
            "{BASE}:{}: want <file> <base sha> <line at base> <fn>",
            n + 1
        );
        out.push((
            String::from(cols[0]),
            String::from(cols[3]),
            format!("{}:{}", cols[1], cols[2]),
        ));
    }
    out
}

/// The (old file, old fn) keys of a table's rows.
fn row_keys(rel: &str) -> BTreeSet<(String, String)> {
    let text = read(rel).unwrap_or_else(|| panic!("{rel} is in the tree"));
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('\t').collect();
            (cols.len() >= 4).then(|| (String::from(cols[0]), String::from(cols[2])))
        })
        .collect()
}

#[test]
fn every_test_of_the_frozen_base_list_is_still_in_its_file_or_has_a_row() {
    let base = base_list();
    assert!(base.len() > 1000, "read {} lines from {BASE}", base.len());
    let mut rows = row_keys(TABLE);
    rows.extend(row_keys(PARTIAL));
    let mut faults = String::new();

    // Every file the whole-file table names is in the frozen list (the list covers the table).
    let listed: BTreeSet<&str> = base.iter().map(|(file, _, _)| file.as_str()).collect();
    let tabled: BTreeSet<String> = row_keys(TABLE).into_iter().map(|(file, _)| file).collect();
    for file in &tabled {
        if !listed.contains(file.as_str()) {
            writeln!(faults, "{TABLE} names {file}, which {BASE} does not list").unwrap();
        }
    }

    let mut tip: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (file, name, at) in &base {
        let fns = tip.entry(file.as_str()).or_insert_with(|| {
            read(file)
                .map(|t| test_fns(&t).into_iter().collect())
                .unwrap_or_default()
        });
        if fns.contains(name) || rows.contains(&(file.clone(), name.clone())) {
            continue;
        }
        writeln!(
            faults,
            "no row: {file}::{name} (a test at {at}, not in the file at the tip)"
        )
        .unwrap();
    }
    assert!(
        faults.is_empty(),
        "money deletion parity against the frozen base ({BASE}):\n{faults}"
    );
}

#[test]
fn every_test_the_deletion_removes_has_a_row_and_every_port_exists() {
    let deleted = deleted_paths();
    let deleted_set: BTreeSet<&str> = deleted.iter().map(String::as_str).collect();
    let rows = table();
    let base = base_list();
    let partial = row_keys(PARTIAL);
    let mut faults = String::new();

    // Every test fn of a deleted file has a row: read from the file while it is in the tree, and
    // from the frozen base list once it is gone (never skipped). A frozen test cut before its file
    // went (DEL-SELECTED step 2, LEGACY) may have its row in the partial table instead.
    let mut present: BTreeSet<(String, String)> = BTreeSet::new();
    for path in &deleted {
        let (names, from_base): (Vec<String>, bool) = match read(path) {
            Some(text) => (test_fns(&text), false),
            None => (
                base.iter()
                    .filter(|(file, _, _)| file == path)
                    .map(|(_, name, _)| name.clone())
                    .collect(),
                true,
            ),
        };
        for name in names {
            let key = (path.clone(), name.clone());
            if !rows.contains_key(&key) && !(from_base && partial.contains(&key)) {
                writeln!(faults, "no row: {path}::{name}").unwrap();
            }
            present.insert((path.clone(), name));
        }
    }

    let mut port_tests: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ((old, name), verdict) in &rows {
        // A row names a deleted file, and a test fn of it (in the tree, or in the frozen list).
        if !deleted_set.contains(old.as_str()) {
            writeln!(
                faults,
                "row for a file the deletion does not remove: {old}::{name}"
            )
            .unwrap();
        } else if !present.contains(&(old.clone(), name.clone())) {
            writeln!(faults, "row for a test that is not in {old}: {name}").unwrap();
        }
        if let Some(rest) = verdict.strip_prefix("ported ") {
            let target = rest.split_whitespace().next().unwrap_or("");
            let Some((file, port)) = target.rsplit_once("::") else {
                writeln!(
                    faults,
                    "{old}::{name}: ported names no <file>::<fn>: {verdict}"
                )
                .unwrap();
                continue;
            };
            if deleted_set.contains(file) {
                writeln!(faults, "{old}::{name}: its port {file} is deleted too").unwrap();
                continue;
            }
            let fns = port_tests.entry(String::from(file)).or_insert_with(|| {
                read(file)
                    .map(|t| test_fns(&t).into_iter().collect())
                    .unwrap_or_default()
            });
            if !fns.contains(port) {
                writeln!(
                    faults,
                    "{old}::{name}: port {file}::{port} is not a test in the tree ({verdict})"
                )
                .unwrap();
            }
        } else if let Some(why) = verdict.strip_prefix("retired: mechanism ") {
            if why.trim().is_empty() {
                writeln!(
                    faults,
                    "{old}::{name}: retired without the mechanism it tested"
                )
                .unwrap();
            }
        } else {
            writeln!(faults, "{old}::{name}: not ported nor retired: {verdict}").unwrap();
        }
    }
    assert!(
        faults.is_empty(),
        "money deletion parity ({TABLE}):\n{faults}"
    );
}

#[test]
fn every_test_deleted_from_a_kept_file_has_a_row_and_every_port_exists() {
    let deleted = deleted_paths();
    let deleted_set: BTreeSet<&str> = deleted.iter().map(String::as_str).collect();
    let whole = table();
    let text = read(PARTIAL).expect("tools/money-deletion/parity-partial.tsv is in the tree");
    let mut faults = String::new();
    let mut seen = BTreeSet::new();
    let mut port_tests: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rows = 0;
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        rows += 1;
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            writeln!(
                faults,
                "{PARTIAL}:{}: want <old file> <line> <fn> <verdict> [note]",
                n + 1
            )
            .unwrap();
            continue;
        }
        let (old, name, verdict) = (cols[0], cols[2], cols[3]);
        if !seen.insert((old, name)) {
            writeln!(
                faults,
                "{PARTIAL}:{}: a second row for {old}::{name}",
                n + 1
            )
            .unwrap();
        }
        if whole.contains_key(&(String::from(old), String::from(name))) {
            writeln!(faults, "{old}::{name}: also a row of {TABLE}").unwrap();
        }
        if let Some(rest) = verdict.strip_prefix("ported ") {
            let target = rest.split_whitespace().next().unwrap_or("");
            let Some((file, port)) = target.rsplit_once("::") else {
                writeln!(
                    faults,
                    "{old}::{name}: ported names no <file>::<fn>: {verdict}"
                )
                .unwrap();
                continue;
            };
            if deleted_set.contains(file) {
                writeln!(faults, "{old}::{name}: its port {file} is deleted too").unwrap();
                continue;
            }
            let fns = port_tests.entry(String::from(file)).or_insert_with(|| {
                read(file)
                    .map(|t| test_fns(&t).into_iter().collect())
                    .unwrap_or_default()
            });
            if !fns.contains(port) {
                writeln!(
                    faults,
                    "{old}::{name}: port {file}::{port} is not a test in the tree"
                )
                .unwrap();
            }
        } else if let Some(why) = verdict.strip_prefix("retired: mechanism ") {
            if why.trim().is_empty() {
                writeln!(
                    faults,
                    "{old}::{name}: retired without the mechanism it tested"
                )
                .unwrap();
            }
        } else {
            writeln!(faults, "{old}::{name}: not ported nor retired: {verdict}").unwrap();
        }
    }
    assert!(rows > 60, "read {rows} rows from {PARTIAL}");
    assert!(
        faults.is_empty(),
        "money deletion parity ({PARTIAL}):\n{faults}"
    );
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if name != "target" {
                walk(&p, out);
            }
        } else if name.ends_with(".rs") {
            out.push(p);
        }
    }
}

#[test]
fn no_money_test_still_carries_a_red_marker() {
    // Spelled in two halves so this file never matches itself.
    let markers = [
        ["red until ", "the switch"].concat(),
        ["red on ", "dev"].concat(),
    ];
    let mut files = Vec::new();
    for dir in ["crates/busbar-kernel", "crates/busbar"] {
        walk(&root().join(dir), &mut files);
    }
    assert!(files.len() > 100, "walked {} files", files.len());
    let mut hits = String::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        for (n, line) in text.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            if markers.iter().any(|m| starts_a_word(&lower, m)) {
                writeln!(hits, "{}:{}: {}", f.display(), n + 1, line.trim()).unwrap();
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a test the switch turned green still says it is red; say what it proves instead:\n{hits}"
    );
}

/// Whether `marker` occurs in `line` at the start of a word: inside a longer word ("retired on
/// dev", say) it is no marker.
fn starts_a_word(line: &str, marker: &str) -> bool {
    line.match_indices(marker).any(|(at, _)| {
        !line[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}
