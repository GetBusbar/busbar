// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! REQUEST-PATH RATCHET (1.5.5 design principles, tmp/done/pm/designs/PRINCIPLES-155-CHECKS.md).
//!
//! Source-text ratchet over the production code of the request-path modules. Per entry it counts
//! the non-test lines that
//!   * spawn: contain `spawn(`, `spawn_blocking(` or `spawn_local(` (a task or thread hop),
//!   * lock: construct or name a std/tokio `Mutex<`, `RwLock<` (a lock shared between cores),
//!   * parse: call `from_slice(`, `from_str(`, `from_value(` or `to_value(` (a JSON parse or DOM
//!     build; the body is parsed once).
//! Each count has a CEILING equal to today's measured value (dev, 2026-11-24). A count above its
//! ceiling fails. A count below is fine; lower the ceiling in the same change so it cannot climb
//! back. The 1.5.5 target (XRAY-155 section 5) is written next to each ceiling: the ceilings only
//! go down. Counting rules (kept simple so they can be re-derived with awk): `.rs` files under the
//! path, skipping any `/tests/` directory and files named `test*`, `*_tests.rs` or `tests.rs`;
//! within a file, stop at the first `#[cfg(test)]` line; skip lines that start with `//`.
//! This is a count of text lines, a proxy for the per-request work counters in
//! `crates/busbar/src/tests/work_budget.rs`; it catches a new hop or lock before it is measured.

use std::fs;
use std::path::{Path, PathBuf};

/// (path under the repo root, spawn ceiling, lock ceiling, parse ceiling, 1.5.5 target).
const ENTRIES: &[(&str, usize, usize, usize, &str)] = &[
    // Request admission and body path. 1.5.5: spawn 0 (spawn per connection only), parse 0
    // outside the one head scan, locks only the O(1) ones of XRAY-155 section 4.
    ("crates/busbar-kernel/src/ingress", 0, 0, 0, "0/0/0"),
    ("crates/busbar-kernel/src/inbound", 0, 14, 0, "0/<=5/0"),
    ("crates/busbar-kernel/src/inbound.rs", 0, 1, 0, "0/<=1/0"),
    ("crates/busbar-kernel/src/limits", 0, 1, 1, "0/<=1/<=1"),
    ("crates/busbar-kernel/src/admission.rs", 0, 0, 0, "0/0/0"),
    ("crates/busbar-kernel/src/router.rs", 0, 0, 2, "0/0/0"),
    ("crates/busbar-kernel/src/retry", 0, 0, 0, "0/0/0"),
    ("crates/busbar-kernel/src/upstreams", 0, 0, 1, "0/0/0"),
    ("crates/busbar-kernel/src/session", 0, 2, 0, "0/0/0"),
    ("crates/busbar-kernel/src/state", 0, 1, 0, "0/<=1/0"),
    ("crates/busbar-kernel/src/store", 0, 2, 0, "0/<=3/0"),
    ("crates/busbar-kernel/src/ratelimit.rs", 0, 2, 0, "0/<=2/0"),
    ("crates/busbar-kernel/src/hooks", 0, 1, 0, "0/0/0"),
    // Auth, governance, audit: 1.5.5 had no per-request hop (one spawn_blocking only for an
    // auth plugin), governance maps sharded, no audit line on the data path.
    ("crates/busbar-kernel/src/auth", 1, 19, 12, "<=1/<=5/<=2"),
    (
        "crates/busbar-kernel/src/governance",
        1,
        51,
        18,
        "<=1/<=10/<=4",
    ),
    ("crates/busbar-kernel/src/audit", 0, 7, 2, "0/<=2/0"),
    ("crates/busbar-kernel/src/channels", 5, 14, 3, "0/0/0"),
    ("crates/busbar-kernel/src/connections", 0, 0, 12, "0/0/0"),
    ("crates/busbar-kernel/src/detached.rs", 1, 0, 0, "<=1/0/0"),
    // Outbound leg and sibling kernel crates.
    (
        "crates/busbar-core-connector/src",
        8,
        62,
        16,
        "<=2/<=10/<=2",
    ),
    ("crates/busbar-kernel-egress/src", 0, 5, 0, "0/<=2/0"),
    ("crates/busbar-kernel-breaker/src", 0, 3, 0, "0/<=3/0"),
    ("crates/busbar-kernel-audit/src", 0, 1, 28, "0/0/0"),
    ("crates/busbar-kernel-ledger/src", 0, 0, 13, "0/0/0"),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn collect(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    let Ok(read) = fs::read_dir(path) else { return };
    for entry in read.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if p.is_dir() {
            if name != "tests" {
                collect(&p, out);
            }
        } else if name.ends_with(".rs")
            && !name.starts_with("test")
            && !name.ends_with("_tests.rs")
            && name != "tests.rs"
        {
            out.push(p);
        }
    }
}

fn count(path: &Path) -> (usize, usize, usize) {
    let mut files = Vec::new();
    collect(path, &mut files);
    let (mut spawn, mut lock, mut parse) = (0, 0, 0);
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        let (s, l, p) = count_text(&text);
        spawn += s;
        lock += l;
        parse += p;
    }
    (spawn, lock, parse)
}

/// The counting rule over one file's text: (spawn, lock, parse) lines.
fn count_text(text: &str) -> (usize, usize, usize) {
    let (mut spawn, mut lock, mut parse) = (0, 0, 0);
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("#[cfg(test)]") {
            break;
        }
        if t.starts_with("//") {
            continue;
        }
        if ["spawn(", "spawn_blocking(", "spawn_local("]
            .iter()
            .any(|p| line.contains(p))
        {
            spawn += 1;
        }
        if ["Mutex<", "RwLock<", "Mutex::new(", "RwLock::new("]
            .iter()
            .any(|p| line.contains(p))
        {
            lock += 1;
        }
        if ["from_slice(", "from_str(", "from_value(", "to_value("]
            .iter()
            .any(|p| line.contains(p))
        {
            parse += 1;
        }
    }
    (spawn, lock, parse)
}

#[test]
fn request_path_hops_locks_and_parses_never_rise() {
    let root = root();
    let mut over = Vec::new();
    for (path, max_spawn, max_lock, max_parse, target) in ENTRIES {
        let full = root.join(path);
        assert!(
            full.exists(),
            "{path}: listed in ENTRIES but missing; update the list"
        );
        let (spawn, lock, parse) = count(&full);
        println!(
            "REQUEST-PATH {path} spawn={spawn}/{max_spawn} lock={lock}/{max_lock} \
             parse={parse}/{max_parse} (1.5.5 target {target})"
        );
        for (what, got, max) in [
            ("spawn", spawn, max_spawn),
            ("lock", lock, max_lock),
            ("parse", parse, max_parse),
        ] {
            if got > *max {
                over.push(format!(
                    "{path}: {what} = {got}, ceiling {max} (1.5.5 target {target}); a new hop, \
                     shared lock or JSON parse on the request path is not allowed, remove it or \
                     move it off the path"
                ));
            }
        }
    }
    assert!(
        over.is_empty(),
        "request-path ratchet rose:\n{}",
        over.join("\n")
    );
}

// Self-tests of the counting rule: the gauge must count what it says it counts.

#[test]
fn a_byte_append_or_copy_is_not_a_parse() {
    let text = "fn f(buf: &mut Vec<u8>, dst: &mut [u8], src: &[u8]) {\n\
                    buf.extend_from_slice(src);\n\
                    dst.copy_from_slice(src);\n\
                    dst.clone_from_slice(src);\n\
                }\n";
    assert_eq!(
        count_text(text).2,
        0,
        "extend_from_slice / copy_from_slice / clone_from_slice append or copy bytes and parse nothing"
    );
}

#[test]
fn a_json_parse_is_one_parse() {
    let text = "let v: Value = serde_json::from_slice(&body)?;\n\
                let w = json::from_str(s)?;\n\
                let d = to_value(&x)?;\n\
                buf.extend_from_slice(head); let x = json::from_slice(&buf)?;\n";
    assert_eq!(
        count_text(text).2,
        4,
        "each line holding a whole-word parse call is one parse, a byte append beside it does not hide it"
    );
}

#[test]
fn a_cfg_naming_test_on_a_module_stops_the_scan() {
    let unix = "fn run() { tokio::spawn(work()); }\n\
                #[cfg(all(test, unix))]\n\
                mod tests {\n\
                    fn t() { let mut c = command.spawn().expect(\"spawn\"); }\n\
                }\n";
    assert_eq!(
        count_text(unix).0,
        1,
        "a spawn inside #[cfg(all(test, unix))] mod tests is test code"
    );
    let any = "fn run() { tokio::spawn(work()); }\n\
               #[cfg(any(test, feature = \"test-support\"))]\n\
               #[allow(dead_code)]\n\
               pub(crate) mod support {\n\
                   fn t() { tokio::spawn(other()); }\n\
               }\n";
    assert_eq!(
        count_text(any).0,
        1,
        "a spawn inside #[cfg(any(test, ..))] mod is test code"
    );
}

#[test]
fn a_cfg_naming_test_on_one_item_does_not_stop_the_scan() {
    // These shapes are on dev (busbar-kernel-egress/src/select.rs:16, state/admission_gate.rs:72,
    // governance/batch/seam.rs:83): production code follows each, so the scan must go on.
    let text = "#[cfg(any(test, feature = \"test-support\"))]\n\
                mod test_support;\n\
                #[cfg(all(test, feature = \"loom\"))]\n\
                const SPINS: u32 = 1;\n\
                #[cfg(not(test))]\n\
                mod real {\n\
                    fn f() { tokio::spawn(work()); }\n\
                }\n\
                struct Gate { turn: Mutex<()> }\n";
    assert_eq!(
        count_text(text),
        (1, 1, 0),
        "an out-of-line mod, a gated item and a not(test) block hide no production line"
    );
}
