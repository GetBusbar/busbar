// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #172 with the self-test beside the start (option A, SPEED-BOOT): no crypto call reaches the
//! backend before the power-on self-test has passed. Every `pub fn` of the facade's modules that
//! can reach the backend holds its caller at `crate::power_on::gate()` as its first statement; the
//! few that cannot are named here, each with its reason.

use std::collections::BTreeMap;
use std::path::Path;

/// Source files no shipped build compiles, each with what it is. They reach the backend through the
/// facade alone: naming the backend crate in one fails the scan.
const TEST_ONLY: [(&str, &str); 3] = [
    ("src/conformance.rs", "the `conformance` feature's suite"),
    ("src/testing.rs", "the `test-support` feature"),
    (
        "src/testing/cert.rs",
        "the `test-support` feature's certificates",
    ),
];

/// Every other `.rs` file under `src/` but the unit tests (`*_tests.rs`), by its path from the
/// crate: a new facade file is scanned without being listed.
fn sources() -> BTreeMap<String, String> {
    fn walk(dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let file = path.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap();
                let file = file.to_str().unwrap().replace('\\', "/");
                if !file.ends_with("_tests.rs") {
                    out.insert(file, std::fs::read_to_string(&path).unwrap());
                }
            }
        }
    }
    let mut all = BTreeMap::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    for (file, what) in TEST_ONLY {
        let source = all
            .remove(file)
            .unwrap_or_else(|| panic!("{file} ({what}) is listed as test-only but is not there"));
        assert!(
            !source.contains("use busbar_crypto_backend"),
            "{file} ({what}) reaches the backend beside the facade"
        );
    }
    all
}

/// Functions that reach no backend primitive, so need no gate, each keyed by the exact
/// `{file}: {module path}::{name}` the scan reads, so that a function of the same name in another
/// file or module that does reach the backend is still caught.
const UNGATED: [(&str, &str); 27] = [
    ("src/dtls.rs: der", "reads a minted certificate's DER"),
    ("src/dtls.rs: handle", "reads a minted certificate's handle"),
    ("src/power_on.rs: start", "starts the self-test"),
    ("src/power_on.rs: passed", "waits for the self-test itself"),
    ("src/signer.rs: as_str", "a constant string"),
    (
        "src/signer.rs: signing_key",
        "borrows a key made behind the gate",
    ),
    (
        "src/verification.rs: is_unavailable",
        "matches an error value",
    ),
    (
        "src/verification.rs: new",
        "borrows the caller's authority check",
    ),
    (
        "src/verification.rs: unrestricted",
        "borrows a constant authority check",
    ),
    (
        "src/tls/write_progress.rs: output_plan",
        "constant storage limits",
    ),
    (
        "src/tls/write_progress.rs: configure_client",
        "sets storage limits on a config",
    ),
    (
        "src/tls/write_progress.rs: configure_server",
        "sets storage limits on a config",
    ),
    (
        "src/tls/write_progress.rs: client_plan",
        "reads a config's storage limits",
    ),
    (
        "src/tls/write_progress.rs: server_plan",
        "reads a config's storage limits",
    ),
    (
        "src/tls/write_progress.rs: enable",
        "turns on a session's output counters",
    ),
    (
        "src/tls/write_progress.rs: output_backing_bytes",
        "adds two storage limits",
    ),
    (
        "src/tls/write_progress.rs: output_retired",
        "acts on an established session, whose config was made behind the gate",
    ),
    (
        "src/tls/write_progress.rs: queue_key_update_answer",
        "acts on an established session, whose config was made behind the gate",
    ),
    (
        "src/tls/write_progress.rs: snapshot",
        "reads a session's output counters",
    ),
    ("src/lib.rs: module_version", "a constant string"),
    ("src/lib.rs: supports", "a table of algorithm names"),
    (
        "src/lib.rs: self_test",
        "the self-test itself, run by power_on's own thread",
    ),
    (
        "src/lib.rs: work::digest",
        "a test-support counter bumped by hashes already behind the gate",
    ),
    (
        "src/lib.rs: work::bytes",
        "a test-support counter bumped by hashes already behind the gate",
    ),
    (
        "src/lib.rs: work::read",
        "loads the test-support digest counters",
    ),
    (
        "src/tls.rs: ca_used_as_end_entity",
        "matches a rustls error value",
    ),
    (
        "src/tls/tickets.rs: install",
        "moves a ticketer made behind the gate into a config",
    ),
];

/// The module a `mod <name> {` line opens (any visibility), if it is one.
fn opened_module(line: &str) -> Option<String> {
    let rest = line.strip_prefix("pub ").unwrap_or(line);
    let rest = match rest.strip_prefix("pub(") {
        Some(r) => r.split_once(") ")?.1,
        None => rest,
    };
    let name = rest.strip_prefix("mod ")?.strip_suffix(" {")?;
    name.chars()
        .all(|c| c.is_alphanumeric() || c == '_')
        .then(|| name.to_owned())
}

/// Every `pub fn` with a body of its own (rustfmt layout: the signature's last line ends in `{`),
/// named by its inline module path (`work::digest`; a file's top level adds nothing), and whether
/// its first statement is the gate, alone or first in a `#[cfg(..)]` block that opens the body (the
/// feature that makes it reach the backend). A module opens at `mod <name> {` and closes at the `}` with its
/// indentation.
fn functions(source: &str) -> Vec<(String, bool)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut modules: Vec<(String, usize)> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let indent = lines[i].len() - lines[i].trim_start().len();
        let line = lines[i].trim_start();
        if line.trim_end() == "}" && modules.last().is_some_and(|(_, at)| *at == indent) {
            modules.pop();
        } else if let Some(module) = opened_module(line.trim_end()) {
            modules.push((module, indent));
        } else if let Some(rest) = line.strip_prefix("pub fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let path = modules
                .iter()
                .map(|(m, _)| m.as_str())
                .chain([name.as_str()])
                .collect::<Vec<_>>()
                .join("::");
            let mut j = i;
            while j < lines.len() {
                let l = lines[j].trim_end();
                if l.ends_with('{') {
                    let mut body = lines[j + 1..].iter().map(|next| next.trim());
                    let mut first = body.next();
                    if first.is_some_and(|l| l.starts_with("#[cfg(")) && body.next() == Some("{") {
                        first = body.next();
                    }
                    let gated = first == Some("crate::power_on::gate();");
                    out.push((path, gated));
                    break;
                }
                if l.ends_with(';') || l.ends_with('}') {
                    break;
                }
                j += 1;
            }
            i = j;
        }
        i += 1;
    }
    out
}

/// The functions of `file` that are neither gated nor listed in [`UNGATED`]; and how many the scan
/// found.
fn missing(file: &str, source: &str) -> (Vec<String>, usize) {
    let found = functions(source);
    let mut missing = Vec::new();
    for (path, gated) in &found {
        let key = format!("{file}: {path}");
        let exempt = UNGATED.iter().any(|(k, _)| *k == key);
        if !gated && !exempt {
            missing.push(format!("{file}: pub fn {path}"));
        }
        assert!(
            !(*gated && exempt),
            "{file}: pub fn {path} is gated and also listed as needing no gate"
        );
    }
    (missing, found.len())
}

#[test]
fn every_facade_entry_to_the_backend_waits_for_the_power_on_self_test() {
    let mut all = Vec::new();
    let mut seen = 0;
    let sources = sources();
    for (file, source) in &sources {
        let (missing, found) = missing(file, source);
        all.extend(missing);
        seen += found;
    }
    assert!(seen > 50, "the scan found only {seen} functions");
    assert!(
        all.is_empty(),
        "these facade functions can reach the backend before the power-on self-test has \
         passed: {all:#?}"
    );
    for (key, _) in UNGATED {
        let (file, path) = key.split_once(": ").unwrap();
        let source = &sources[file];
        assert!(
            functions(source).iter().any(|(p, _)| p == path),
            "{key} is listed as needing no gate but the scan finds no such function"
        );
    }
}

#[test]
fn the_scan_tells_a_gated_function_from_an_ungated_one() {
    let source = "pub fn a(x: &[u8; 4]) -> [u8; 4] {\n    crate::power_on::gate();\n    *x\n}\n\
                  pub fn b(\n    x: u8,\n) -> u8 {\n    x\n}\n";
    assert_eq!(
        functions(source),
        vec![("a".to_owned(), true), ("b".to_owned(), false)]
    );
    let source = "pub fn c() {\n    #[cfg(feature = \"x\")]\n    {\n        crate::power_on::gate();\n    }\n}\n\
                  pub fn d() {\n    #[cfg(feature = \"x\")]\n    {\n        b::x();\n        crate::power_on::gate();\n    }\n}\n";
    assert_eq!(
        functions(source),
        vec![("c".to_owned(), true), ("d".to_owned(), false)]
    );
}

/// The files the scan once left out, each of which reaches the backend.
#[test]
fn the_scan_reads_every_facade_file() {
    let sources = sources();
    for file in [
        "src/dtls.rs",
        "src/lib.rs",
        "src/signer.rs",
        "src/tls/tickets.rs",
        "src/verification.rs",
    ] {
        assert!(sources.contains_key(file), "{file} is not scanned");
    }
}

/// The exemption `src/lib.rs: work::bytes` covers only the counter: a `pub fn bytes` in another
/// module of the same file that reaches the backend without the gate is reported.
#[test]
fn an_exemption_covers_only_its_own_module() {
    let source = "pub mod work {\n    pub fn bytes(len: usize) {\n        let _ = len;\n    }\n}\n\
                  pub mod link {\n    pub fn bytes(n: usize) -> Vec<u8> {\n        b::random(n)\n    }\n}\n\
                  pub fn bytes(n: usize) -> Vec<u8> {\n    b::random(n)\n}\n";
    assert_eq!(
        functions(source),
        vec![
            ("work::bytes".to_owned(), false),
            ("link::bytes".to_owned(), false),
            ("bytes".to_owned(), false),
        ]
    );
    assert_eq!(
        missing("src/lib.rs", source).0,
        vec![
            "src/lib.rs: pub fn link::bytes".to_owned(),
            "src/lib.rs: pub fn bytes".to_owned(),
        ]
    );
}
