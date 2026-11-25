// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #172 with the self-test beside the start (option A, SPEED-BOOT): no crypto call reaches the
//! backend before the power-on self-test has passed. Every `pub fn` of the facade's modules that
//! can reach the backend holds its caller at `crate::power_on::gate()` as its first statement; the
//! few that cannot are named here, each with its reason.

const SOURCES: [(&str, &str); 3] = [
    ("src/lib.rs", include_str!("../src/lib.rs")),
    ("src/tls.rs", include_str!("../src/tls.rs")),
    ("src/tls/tickets.rs", include_str!("../src/tls/tickets.rs")),
];

/// Functions that reach no backend primitive, so need no gate, each keyed by the exact
/// `{file}: {module path}::{name}` the scan reads, so that a function of the same name in another
/// file or module that does reach the backend is still caught.
const UNGATED: [(&str, &str); 8] = [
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
/// its first line is the gate. A module opens at `mod <name> {` and closes at the `}` with its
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
                    let gated = lines
                        .get(j + 1)
                        .is_some_and(|next| next.trim() == "crate::power_on::gate();");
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
    for (file, source) in SOURCES {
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
        let source = SOURCES.iter().find(|(f, _)| *f == file).unwrap().1;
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
