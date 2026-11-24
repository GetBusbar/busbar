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

/// Functions that reach no backend primitive, so need no gate.
const UNGATED: [(&str, &str); 5] = [
    ("module_version", "a constant string"),
    ("supports", "a table of algorithm names"),
    (
        "self_test",
        "the self-test itself, run by power_on's own thread",
    ),
    ("ca_used_as_end_entity", "matches a rustls error value"),
    (
        "install",
        "moves a ticketer made behind the gate into a config",
    ),
];

/// Functions that reach no backend primitive, named by the exact `{file}: pub fn {name}` the scan
/// reports, so a function of the same name elsewhere that reaches the backend is still caught.
const UNGATED_AT: [(&str, &str); 3] = [
    (
        "src/lib.rs: pub fn digest",
        "work::digest, a test-support counter bumped by hashes already behind the gate",
    ),
    (
        "src/lib.rs: pub fn bytes",
        "work::bytes, a test-support counter bumped by hashes already behind the gate",
    ),
    (
        "src/lib.rs: pub fn read",
        "work::read, loads the test-support digest counters",
    ),
];

/// Every `pub fn` with a body of its own (rustfmt layout: the signature's last line ends in `{`)
/// and whether its first line is the gate.
fn functions(source: &str) -> Vec<(String, bool)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_start();
        if let Some(rest) = line.strip_prefix("pub fn ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let mut j = i;
            while j < lines.len() {
                let l = lines[j].trim_end();
                if l.ends_with('{') {
                    let gated = lines
                        .get(j + 1)
                        .is_some_and(|next| next.trim() == "crate::power_on::gate();");
                    out.push((name.clone(), gated));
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

#[test]
fn every_facade_entry_to_the_backend_waits_for_the_power_on_self_test() {
    let mut missing = Vec::new();
    let mut seen = 0;
    for (file, source) in SOURCES {
        for (name, gated) in functions(source) {
            seen += 1;
            let at = format!("{file}: pub fn {name}");
            let exempt =
                UNGATED.iter().any(|(n, _)| *n == name) || UNGATED_AT.iter().any(|(n, _)| *n == at);
            if !gated && !exempt {
                missing.push(at);
            }
            assert!(
                !(gated && exempt),
                "{file}: pub fn {name} is gated and also listed as needing no gate"
            );
        }
    }
    assert!(seen > 50, "the scan found only {seen} functions");
    assert!(
        missing.is_empty(),
        "these facade functions can reach the backend before the power-on self-test has \
         passed: {missing:#?}"
    );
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
