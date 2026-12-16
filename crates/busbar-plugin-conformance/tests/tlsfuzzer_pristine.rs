// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLSfuzzer runs pristine against busbar-host's production TLS listener (owner rulings M4; K-AUDIT-tls):
//! every applicable upstream script with every probe, no `-e`/`-x` reaching a script, upstream's own
//! exclusions stripped, and every exclusion in testing/conformance/tlsfuzzer-applicability.tsv carrying its reason.

use std::fs;
use std::path::PathBuf;

fn conformance(file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join(file);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn code(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect()
}

fn options_of(text: &str, marker: &str) -> Vec<String> {
    let lines = code(text);
    let at = lines
        .iter()
        .position(|l| l.contains(marker))
        .unwrap_or_else(|| panic!("no invocation holding {marker}"));
    let mut call = String::new();
    for l in &lines[at..] {
        call.push_str(l.trim_end_matches('\\'));
        call.push(' ');
        if !l.trim_end().ends_with('\\') {
            break;
        }
    }
    let after = &call[call.find(marker).expect("marker") + marker.len()..];
    after
        .split_whitespace()
        .take_while(|w| !w.starts_with('>') && *w != "2>&1;")
        .filter(|w| w.starts_with('-'))
        .map(|w| w.split('=').next().unwrap_or(w).to_string())
        .collect()
}

fn rows<'a>(table: &'a str, kind: &str, key: &str) -> Vec<Vec<&'a str>> {
    code(table)
        .into_iter()
        .map(|row| row.split('\t').collect::<Vec<_>>())
        .filter(|f| f.len() == 5 && f[0] == kind && f[1] == key)
        .collect()
}

#[test]
fn tlsfuzzer_runs_every_probe_of_every_applicable_script() {
    let text = conformance("tlsfuzzer.sh") + &conformance("tlsfuzzer-deal.sh");
    for opt in options_of(&text, "\"scripts/$name\"") {
        assert!(
            ["-h", "-p", "-k", "-c", "-n"].contains(&opt.as_str()),
            "a TLSfuzzer script is run with {opt}: no probe is excluded or expected to fail (M4)"
        );
    }
    assert!(
        text.contains(r#"IN("-e", "-x", "-X", "--exc", "-h", "-p")"#),
        "upstream's per-script exclusions and expected failures are stripped"
    );
    assert!(
        text.contains("tests/tlslite-ng.json"),
        "the selection is upstream's own metadata"
    );
}

#[test]
fn every_tlsfuzzer_exclusion_has_its_reason() {
    let table = conformance("tlsfuzzer-applicability.tsv");
    let mut profiles = Vec::new();
    for row in code(&table).into_iter().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = row.split('\t').collect();
        let columns = if f[0] == "probe" || f[0] == "check" {
            6
        } else {
            5
        };
        assert_eq!(f.len(), columns, "{columns} columns: {row}");
        let reason = f[columns - 1].trim();
        match f[0] {
            "profile" => {
                profiles.push(f[1].parse::<usize>().expect("profile index"));
                assert!(
                    !f[3].trim().is_empty(),
                    "the profile's upstream server command: {row}"
                );
                if f[2] == "-" {
                    assert!(
                        reason.starts_with("NOT APPLICABLE: ") && reason.len() > 40,
                        "a reason: {row}"
                    );
                } else {
                    assert!(reason.starts_with("RUN: "), "{row}");
                }
            }
            "script" | "argfile" => {
                assert!(
                    (reason.starts_with("NOT APPLICABLE")
                        || (f[0] == "argfile"
                            && f[1] == "tests/serverMldsa65Key.pem"
                            && reason.starts_with("LAB GAP:")))
                        && reason.len() > 40,
                    "a reason: {row}"
                );
            }
            "entry" => {
                assert!(
                    f[2] == "*" || f[2].parse::<usize>().is_ok(),
                    "an entry names a profile or *: {row}"
                );
                assert!(
                    reason.starts_with("NOT APPLICABLE") && reason.len() > 40,
                    "a reason: {row}"
                );
            }
            "arg" => {
                assert!(
                    f[2] == "*" || f[2].parse::<usize>().is_ok(),
                    "an argument row names a profile or *: {row}"
                );
                let flag = f[3].split(' ').next().unwrap_or_default();
                assert!(
                    [
                        "-C",
                        "-s",
                        "-T",
                        "-E",
                        "-d",
                        "--cookie",
                        "--groups",
                        "--kems",
                        "--tls1.2-cipher",
                        "--coalescing",
                    ]
                    .contains(&flag)
                        || (f[1] == "test-tls13-certificate-verify.py" && f[3] == "-n 0"),
                    "an argument row only describes the subject, it never selects or expects probes: {row}"
                );
                assert!(
                    !reason.starts_with("NOT APPLICABLE") && reason.len() > 20,
                    "why this argument describes the subject: {row}"
                );
            }
            "probe" | "check" => {
                assert!(
                    f[2] == "*" || f[2].parse::<usize>().is_ok(),
                    "a probe or check row names a profile or *: {row}"
                );
                assert!(
                    !f[3].trim().is_empty() && !f[4].trim().is_empty(),
                    "a probe row names its probe and the refusal the subject gives it: {row}"
                );
                assert!(
                    reason.starts_with("NOT APPLICABLE") && reason.len() > 40,
                    "a reason: {row}"
                );
            }
            other => panic!("unknown row kind {other}: {row}"),
        }
    }
    assert_eq!(
        profiles,
        (0..profiles.len()).collect::<Vec<_>>(),
        "every upstream profile once, in order"
    );
}

#[test]
fn tlsfuzzer_passes_arguments_that_describe_the_subject_not_tlslite_ng() {
    let table = conformance("tlsfuzzer-applicability.tsv");
    let cookie = rows(&table, "arg", "test-tls13-hrr.py");
    assert!(
        cookie.iter().any(|f| f[3] == "--cookie -"),
        "--cookie is dropped for the subject: {cookie:?}"
    );
    for script in [
        "test-tls13-certificate-request.py",
        "test-tls13-certificate-verify.py",
        "test-certificate-request.py",
    ] {
        let s = rows(&table, "arg", script)
            .into_iter()
            .find(|f| f[3].starts_with("-s "))
            .unwrap_or_else(|| panic!("{script} is given the subject's -s"));
        for algorithm in s[3].split_whitespace().skip(1) {
            assert!(
                algorithm != "ed448"
                    && !algorithm.contains("brainpool")
                    && !algorithm.starts_with("dsa_")
                    && !algorithm.starts_with("rsa_pss_pss"),
                "{script}: unsupported signature algorithm {algorithm}"
            );
        }
    }
    let launcher = conformance("tlsfuzzer.sh") + &conformance("tlsfuzzer-deal.sh");
    assert!(
        launcher.contains(r#"$1 == "arg""#) && launcher.contains(r#"$1 == "entry""#),
        "the launcher applies the table's arg and entry rows"
    );
}

#[test]
fn tlsfuzzer_scripts_for_suites_and_features_the_subject_does_not_offer_are_not_applicable() {
    let table = conformance("tlsfuzzer-applicability.tsv");
    for script in [
        "test-lucky13.py",
        "test-bleichenbacher-workaround.py",
        "test-sslv2-connection.py",
        "test-legacy-renegotiation.py",
        "test-dhe-rsa-key-exchange.py",
        "test-tls13-certificate-compression.py",
    ] {
        let named = rows(&table, "script", script);
        assert!(
            named.len() == 1 && named[0][4].starts_with("NOT APPLICABLE"),
            "{script} is named NOT APPLICABLE with its reason (it counts as not-run)"
        );
    }
}
