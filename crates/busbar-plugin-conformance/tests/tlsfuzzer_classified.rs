// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The TLSfuzzer scripts that p72744 left red for reasons of ours (the applicability table), not the engine's
//! (upstream @5eebc446 tlsfuzzer/_apps; the listener's TLS 1.2 suites are ECDHE with AES-GCM or ChaCha20-Poly1305):
//! - test-large-hello.py offers only TLS_RSA_WITH_AES_128_CBC_SHA unless given -d, which offers ECDHE AES-GCM: the
//!   subject's run adds the valueless -d (`arg` value `+`).
//! - test-tls13-version-negotiation.py falls back to TLS 1.2 with RSA or (EC)DHE CBC unless given -C: profile 0 names
//!   the listener's ECDHE-RSA AES-128-GCM, and its -d entry is NOT APPLICABLE like its siblings'.
//! - test-unsupported-curve-fallback.py expects a DHE_RSA fallback (no FFDHE): NOT APPLICABLE. (test-extended-master-secret-
//!   extension.py and test-downgrade-protection.py hard-wire CBC/RSA/DHE TLS 1.2 suites in most probes: their probes are
//!   NOT APPLICABLE one by one, tlsfuzzer_probe_na.rs.)
//! - test-chacha20.py's no-argument entry sends ECDHE suites with no supported_groups (rustls refuses, RFC 8422 5.1.1
//!   leaves the curve to the server); its --extra-exts entry runs.

use std::path::PathBuf;
use std::process::Command;

fn conformance(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join(file)
}

fn rows(kind: &str, script: &str) -> Vec<Vec<String>> {
    let path = conformance("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| l.split('\t').map(str::to_owned).collect::<Vec<_>>())
        .filter(|f| f.len() == 5 && f[0] == kind && f[1] == script)
        .collect()
}

fn tf_args(over: &str, args: &str) -> String {
    let out = Command::new("bash")
        .arg("-c")
        .arg(". \"$0\" && tf_args '{}' \"$1\" \"$2\"")
        .arg(conformance("tlsfuzzer-deal.sh"))
        .args([over, args])
        .output()
        .expect("bash runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn an_arg_row_of_plus_adds_a_valueless_flag_once() {
    let over = r#"[{"flag": "-d", "value": "+"}]"#;
    assert_eq!(tf_args(over, "[]"), r#"["-d"]"#);
    assert_eq!(
        tf_args(over, r#"["-d", "-n", "0", "-x", "p"]"#),
        r#"["-n","0","-d"]"#,
        "upstream's own -d is not doubled and its next argument is kept"
    );
}

#[test]
fn large_hello_and_version_negotiation_run_with_the_listeners_suites() {
    let large = rows("arg", "test-large-hello.py");
    assert!(
        large.iter().any(|f| f[2] == "0" && f[3] == "-d +"),
        "test-large-hello.py runs with -d: {large:?}"
    );
    let script = "test-tls13-version-negotiation.py";
    let c = rows("arg", script);
    assert!(
        c.iter()
            .any(|f| f[2] == "0" && f[3] == "-C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        "{script} names the listener's suite: {c:?}"
    );
    let d = rows("entry", script);
    assert!(
        d.iter()
            .any(|f| f[2] == "0" && f[3] == "-d" && f[4].starts_with("NOT APPLICABLE")),
        "{script}'s -d entry is NOT APPLICABLE: {d:?}"
    );
}

#[test]
fn scripts_hard_wired_to_suites_the_listener_does_not_offer_are_not_applicable() {
    let script = "test-unsupported-curve-fallback.py";
    let named = rows("script", script);
    assert!(
        named.len() == 1 && named[0][4].starts_with("NOT APPLICABLE"),
        "{script} is NOT APPLICABLE with its reason: {named:?}"
    );
    let chacha = rows("entry", "test-chacha20.py");
    assert!(
        chacha.len() == 1
            && chacha[0][2] == "0"
            && chacha[0][3] == "-"
            && chacha[0][4].starts_with("NOT APPLICABLE")
            && chacha[0][4].contains("supported_groups"),
        "only test-chacha20.py's no-argument entry is NOT APPLICABLE; --extra-exts runs: {chacha:?}"
    );
}
