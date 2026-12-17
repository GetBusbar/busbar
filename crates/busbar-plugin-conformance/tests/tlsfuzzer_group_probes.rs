// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLSfuzzer x448 probes (test-tls13-crfg-curves.py, test-tls13-ecdhe-curves.py; pipeline 74304, shards 2/3). The
//! listener's provider (aws-lc-rs) does not implement x448 (0x001e). The listener serves secp521r1 (0x0019; engine !3662,
//! owner ruling R5: FIPS curves only), so its probes run (pipeline 78352: every secp521r1 probe passes). Each x448 probe's
//! supported_groups lists only that group, so no group is in common and the server MUST abort with handshake_failure
//! (RFC 8446 4.1.1), before it could judge the key share. The scripts' own sanity probes for these groups fail the same
//! way. Each is a per-probe NOT APPLICABLE row asserting the exact line the script logs for that handshake_failure.
//! "empty x448 key share" and "empty x25519 key share" are not here: the engine answers them (decode_error vs
//! illegal_parameter is the engine's to fix), never excused.

use std::path::PathBuf;

const HF: &str = "AssertionError: Unexpected message from peer: Alert(fatal, handshake_failure)";
const IP_HF: &str =
    "AssertionError: Expected alert description \"illegal_parameter\" does not match received \"handshake_failure\"";

fn table() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn x448_probes_are_not_applicable_by_handshake_failure_and_secp521r1_probes_run() {
    let t = table();
    let rows: Vec<Vec<&str>> = t
        .lines()
        .filter(|l| l.starts_with("probe\t"))
        .map(|l| l.split('\t').collect())
        .collect();
    let crfg = "test-tls13-crfg-curves.py";
    let ecdhe = "test-tls13-ecdhe-curves.py";
    for (script, probe, refusal) in [
        (crfg, "all zero x448 key share", IP_HF),
        (
            crfg,
            "sanity x448 with compression ansiX962_compressed_char2",
            HF,
        ),
        (
            crfg,
            "sanity x448 with compression ansiX962_compressed_prime",
            HF,
        ),
        (crfg, "sanity x448 with compression uncompressed", HF),
        (crfg, "too big x448 key share", IP_HF),
        (crfg, "too small x448 key share", IP_HF),
        (crfg, "x448 key share of \"1\"", IP_HF),
        (ecdhe, "sanity - x448", HF),
        (ecdhe, "x448 - key share from other curve", IP_HF),
        (ecdhe, "x448 - point at infinity", IP_HF),
        (ecdhe, "x448 - right 0-padded key_share", IP_HF),
        (ecdhe, "x448 - right-truncated key_share", IP_HF),
    ] {
        assert!(
            rows.iter().any(|f| f.len() == 6
                && f[1] == script
                && f[2] == "0"
                && f[3] == probe
                && f[4] == refusal
                && f[5].starts_with("NOT APPLICABLE: ")
                && f[5].contains("RFC 8446 4.1.1")),
            "{script} p0 has a probe row for {probe:?} asserting its handshake_failure"
        );
    }
    assert!(
        !rows
            .iter()
            .any(|f| f.len() > 3 && f[3].starts_with("empty x")),
        "the empty key share probes are the engine's, never NOT APPLICABLE"
    );
    assert!(
        !rows
            .iter()
            .any(|f| f.len() > 3 && (f[1] == crfg || f[1] == ecdhe) && f[3].contains("secp521r1")),
        "secp521r1 is a group the listener serves: none of its curve probes is NOT APPLICABLE"
    );
}
