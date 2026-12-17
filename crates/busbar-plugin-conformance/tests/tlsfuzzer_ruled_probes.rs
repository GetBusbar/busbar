// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PM rulings (1 Dec, p75413 triage). Three probe families are NOT APPLICABLE by their exact refusal:
//! - test-fallback-scsv's non-FALLBACK probes (sanity, TLS 1.1, version negotiation, record/hello pairs) offer only TLS
//!   1.2 CBC or RSA key exchange suites (or TLS 1.1), and the listener is AEAD-only (RFC 9325 4.2): handshake_failure
//!   (RFC 5246 7.4.1.3). The FALLBACK probes are the engine's (RFC 7507) and are never excused.
//! - test-tls13-0rtt-garbage's TLS 1.2 downgrade probe offers the same suites: handshake_failure. The other 0-RTT
//!   probes are the engine's and are never excused.
//! - test-large-hello's "multiple extensions N" sends empty extensions 52..52+N, including a malformed empty 58
//!   ticket_request (RFC 9149 3): decode_error (RFC 8446 6.2). Only probes that answer exactly that are excused.

use std::path::PathBuf;

const HF: &str = "AssertionError: Unexpected message from peer: Alert(fatal, handshake_failure)";
const DE: &str = "AssertionError: Unexpected message from peer: Alert(fatal, decode_error)";

fn table() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn probe_rows(t: &str) -> Vec<Vec<&str>> {
    t.lines()
        .filter(|l| l.starts_with("probe\t"))
        .map(|l| l.split('\t').collect())
        .collect()
}

#[test]
fn the_ruled_aead_only_and_decode_error_probes_are_not_applicable_by_their_exact_refusal() {
    let t = table();
    let rows = probe_rows(&t);
    let fb = "test-fallback-scsv.py";
    let zr = "test-tls13-0rtt-garbage.py";
    let lh = "test-large-hello.py";
    for (script, probe, refusal, cite) in [
        (fb, "sanity", HF, "RFC 9325 4.2"),
        (fb, "sanity - TLSv1.1", HF, "RFC 9325 4.2"),
        (
            fb,
            "sanity - SSL3.4 version negotiation",
            HF,
            "RFC 9325 4.2",
        ),
        (fb, "record SSL3.4 hello SSL3.4", HF, "RFC 9325 4.2"),
        (fb, "record TLSv1.1 hello TLSv1.1", HF, "RFC 9325 4.2"),
        (fb, "record TLSv1.2 hello TLSv1.2", HF, "RFC 9325 4.2"),
        (
            zr,
            "handshake with invalid 0-RTT and unknown version (downgrade to TLS 1.2)",
            HF,
            "RFC 9325 4.2",
        ),
        (lh, "multiple extensions *", DE, "RFC 9149 3"),
    ] {
        let hit = rows.iter().find(|r| r[1] == script && r[3] == probe);
        let Some(r) = hit else {
            panic!("{script} \"{probe}\" has a probe row");
        };
        assert!(
            r.len() == 6
                && r[2] == "0"
                && r[4] == refusal
                && r[5].starts_with("NOT APPLICABLE: ")
                && r[5].contains(cite),
            "{script} \"{probe}\" asserts {refusal} and cites {cite}: {r:?}"
        );
    }
    // The engine's probes in the same scripts are never excused.
    for r in &rows {
        assert!(
            !(r[1] == fb && r[3].contains("FALLBACK")),
            "a FALLBACK probe is the engine's (RFC 7507), never excused: {r:?}"
        );
        assert!(
            !(r[1] == zr
                && r[3]
                    != "handshake with invalid 0-RTT and unknown version (downgrade to TLS 1.2)"),
            "only the 0-RTT downgrade probe is excused: {r:?}"
        );
        assert!(
            !(r[1] == lh && r[3] != "multiple extensions *"),
            "only the multiple-extensions family of large-hello is excused: {r:?}"
        );
    }
}

/// PM rulings (1 Dec, x86 job 314494): TLS 1.1 (RFC 8996), ed448 (not in aws-lc-rs) and SHA-1/SHA-224 ECDSA (RFC 9155)
/// probes are NOT APPLICABLE by their exact refusal. The other probes of these scripts are never excused.
#[test]
fn tls11_ed448_and_sha1_sha224_ecdsa_probes_are_not_applicable_by_their_exact_refusal() {
    let t = table();
    let rows = probe_rows(&t);
    let pv = "AssertionError: Unexpected message from peer: Alert(fatal, protocol_version)";
    let vn = "test-tls13-version-negotiation.py";
    let ed = "test-tls13-eddsa.py";
    let fx = "test-ecdsa-sig-flexibility.py";
    let want = [
        (vn, "0", "fallback from TLS 1.8 to 1.1", pv, "RFC 8996"),
        (ed, "13", "ed448 only", HF, "RFC 8446 4.2.3"),
        (fx, "9", "connect with sha1+ecdsa only", HF, "RFC 9155"),
        (fx, "9", "connect with sha224+ecdsa only", HF, "RFC 9155"),
    ];
    for (script, profile, probe, refusal, cite) in want {
        let Some(r) = rows.iter().find(|r| r[1] == script && r[3] == probe) else {
            panic!("{script} \"{probe}\" has a probe row");
        };
        assert!(
            r.len() == 6
                && r[2] == profile
                && r[4] == refusal
                && r[5].starts_with("NOT APPLICABLE: ")
                && r[5].contains(cite),
            "{script} \"{probe}\" asserts {refusal} and cites {cite}: {r:?}"
        );
    }
    for r in &rows {
        if [vn, ed, fx].contains(&r[1]) {
            assert!(
                want.iter().any(|w| w.0 == r[1] && w.2 == r[3]),
                "only the ruled probes of {} are excused: {r:?}",
                r[1]
            );
        }
    }
}

/// PM ruling B4 (x86 job 314494): test-aes-gcm-nonces.py "aes-256-gcm cipher" sends no cipher suites under any -C, an
/// upstream defect (test_aes_gcm_nonces.py:115 checks aes256CcmSuites, not aes256GcmSuites); an empty cipher_suites
/// vector is malformed (RFC 5246 7.4.1.2), so the row asserts decode_error and names the defect. Only that probe.
#[test]
fn the_emptied_aes_256_gcm_probe_is_not_applicable_by_decode_error_and_names_the_upstream_defect() {
    let t = table();
    let rows = probe_rows(&t);
    let s = "test-aes-gcm-nonces.py";
    let mine: Vec<&Vec<&str>> = rows.iter().filter(|r| r[1] == s).collect();
    assert!(
        mine.len() == 1
            && mine[0].len() == 6
            && mine[0][2] == "0"
            && mine[0][3] == "aes-256-gcm cipher"
            && mine[0][4] == DE
            && mine[0][5].starts_with("NOT APPLICABLE: ")
            && mine[0][5].contains("test_aes_gcm_nonces.py:115")
            && mine[0][5].contains("RFC 5246 7.4.1.2"),
        "{s} excuses only its emptied aes-256-gcm probe, by decode_error, naming the defect: {mine:?}"
    );
}

/// Owner ruling (2 Dec, C4): the same upstream defect leaves the closing "aes-256-gcm Nonce monotonicity..." check
/// with no nonces to compare ("Not enough nonces collected, FAIL"), so it is NOT APPLICABLE by exactly that result,
/// tied to the same defect and its upstream issue text, to be re-checked when the tlsfuzzer pin carries the fix. The
/// aes-128-gcm monotonicity check keeps grading.
#[test]
fn the_emptied_aes_256_gcm_nonce_monotonicity_check_is_not_applicable_by_the_same_upstream_defect()
{
    let t = table();
    let s = "test-aes-gcm-nonces.py";
    let checks: Vec<Vec<&str>> = t
        .lines()
        .filter(|l| l.starts_with("check\t"))
        .map(|l| l.split('\t').collect())
        .filter(|f: &Vec<&str>| f.get(1) == Some(&s))
        .collect();
    assert!(
        checks.len() == 1
            && checks[0].len() == 6
            && checks[0][2] == "0"
            && checks[0][3] == "aes-256-gcm Nonce monotonicity..."
            && checks[0][4] == "Not enough nonces collected, FAIL"
            && checks[0][5].starts_with("NOT APPLICABLE: ")
            && checks[0][5].contains("test_aes_gcm_nonces.py:115")
            && checks[0][5].contains("tlsfuzzer-aes-gcm-nonces.md")
            && checks[0][5].contains("re-check"),
        "{s} excuses only its aes-256-gcm monotonicity check, by its exact result, naming the defect: {checks:?}"
    );
}

/// PM ruling c5a: rustls answers any number of pending KeyUpdate(update_requested) with ONE KeyUpdate before its next
/// application data record, which is all RFC 8446 4.6.3 requires; test-tls13-keyupdate.py expects one answer per
/// request unless told `--coalescing` (its own option). The row describes the subject; no probe is excused.
#[test]
fn keyupdate_runs_with_coalescing_because_one_answer_covers_every_pending_request() {
    let t = table();
    let row: Vec<Vec<&str>> = t
        .lines()
        .filter(|l| l.starts_with("arg\ttest-tls13-keyupdate.py\t"))
        .map(|l| l.split('\t').collect())
        .collect();
    assert!(
        row.iter().any(|f| f.len() == 5
            && f[2] == "*"
            && f[3] == "--coalescing +"
            && f[4].contains("RFC 8446 4.6.3")),
        "test-tls13-keyupdate.py runs with --coalescing (RFC 8446 4.6.3): {row:?}"
    );
    assert!(
        !t.lines()
            .any(|l| l.starts_with("probe\ttest-tls13-keyupdate.py\t")),
        "no keyupdate probe is excused"
    );
}

/// Owner ruling via the architect (2 Dec, p77417 shard 1): test-tls13-obsolete-curves.py "x448 in supported_groups and
/// key_share" offers only X448, which the provider (aws-lc-rs) does not implement, and the listener serves FIPS curves
/// only (secp521r1 is served; X448 is not approved for key agreement, SP 800-56A rev3): no group in common,
/// handshake_failure (RFC 8446 4.2.7, 4.1.1). Only that probe of the script.
#[test]
fn the_x448_key_exchange_probe_is_not_applicable_by_handshake_failure() {
    let t = table();
    let rows = probe_rows(&t);
    let oc = "test-tls13-obsolete-curves.py";
    let mine: Vec<_> = rows.iter().filter(|r| r[1] == oc).collect();
    assert_eq!(mine.len(), 1, "one probe row for {oc}: {mine:?}");
    let r = mine[0];
    assert!(
        r.len() == 6
            && r[2] == "0"
            && r[3] == "x448 in supported_groups and key_share"
            && r[4] == HF
            && r[5].starts_with("NOT APPLICABLE: ")
            && r[5].contains("aws-lc-rs")
            && r[5].contains("SP 800-56A"),
        "{r:?}"
    );
}
