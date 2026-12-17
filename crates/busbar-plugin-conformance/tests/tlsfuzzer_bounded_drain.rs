// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PM ruling R3(a), 2 Dec (engine !3668): a failed handshake's drain stops at the existing handshake_timeout deadline
//! (10 s, 1.5.5's `limits.tls_handshake_timeout_secs`). test-tls13-finished.py's two max-handshake padding probes send a
//! 16 MiB Finished, which tlslite (pure-Python AES-GCM) streams in about 230 s: the subject answers decode_error and
//! closes, the drain ends at the deadline mid-send, tlsfuzzer's send error skips its ExpectAlert, and the ExpectClose
//! that follows reads the subject's decode_error alert (p78578 job 334463; subject log "timed out" twice). Exactly
//! these two probes are NOT APPLICABLE, by that exact refusal; no family row, and no other probe of the script.

use std::path::PathBuf;

const DE: &str = "AssertionError: Unexpected message from peer: Alert(fatal, decode_error)";
const FINISHED: &str = "test-tls13-finished.py";

fn table() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn the_max_handshake_finished_probes_are_not_applicable_by_decode_error_within_the_r3a_bound() {
    let t = table();
    let rows: Vec<Vec<&str>> = t
        .lines()
        .filter(|l| l.starts_with("probe\t"))
        .map(|l| l.split('\t').collect())
        .filter(|r: &Vec<&str>| r.get(1) == Some(&FINISHED))
        .collect();
    let want = [
        "padding - cipher TLS_AES_128_GCM_SHA256, pad_byte 0, pad_left 0, pad_right 16777183",
        "padding - cipher TLS_AES_256_GCM_SHA384, pad_byte 0, pad_left 0, pad_right 16777167",
    ];
    let named: Vec<&str> = rows.iter().map(|r| r[3]).collect();
    assert_eq!(
        named, want,
        "exactly the two max-handshake padding probes are rows of {FINISHED}, named in full"
    );
    for r in &rows {
        assert!(
            r.len() == 6
                && r[2] == "0"
                && r[4] == DE
                && r[5].starts_with("NOT APPLICABLE: ")
                && r[5].contains("decode_error")
                && r[5].contains("R3(a)")
                && r[5].contains("handshake_timeout"),
            "{FINISHED} \"{}\" asserts the subject's decode_error and cites R3(a): {r:?}",
            r[3]
        );
    }
    assert!(
        t.lines()
            .any(|l| l.starts_with('#') && l.contains("16 MiB") && l.contains("230 s")),
        "the table explains the 16 MiB / 230 s tlslite stream"
    );
}
