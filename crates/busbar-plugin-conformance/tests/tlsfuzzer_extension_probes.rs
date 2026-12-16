// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLSfuzzer probes whose "unassigned" extension ids include extensions the listener implements and must parse
//! (pipelines 72744 and 74304: test-tls13-large-number-of-extensions.py, test-tls13-shuffled-extentions.py). A body
//! that breaks the extension's grammar is malformed, and a malformed message is refused with decode_error (RFC 8446
//! 6.2), before any ServerHello. The ids, with their grammar:
//! - 11 ec_point_formats (RFC 8422 5.1.2, a list of at least one format)
//! - 23 extended_master_secret (RFC 7627 5.1, empty; only a non-empty random body breaks it)
//! - 27 compress_certificate (RFC 8879 3, at least one algorithm)
//! - 58 ticket_request (RFC 9149 3, two one-byte counts)
//!
//! Each probe whose id range holds one of these is a per-probe NOT APPLICABLE row asserting exactly that alert (PM
//! ruling, 1 Dec: no --exc). The high ranges fail only on 64768 ech_outer_extensions and 65037 encrypted_client_hello,
//! which a server without ECH MUST ignore (RFC 8446 4.2): an engine (rustls) bug, never excused.

use std::path::PathBuf;

const DECODE: &str = "AssertionError: Unexpected message from peer: Alert(fatal, decode_error)";

fn probe_rows(table: &str) -> Vec<Vec<&str>> {
    table
        .lines()
        .filter(|l| l.starts_with("probe\t"))
        .map(|l| l.split('\t').collect())
        .collect()
}

fn table() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn unassigned_extension_probes_holding_ids_the_listener_parses_are_not_applicable_by_decode_error()
{
    let t = table();
    let rows = probe_rows(&t);
    for (script, probe) in [
        (
            "test-tls13-large-number-of-extensions.py",
            "empty unassigned extensions, ids in range from 2 to 4119",
        ),
        (
            "test-tls13-large-number-of-extensions.py",
            "unassigned extensions with random payload, ids in range from 2 to 1047",
        ),
        (
            "test-tls13-shuffled-extentions.py",
            "HRR reversed order of unassigned extensions, ext_ids in range from 52 to 4148",
        ),
    ] {
        assert!(
            rows.iter().any(|f| f.len() == 6
                && f[1] == script
                && f[2] == "0"
                && f[3] == probe
                && f[4] == DECODE
                && f[5].starts_with("NOT APPLICABLE: ")
                && f[5].contains("RFC 8446 6.2")),
            "{script} p0 has a probe row for {probe:?} asserting decode_error with its RFC reason"
        );
    }
}

#[test]
fn the_ech_id_ranges_are_an_engine_bug_and_never_excused() {
    let t = table();
    let rows = probe_rows(&t);
    for range in [
        "from 61464 to 65535",
        "from 64536 to 65535",
        "from 61493 to 65278",
    ] {
        assert!(
            !rows.iter().any(|f| f.len() > 3 && f[3].contains(range)),
            "a probe over {range} fails only on ECH ids a server without ECH MUST ignore (RFC 8446 4.2): never NOT APPLICABLE"
        );
    }
}
