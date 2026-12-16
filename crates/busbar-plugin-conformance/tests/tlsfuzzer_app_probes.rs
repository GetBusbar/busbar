// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLSfuzzer probes that need a server behaviour the listener rightly lacks, or that ran with upstream's suites
//! instead of the listener's (pipeline 74304, shards 1/3/4). Each is a per-probe NOT APPLICABLE row judged by the
//! refusal the subject gave every run (the subject's fixed 164-byte HTTP answer to the probe's GET,
//! `ApplicationData(len=164)`, including Busbar's Strict-Transport-Security and X-Content-Type-Options headers):
//! - test-tls13-connection-abort.py "After NewSessionTicket" and test-tls13-session-resumption.py
//!   "session resumption - PSK_ONLY": the listener issues a TLS 1.3 ticket only to a client that offers psk_dhe_ke
//!   (rustls server/tls13.rs "Client unwilling to resume, PSK_DHE_KE not offered", send_tickets = 0; RFC 8446 4.2.9:
//!   a server never selects a mode the client did not list, and psk_ke alone has no forward secrecy). The first
//!   script's ClientHello offers no psk_key_exchange_modes, the second psk_ke only; with psk_dhe_ke
//!   ("session resumption - PSK_WITH_DHE") the ticket is issued and resumption passes.
//! - test-tls13-keyupdate-from-server.py "post-handshake KeyUpdate msg from server": upstream requires a server that
//!   sends KeyUpdate when the client GETs /keyupdate; the subject has no such resource and answers the GET.
//! - test-renegotiation-disabled-client-cert.py (profiles 0, 9) "try secure renegotiation" and
//!   "try insecure (legacy) renegotiation": upstream expects a HelloRequest after GET /secure/test (a server that asks
//!   for a client certificate by renegotiating); the listener never renegotiates (rustls), so it answers the GET.
//! - test-tls13-session-resumption.py ran its TLS 1.2 probes with upstream's CBC/RSA default suites: it gets the
//!   listener's ECDHE AES-GCM suite through its own --tls1.2-cipher option, so they run.

use std::path::PathBuf;

fn table() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testing/conformance")
        .join("tlsfuzzer-applicability.tsv");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn rows<'a>(table: &'a str, kind: &str, script: &str) -> Vec<Vec<&'a str>> {
    table
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|f| f.len() >= 5 && f[0] == kind && f[1] == script)
        .collect()
}

#[test]
fn probes_needing_a_server_behaviour_the_listener_lacks_are_not_applicable_by_its_answer() {
    let answered = "AssertionError: Unexpected message from peer: ApplicationData(len=164)";
    let t = table();
    for (script, profile, probe) in [
        (
            "test-tls13-connection-abort.py",
            "0",
            "After NewSessionTicket",
        ),
        (
            "test-tls13-session-resumption.py",
            "0",
            "session resumption - PSK_ONLY",
        ),
        (
            "test-tls13-keyupdate-from-server.py",
            "0",
            "post-handshake KeyUpdate msg from server",
        ),
        (
            "test-renegotiation-disabled-client-cert.py",
            "0",
            "try secure renegotiation",
        ),
        (
            "test-renegotiation-disabled-client-cert.py",
            "0",
            "try insecure (legacy) renegotiation",
        ),
        (
            "test-renegotiation-disabled-client-cert.py",
            "9",
            "try secure renegotiation",
        ),
        (
            "test-renegotiation-disabled-client-cert.py",
            "9",
            "try insecure (legacy) renegotiation",
        ),
    ] {
        let named = rows(&t, "probe", script);
        assert!(
            named.iter().any(|f| f.len() == 6
                && f[2] == profile
                && f[3] == probe
                && f[4] == answered
                && f[5].starts_with("NOT APPLICABLE: ")
                && f[5].len() > 60),
            "{script} p{profile} has a probe row for {probe:?} judged by the subject's answer: {named:?}"
        );
    }
}

#[test]
fn session_resumption_runs_its_tls12_probes_with_the_listeners_suite() {
    let t = table();
    let args = rows(&t, "arg", "test-tls13-session-resumption.py");
    assert!(
        args.iter().any(|f| f.len() == 5
            && f[2] == "0"
            && f[3] == "--tls1.2-cipher TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        "test-tls13-session-resumption.py p0 offers the listener's TLS 1.2 suite: {args:?}"
    );
}
