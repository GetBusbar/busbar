// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-TRANSPORT-DEFAULTS (ABI-MIN3-INTERFACE §14): `offer(ROLE_CLIENT)` defaults and the head order; the
//! transport-ws ROLE_CLIENT arm (rounds 22, 23).
//!
//! W1-K8B's arm is the head a binding's `outbound` sees (`busbar_kernel::auth::upstream_binding`): the plane's
//! lines, then each transport default the head lacks, never one of the handshake names the carrying transport
//! declares it writes itself (`D_OWNED_HEAD`), and the authority with no default port. The transport, sigv4
//! and ws image arms are the transport switch-over's.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::ops::ControlFlow;

use busbar_kernel::auth::upstream_binding::{authority, framer_owned, UpstreamHead};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_ports::auth::Lines as _;

fn pair<'a>(name: &'a str, value: &'a str) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value.as_bytes()),
    }
}

/// The four handshake lines the message-upgrade transport declares it writes itself (`D_OWNED_HEAD`).
const OWNED: [&str; 4] = [
    "upgrade",
    "connection",
    "sec-websocket-key",
    "sec-websocket-version",
];

fn lines(head: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    head.iter()
        .map(|(name, value)| (name.as_str(), value.as_slice()))
        .collect()
}

/// The head `UpstreamHead` lends for `plane` and `defaults` on the message-upgrade transport (`OWNED`), as the
/// binding reads it.
fn merged(plane: &[Pair<'_>], defaults: &[Pair<'_>]) -> Vec<(String, Vec<u8>)> {
    let owned: Vec<Box<str>> = OWNED.map(Box::from).into();
    let mut head = Vec::new();
    let read = UpstreamHead {
        plane,
        defaults,
        owned: &owned,
    }
    .each(&mut |p| {
        head.push((p.name.get().to_owned(), p.value.get().to_vec()));
        ControlFlow::Continue(())
    });
    assert!(read.is_continue(), "the whole head is read");
    head
}

#[test]
fn client_defaults_and_head_order() {
    let grpc = [
        pair("content-type", "application/grpc"),
        pair("te", "trailers"),
    ];
    let plane = [pair("x-request-id", "r1")];
    assert_eq!(
        lines(&merged(&plane, &grpc)),
        vec![
            ("x-request-id", &b"r1"[..]),
            ("content-type", &b"application/grpc"[..]),
            ("te", &b"trailers"[..]),
        ],
        "a head without content-type gets the transport's, once, before outbound"
    );
    let own = [pair("Content-Type", "application/grpc+proto")];
    assert_eq!(
        lines(&merged(&own, &grpc)),
        vec![
            ("Content-Type", &b"application/grpc+proto"[..]),
            ("te", &b"trailers"[..])
        ],
        "a plane head that states its own content-type keeps it"
    );
}

#[test]
fn the_four_handshake_names_never_reach_outbound() {
    let plane = [
        pair("connection", "keep-alive"),
        pair("Upgrade", "websocket"),
        pair("sec-websocket-protocol", "realtime"),
        pair("Sec-WebSocket-Key", "c3RhbGU="),
    ];
    let defaults = [pair("sec-websocket-version", "13"), pair("accept", "*/*")];
    assert_eq!(
        lines(&merged(&plane, &defaults)),
        vec![
            ("sec-websocket-protocol", &b"realtime"[..]),
            ("accept", &b"*/*"[..])
        ]
    );
    for name in [
        "upgrade",
        "CONNECTION",
        "sec-websocket-key",
        "Sec-WebSocket-Version",
    ] {
        assert!(framer_owned(&OWNED, name));
    }
    assert!(!framer_owned(&OWNED, "sec-websocket-protocol"));
    assert!(
        !framer_owned::<&str>(&[], "upgrade"),
        "a transport that declares no owned line owns none"
    );
}

#[test]
fn the_authority_elides_the_default_port() {
    let at =
        |u: &str| authority(&url::Url::parse(u).expect("url")).map(std::borrow::Cow::into_owned);
    assert_eq!(
        at("https://api.example:443/v1").as_deref(),
        Some("api.example")
    );
    assert_eq!(at("http://api.example:80/").as_deref(), Some("api.example"));
    assert_eq!(
        at("https://api.example:8443/").as_deref(),
        Some("api.example:8443")
    );
    assert_eq!(at("http://[::1]:8080/").as_deref(), Some("[::1]:8080"));
}

#[test]
#[ignore = "re-checked 2026-11-21: the core halves run here (the three arms above) and in the connector (native_dial.rs merges `defaults(ROLE_CLIENT)` into the client head). The image arms need transport-grpc (`offer(ROLE_CLIENT)` = ALPN h2 then `content-type: application/grpc`, `te: trailers`; the sigv4-bound gRPC call whose SignedHeaders hold that `content-type`), which no engine test can load: it is not linked by dist/default (Cargo.toml `min3-images`: http and rtc) nor provisioned by busbar-ci-checks test-libs (no grpc row). The transport-http half (its wire head carries `accept: */*` once and core's `host` with no default port) can run against the image dist/default links and is not written yet"]
fn transport_image_arms() {
    todo!("owner: W2-SW-TRANSPORT (C-TRANSPORT-DEFAULTS image arms)")
}
