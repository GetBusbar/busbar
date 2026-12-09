// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLG-WEB-admin-tokens (website: the operator admin token is compared in constant time), through the
//! real binary and the linked busbar-auth-admin-tokens image: every admin credential the operator
//! chain judges goes through the plugin's real compare (`token_matches`: the presented token's SHA-256
//! through the host's crypto, then the SDK's `Digest::ct_eq` against every configured digest, no
//! short circuit). The configured token is served; a token that differs from it only in its first
//! byte, only in its last byte, or by one byte of length is refused with the one 401, never a closed
//! connection, so no mismatch position or length takes another path.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::e2e_support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use busbar_contract::json::JsonValueTrait as _;
use e2e_support::{bearer, Deployment, Node, Reply, ADMIN_TOKEN};

/// `GET /api/v1/admin/whoami` with this bearer on its own connection; `None` when the node closed
/// the connection without an answer.
fn whoami(node: &Node, token: &str) -> Option<Reply> {
    let port = node.admin;
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("connect to the admin listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let head = format!(
        "GET /api/v1/admin/whoami HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAuthorization: {}\r\n\r\n",
        bearer(token)
    );
    stream.write_all(head.as_bytes()).expect("send the head");
    let _ = stream.flush();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    (!raw.is_empty()).then(|| Reply::parse(&raw))
}

/// `token` with the byte at `at` replaced by another printable byte.
fn flipped(token: &str, at: usize) -> String {
    let mut bytes = token.as_bytes().to_vec();
    bytes[at] = if bytes[at] == b'x' { b'y' } else { b'x' };
    String::from_utf8(bytes).expect("ASCII")
}

#[test]
fn the_admin_token_is_judged_by_the_plugins_real_digest_compare_whatever_the_mismatch() {
    let node = Deployment::new("admin-token-compare")
        .admin_auth("[admin-tokens]")
        .boot();
    let served = whoami(&node, ADMIN_TOKEN).expect("the configured token is answered");
    assert_eq!(
        served.status,
        200,
        "the configured token is served: {}",
        served.text()
    );
    let last = ADMIN_TOKEN.len() - 1;
    let longer = format!("{ADMIN_TOKEN}x");
    for (what, token) in [
        ("a first-byte mismatch", flipped(ADMIN_TOKEN, 0)),
        ("a last-byte mismatch", flipped(ADMIN_TOKEN, last)),
        ("one byte longer", longer),
        ("one byte shorter", ADMIN_TOKEN[..last].to_owned()),
    ] {
        let refused = whoami(&node, &token)
            .unwrap_or_else(|| panic!("{what}: the admin listener closed with no answer"));
        assert_eq!(refused.status, 401, "{what} is refused: {}", refused.text());
        assert_eq!(
            refused.header("www-authenticate"),
            Some("Bearer"),
            "{what}: the one Bearer challenge"
        );
        assert_eq!(
            refused.json()["error"]["code"].as_str(),
            Some("unauthorized"),
            "{what}: the admin envelope's code: {}",
            refused.text()
        );
    }
    let again = whoami(&node, ADMIN_TOKEN).expect("answered");
    assert_eq!(again.status, 200, "the refusals changed nothing");
}
