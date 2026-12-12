// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `ConnInfo` a session is begun on ([`crate::kinds::Conn`]).

use super::*;

#[test]
fn a_conn_hands_begin_every_fact_it_states() {
    let conn = Conn {
        role: ROLE_SERVER,
        flags: t::CONN_UPGRADED,
        peer: "10.0.0.1:5000",
        local: "10.0.0.2:443",
        alpn: "h2",
        sni: "api.example",
        cert: b"leaf",
        head: b"head",
        leftover: b"rest",
    };
    let info = conn.info();
    assert_eq!((info.role, info.flags), (ROLE_SERVER, t::CONN_UPGRADED));
    assert_eq!(info.peer.get(), "10.0.0.1:5000");
    assert_eq!(info.local.get(), "10.0.0.2:443");
    assert_eq!((info.alpn.get(), info.sni.get()), ("h2", "api.example"));
    assert_eq!(info.tls_peer_cert.get(), b"leaf");
    assert_eq!(
        (info.head.get(), info.leftover.get()),
        (&b"head"[..], &b"rest"[..])
    );
    let plain = Conn::default().info();
    assert!(plain.alpn.is_empty() && plain.leftover.get().is_empty());
}
