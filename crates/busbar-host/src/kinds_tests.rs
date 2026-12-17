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

#[test]
fn client_protocol_transport_selects_fb_client_former_names_without_d_protocol() {
    let former = vec!["rpc".to_owned()];
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT,
            None,
            "framed-rpc",
            &former,
            Some("default-http"),
        ),
        Some(vec!["framed-rpc".to_owned(), "rpc".to_owned()])
    );
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT,
            None,
            "default-http",
            &[],
            Some("default-http"),
        ),
        None
    );
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT | t::FB_DATAGRAM,
            None,
            "media-dgram",
            &["dgram".to_owned()],
            Some("default-http"),
        ),
        None
    );
    assert_eq!(
        select_client_transport(
            KindCode::Transport,
            t::FB_CLIENT,
            Some("stream".to_owned()),
            "framed-stream",
            &["alt".to_owned()],
            Some("default-http"),
        ),
        Some(vec![
            "stream".to_owned(),
            "framed-stream".to_owned(),
            "alt".to_owned(),
        ])
    );
}
