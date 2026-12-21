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
    assert_eq!(plain.flags, 0);
}

#[test]
fn conn_tls_flag_round_trips_and_distinguishes_empty_alpn_tls_from_h2c() {
    use busbar_plugin_sdk::typed::transport::Conn as TypedConn;

    assert_eq!(t::CONN_TLS, 8);
    assert_eq!(
        t::CONN_TLS & (t::CONN_ACCEPT | t::CONN_DIAL | t::CONN_UPGRADED),
        0
    );

    let tls_no_alpn = Conn {
        role: ROLE_SERVER,
        flags: t::CONN_TLS,
        ..Conn::default()
    }
    .info();
    assert!(tls_no_alpn.alpn.is_empty());
    assert!(TypedConn::of(&tls_no_alpn).tls());
    assert!(!TypedConn::of(&tls_no_alpn).upgraded());

    let upgraded_tls = Conn {
        role: ROLE_SERVER,
        flags: t::CONN_UPGRADED | t::CONN_TLS,
        ..Conn::default()
    }
    .info();
    assert!(TypedConn::of(&upgraded_tls).tls());
    assert!(TypedConn::of(&upgraded_tls).upgraded());

    let h2c = Conn {
        role: ROLE_CLIENT,
        flags: 0,
        alpn: "h2",
        ..Conn::default()
    }
    .info();
    assert_eq!(TypedConn::of(&h2c).alpn(), "h2");
    assert!(!TypedConn::of(&h2c).tls());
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
