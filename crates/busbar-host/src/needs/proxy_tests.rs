// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Which dials the egress proxy covers, and its CONNECT tunnel ([`super::Proxy`]).

use std::net::SocketAddr;
use std::time::Duration;

use super::*;

type Set = &'static [(&'static str, &'static str)];

/// The proxy a dial of `host:port` goes through with `set` in the environment, as `host:port`.
fn hop(set: Set, tls: bool, host: &str, port: u16) -> Option<String> {
    let env = |name: &str| {
        let held = set.iter().find(|(k, _)| *k == name);
        held.map(|(_, v)| (*v).to_owned())
    };
    let hop = Proxy::to(tls, host, port, &env).expect("a usable setting");
    hop.map(|hop| format!("{}:{}", hop.host, hop.port))
}

#[test]
fn a_dial_goes_through_the_proxy_of_its_scheme_then_the_one_for_all() {
    let set: Set = &[
        ("HTTPS_PROXY", "http://tls.test:3128"),
        ("http_proxy", "clear.test:3129/"),
        ("ALL_PROXY", "http://all.test"),
    ];
    let via = |tls| hop(set, tls, "api.example.com", 443);
    assert_eq!(via(true).as_deref(), Some("tls.test:3128"));
    assert_eq!(via(false).as_deref(), Some("clear.test:3129"));
    let all: Set = &[("all_proxy", "http://all.test")];
    for tls in [true, false] {
        let via = hop(all, tls, "api.example.com", 443);
        assert_eq!(via.as_deref(), Some("all.test:80"));
        assert_eq!(hop(&[], tls, "api.example.com", 443), None);
    }
}

#[test]
fn an_empty_variable_hides_no_other() {
    let set: Set = &[
        ("HTTPS_PROXY", " "),
        ("https_proxy", "http://p.test:1"),
        ("NO_PROXY", ""),
        ("no_proxy", "in.test"),
    ];
    let via = hop(set, true, "api.example.com", 443);
    assert_eq!(via.as_deref(), Some("p.test:1"));
    assert_eq!(hop(set, true, "in.test", 443), None);
}

#[test]
fn a_loopback_destination_never_goes_through_the_proxy() {
    let set: Set = &[("ALL_PROXY", "http://p.test:1")];
    for host in ["localhost", "a.localhost", "127.0.0.1", "[::1]", "::1"] {
        assert_eq!(hop(set, false, host, 80), None, "{host}");
    }
}

#[test]
fn a_setting_that_is_no_http_proxy_refuses_the_dial() {
    for url in ["socks5://p.test:1", "https://p.test", "http://", "p.test:x"] {
        let env = |_: &str| Some(url.to_owned());
        let refused = Proxy::to(true, "api.example.com", 443, &env);
        assert!(matches!(refused, Err(NotDialled::Failed(_))), "{url}");
    }
}

#[test]
fn no_proxy_exempts_whole_labels_ports_and_networks() {
    for (list, host, port, exempted) in [
        ("example.com", "example.com", 443, true),
        ("example.com", "api.EXAMPLE.com", 443, true),
        (".example.com", "api.example.com", 443, true),
        ("example.com", "evilexample.com", 443, false),
        ("example.com", "example.com.evil.test", 443, false),
        ("a.test, b.test", "b.test", 443, true),
        ("*", "any.test", 443, true),
        ("a.test:8443", "a.test", 8443, true),
        ("a.test:8443", "a.test", 443, false),
        ("10.0.0.0/8", "10.1.2.3", 443, true),
        ("10.0.0.0/8", "11.1.2.3", 443, false),
        ("10.0.0.0/8", "ten.test", 443, false),
        ("2001:db8::1", "[2001:db8::1]", 443, true),
        ("[2001:db8::1]:8443", "2001:db8::1", 443, false),
        ("2001:db8::/32", "2001:db8::9", 443, true),
        ("", "a.test", 443, false),
    ] {
        let said = exempt(list, host, port);
        assert_eq!(said, exempted, "NO_PROXY={list} {host}:{port}");
    }
}

#[test]
fn proxy_credentials_always_hold_a_colon() {
    let auth = |url| Proxy::parse(url).expect("a proxy").auth;
    let basic = |pair: &str| Some(format!("Basic {}", base64_encode(pair.as_bytes())));
    assert_eq!(auth("http://p.test"), None);
    assert_eq!(auth("http://user@p.test"), basic("user:"));
    assert_eq!(auth("http://user:p%40ss@p.test"), basic("user:p@ss"));
}

#[test]
fn a_connect_answer_needs_no_reason_phrase() {
    assert_eq!(connect_status(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
    assert_eq!(connect_status(b"HTTP/1.1 200\r\n\r\n"), Some(200));
    assert_eq!(connect_status(b"HTTP/1.0 407 \r\n\r\n"), Some(407));
    assert_eq!(connect_status(b"nonsense\r\n\r\n"), None);
}

#[tokio::test]
async fn every_judged_address_is_tried_through_the_proxy() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let hop = Proxy {
        host: "127.0.0.1".into(),
        port: listener.local_addr().expect("address").port(),
        auth: Some("Basic dTpw".into()),
    };
    let answers = async {
        let mut asked = Vec::new();
        for answer in ["HTTP/1.1 502 no\r\n\r\n", "HTTP/1.1 200\r\n\r\ntunnelled"] {
            let (mut peer, _) = listener.accept().await.expect("accept");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(peer.read_u8().await.expect("the CONNECT"));
            }
            peer.write_all(answer.as_bytes()).await.expect("answer");
            asked.push(String::from_utf8(head).expect("text"));
        }
        asked
    };
    let addrs: [SocketAddr; 2] = [
        "[2001:db8::7]:443".parse().expect("v6"),
        "203.0.113.7:443".parse().expect("v4"),
    ];
    let until = Instant::now() + Duration::from_secs(20);
    let tunnel = each(&addrs, until, |addr, until| {
        let hop = &hop;
        async move { hop.tunnel(&addr.to_string(), until).await }
    });
    let (socket, asked) = tokio::join!(tunnel, answers);
    assert!(asked[0].starts_with("CONNECT [2001:db8::7]:443 HTTP/1.1\r\n"));
    assert!(asked[1].starts_with("CONNECT 203.0.113.7:443 HTTP/1.1\r\n"));
    assert!(asked[1].contains("\r\nProxy-Authorization: Basic dTpw\r\n"));
    let mut rest = String::new();
    let mut socket = socket.expect("the second address answers");
    socket.read_to_string(&mut rest).await.expect("read");
    assert_eq!(rest, "tunnelled", "nothing past the head is taken");
}
