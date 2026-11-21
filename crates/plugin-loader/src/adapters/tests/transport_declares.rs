// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE R9 (NEEDS 276): core reads what a transport declares about its wire, and refuses a
//! malformed declaration at open.

use busbar_plugin_abi::transport::{tag as t, SCH_DATAGRAM, SCH_TLS};
use busbar_ports::codec::transport::decode_declares;
use busbar_ports::transport::{DeclaredScheme, TransportDeclares};

fn scheme(port: u32, flags: u32, name: &str) -> (u16, Vec<u8>) {
    let mut b = port.to_le_bytes().to_vec();
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(name.as_bytes());
    (t::D_SCHEME, b)
}

fn text(tag: u16, s: &str) -> (u16, Vec<u8>) {
    (tag, s.as_bytes().to_vec())
}

fn decode(items: &[(u16, Vec<u8>)]) -> Result<TransportDeclares, ()> {
    decode_declares(items.iter().map(|(t, b)| (*t, b.as_slice()))).map_err(|_| ())
}

#[test]
fn every_declaration_is_read() {
    let d = decode(&[
        scheme(80, 0, "xyz"),
        scheme(443, SCH_TLS, "xyzs"),
        scheme(5004, SCH_DATAGRAM | SCH_TLS, "xyz-dg"),
        text(t::D_UPGRADE_WORD, "X-Proto"),
        (t::D_MESSAGES, Vec::new()),
        text(t::D_OWNED_HEAD, "x-proto-key"),
        (t::D_IDLE, Vec::new()),
        text(t::D_PROTOCOL, "xyz"),
    ])
    .expect("a whole declaration");
    assert_eq!(
        d.schemes.as_ref(),
        [
            DeclaredScheme {
                scheme: "xyz".into(),
                default_port: 80,
                tls: false,
                datagram: false
            },
            DeclaredScheme {
                scheme: "xyzs".into(),
                default_port: 443,
                tls: true,
                datagram: false
            },
            DeclaredScheme {
                scheme: "xyz-dg".into(),
                default_port: 5004,
                tls: true,
                datagram: true
            },
        ]
    );
    assert_eq!(d.upgrade_words.as_ref(), [Box::from("x-proto")]);
    assert!(d.messages);
    assert_eq!(d.owned_head.as_ref(), [Box::from("x-proto-key")]);
    assert!(d.idle);
    // An image that states no D_IDLE is never sent the idle notice.
    assert!(
        !decode(&[(t::D_MESSAGES, Vec::new())])
            .expect("a declaration without D_IDLE")
            .idle
    );
    assert_eq!(decode(&[]), Ok(TransportDeclares::default()));
}

#[test]
fn a_malformed_declaration_is_refused() {
    let nine: Vec<_> = (0..9).map(|i| scheme(1, 0, &format!("s{i}"))).collect();
    let five: Vec<_> = (0..5)
        .map(|i| text(t::D_UPGRADE_WORD, &format!("w{i}")))
        .collect();
    let many: Vec<_> = (0..17)
        .map(|i| text(t::D_OWNED_HEAD, &format!("f{i}")))
        .collect();
    for (why, items) in [
        ("port 0", vec![scheme(0, 0, "xyz")]),
        ("port above 65535", vec![scheme(65_536, 0, "xyz")]),
        (
            "scheme twice",
            vec![scheme(1, 0, "xyz"), scheme(2, 0, "xyz")],
        ),
        ("unknown flag", vec![scheme(1, 4, "xyz")]),
        ("upper-case scheme", vec![scheme(1, 0, "Xyz")]),
        ("no scheme text", vec![scheme(1, 0, "")]),
        ("more than 8 schemes", nine),
        ("more than 4 words", five),
        (
            "word twice",
            vec![text(t::D_UPGRADE_WORD, "w"), text(t::D_UPGRADE_WORD, "W")],
        ),
        ("word not a token", vec![text(t::D_UPGRADE_WORD, "a b")]),
        (
            "messages twice",
            vec![(t::D_MESSAGES, Vec::new()), (t::D_MESSAGES, Vec::new())],
        ),
        ("messages with a body", vec![(t::D_MESSAGES, b"x".to_vec())]),
        ("more than 16 fields", many),
        ("field not lowercase", vec![text(t::D_OWNED_HEAD, "X-Key")]),
        (
            "field twice",
            vec![text(t::D_OWNED_HEAD, "k"), text(t::D_OWNED_HEAD, "k")],
        ),
        (
            "idle twice",
            vec![(t::D_IDLE, Vec::new()), (t::D_IDLE, Vec::new())],
        ),
        ("idle with a body", vec![(t::D_IDLE, b"x".to_vec())]),
    ] {
        assert!(decode(&items).is_err(), "{why}");
    }
}
