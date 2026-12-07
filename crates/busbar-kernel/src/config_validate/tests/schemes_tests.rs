// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::plane::{CARRIER_DATAGRAM, CARRIER_STDIO};
use busbar_ports::plane::core_carrier::{
    FRAMED_DUPLEX as CARRIER_FRAMED_DUPLEX, FRAMED_MESSAGES as CARRIER_FRAMED_MESSAGES,
    HTTP as CARRIER_HTTP,
};

fn declared(scheme: &str, secured: bool, default_port: u16) -> DeclaredScheme {
    DeclaredScheme {
        scheme: Box::from(scheme),
        secured,
        default_port,
    }
}

/// ARCH-E12 (BOUNDARY KA-F20): a table built from declarations alone serves a scheme no engine source names, on
/// the port and security its transport declared, and has no row for a scheme no transport declares, however
/// common its word.
#[test]
fn the_table_is_what_the_transports_declare_and_nothing_else() {
    let proto = [
        declared("x-proto", true, 7443),
        declared("x-proto+plain", false, 7080),
    ];
    let table = SchemeTable::from_declared(&[DeclaredCarrier {
        carrier: CARRIER_HTTP,
        schemes: &proto,
        rides_streams: false,
        messages: false,
    }])
    .expect("a valid declaration");
    let row = table.dial_scheme_of_url("X-PROTO://h/p").expect("declared");
    assert_eq!(
        (row.secured, row.default_port, row.word()),
        (true, 7443, "x-proto")
    );
    assert_eq!(row.carrier(CARRIER_DEFAULT), Ok(CARRIER_HTTP));
    let plain = table.dial_scheme("x-proto+plain").expect("declared");
    assert_eq!((plain.secured, plain.default_port), (false, 7080));
    for word in ["http", "https", "ws", "wss"] {
        let why = table.dial_scheme(word).expect_err(word);
        let text = why.to_string();
        assert!(text.contains(&format!("`{word}`")), "{text}");
        assert!(
            text.contains("`x-proto`") && text.contains("`x-proto+plain`"),
            "{text}"
        );
    }
    let none = SchemeTable::from_declared(&[]).expect("an empty table");
    assert!(
        none.dial_scheme("https").is_err(),
        "no transport, no scheme"
    );
}

/// A scheme is dialled by exactly one carrier; a word that is not a scheme, port 0 and carrier 0 are refused.
#[test]
fn a_declaration_core_cannot_dial_is_refused_whole() {
    let one = [declared("x-proto", false, 80)];
    let again = [declared("X-Proto", true, 443)];
    let twice = SchemeTable::from_declared(&[
        DeclaredCarrier {
            carrier: CARRIER_HTTP,
            schemes: &one,
            rides_streams: false,
            messages: false,
        },
        DeclaredCarrier {
            carrier: CARRIER_FRAMED_DUPLEX,
            schemes: &again,
            rides_streams: false,
            messages: true,
        },
    ]);
    assert!(twice
        .expect_err("one scheme, one carrier")
        .contains("`x-proto`"));
    for bad in [
        declared("", false, 80),
        declared("9p", false, 80),
        declared("a b", false, 80),
        declared("x:y", false, 80),
        declared(&"a".repeat(33), false, 80),
        declared("x-proto", false, 0),
    ] {
        let schemes = [bad.clone()];
        assert!(
            SchemeTable::from_declared(&[DeclaredCarrier {
                carrier: CARRIER_HTTP,
                schemes: &schemes,
                rides_streams: false,
                messages: false,
            }])
            .is_err(),
            "{bad:?}"
        );
    }
    assert!(SchemeTable::from_declared(&[DeclaredCarrier {
        carrier: CARRIER_DEFAULT,
        schemes: &one,
        rides_streams: false,
        messages: false,
    }])
    .is_err());
}

/// The carriers a plane may name for a scheme: its own, and on a byte-stream scheme every carrier that rides
/// another's stream; a message-framing scheme carries only its own. Nothing else, whatever the number.
#[test]
fn the_explicit_carriers_follow_the_declarations() {
    let stream = [declared("x-stream", true, 443)];
    let messages = [declared("x-msg", true, 443)];
    let table = SchemeTable::from_declared(&[
        DeclaredCarrier {
            carrier: CARRIER_HTTP,
            schemes: &stream,
            rides_streams: false,
            messages: false,
        },
        DeclaredCarrier {
            carrier: CARRIER_FRAMED_MESSAGES,
            schemes: &[],
            rides_streams: true,
            messages: false,
        },
        DeclaredCarrier {
            carrier: CARRIER_FRAMED_DUPLEX,
            schemes: &messages,
            rides_streams: false,
            messages: true,
        },
    ])
    .expect("valid");
    let on_stream = table.dial_scheme("x-stream").expect("declared");
    assert_eq!(
        on_stream.carrier(CARRIER_FRAMED_MESSAGES),
        Ok(CARRIER_FRAMED_MESSAGES)
    );
    let on_messages = table.dial_scheme("x-msg").expect("declared");
    assert_eq!(
        on_messages.carrier(CARRIER_DEFAULT),
        Ok(CARRIER_FRAMED_DUPLEX)
    );
    for (row, refused) in [
        (
            &on_stream,
            &[
                CARRIER_FRAMED_DUPLEX,
                CARRIER_DATAGRAM,
                CARRIER_STDIO,
                6,
                u32::MAX,
            ][..],
        ),
        (
            &on_messages,
            &[
                CARRIER_HTTP,
                CARRIER_FRAMED_MESSAGES,
                CARRIER_DATAGRAM,
                CARRIER_STDIO,
                7,
            ][..],
        ),
    ] {
        for carrier in refused {
            let why = row.carrier(*carrier).expect_err("not allowed");
            assert_eq!(
                why,
                SchemeRefused::CarrierNotAllowed {
                    scheme: Arc::from(row.word()),
                    carrier: *carrier
                }
            );
            let text = why.to_string();
            assert!(
                text.contains(&format!("carrier {carrier}"))
                    && text.contains(&format!("`{}`", row.word())),
                "{text}"
            );
        }
    }
    assert_eq!(
        table.spelled_for("x-stream://h/p?q", CARRIER_FRAMED_DUPLEX),
        Some("x-msg://h/p?q".to_owned())
    );
    assert_eq!(
        table.spelled_for("x-msg://h/p", CARRIER_FRAMED_DUPLEX),
        None
    );
    assert_eq!(
        table.spelled_for("gopher://h/p", CARRIER_FRAMED_DUPLEX),
        None
    );
}

/// A destination takes its scheme from before the first `://`; none is refused naming the accepted schemes.
#[test]
fn a_destination_takes_its_scheme_from_before_the_first_separator() {
    let schemes = [declared("x-proto", false, 80)];
    let table = SchemeTable::from_declared(&[DeclaredCarrier {
        carrier: CARRIER_HTTP,
        schemes: &schemes,
        rides_streams: false,
        messages: false,
    }])
    .expect("valid");
    assert!(table.dial_scheme_of_url("x-proto://h/a?b://c").is_ok());
    for missing in ["h/v1", ""] {
        let why = table.dial_scheme_of_url(missing).expect_err(missing);
        assert!(matches!(why, SchemeRefused::Missing { .. }));
        assert!(why.to_string().contains("`x-proto`"));
    }
    for unknown in ["", "http ", " x-proto", "x-proto:"] {
        assert!(table.dial_scheme(unknown).is_err(), "{unknown:?}");
    }
}

/// Install is once per process: the same table again is accepted, another is refused.
#[test]
fn the_installed_table_is_fixed_for_the_process() {
    let installed = INSTALLED.get().cloned().unwrap_or_else(bridge);
    assert_eq!(install(installed.clone()), Ok(()));
    assert_eq!(install(installed), Ok(()));
    let other = SchemeTable::from_declared(&[]).expect("empty");
    assert!(install(other).is_err());
}

/// The phase-1 bridge states what the distribution's carriers declared before transport 1.1 (ARCH-E12): the
/// process table dials them until the root installs the declared one.
#[test]
fn the_bridge_rows_are_the_distributions_declarations() {
    let bridge = bridge();
    for (scheme, secured, port, default) in [
        ("http", false, 80, CARRIER_HTTP),
        ("https", true, 443, CARRIER_HTTP),
        ("ws", false, 80, CARRIER_FRAMED_DUPLEX),
        ("wss", true, 443, CARRIER_FRAMED_DUPLEX),
    ] {
        let row = bridge.dial_scheme(scheme).expect(scheme);
        assert_eq!((row.secured, row.default_port), (secured, port), "{scheme}");
        assert_eq!(row.carrier(CARRIER_DEFAULT), Ok(default), "{scheme}");
    }
    assert_eq!(
        bridge.spelled_for("https://h/x", CARRIER_FRAMED_DUPLEX),
        Some("wss://h/x".to_owned())
    );
}

/// E01 phase 2 (T_PROTOCOL): the carrier a plane's protocol word names is the one whose transport declares the
/// word (`D_PROTOCOL`), compared without case; core holds no word itself. A word no transport declares names no
/// carrier, a scheme is not a protocol word, and a declared word no plane can state is no row. One word declared
/// by two carriers, or a declaration on carrier 0, refuses the table. The carriers are opaque numbers to it.
#[test]
fn a_protocol_word_picks_the_carrier_whose_transport_declares_it() {
    let (stream, framed, other) = (11, 12, 13);
    let schemes = [declared("x-stream", false, 7080)];
    let base = || {
        SchemeTable::from_declared(&[DeclaredCarrier {
            carrier: stream,
            schemes: &schemes,
            rides_streams: false,
            messages: false,
        }])
        .expect("a valid declaration")
    };
    let framed_words: [Box<str>; 3] = [
        Box::from("X-Framed"),
        Box::from("x-framed"),
        Box::from("not/a word"),
    ];
    let other_words: [Box<str>; 1] = [Box::from("x-other.2+b")];
    let table = base()
        .with_protocols([(framed, &framed_words[..]), (other, &other_words[..])])
        .expect("one word, one carrier");
    assert_eq!(table.carrier_of_protocol("x-framed"), Some(framed));
    assert_eq!(table.carrier_of_protocol("X-FRAMED"), Some(framed));
    assert_eq!(table.carrier_of_protocol("x-other.2+b"), Some(other));
    assert_eq!(table.carrier_of_protocol("x-unknown"), None);
    assert_eq!(
        table.carrier_of_protocol("x-stream"),
        None,
        "a scheme is not a protocol word"
    );
    assert_eq!(table.carrier_of_protocol("not/a word"), None);
    assert_eq!(
        base().carrier_of_protocol("x-framed"),
        None,
        "no declaration, no word"
    );

    let twice: [Box<str>; 1] = [Box::from("x-framed")];
    let why = base()
        .with_protocols([(framed, &twice[..]), (other, &twice[..])])
        .expect_err("one word, two carriers");
    assert!(why.contains("`x-framed`"), "{why}");
    assert!(base()
        .with_protocols([(CARRIER_DEFAULT, &twice[..])])
        .is_err());
}

/// Until the root installs the declared table, the process table is the phase-1 bridge, which names no protocol:
/// every word is UNCARRIED (never a carrier number, never the route's default).
#[test]
fn before_the_declared_table_every_word_is_uncarried() {
    assert!(bridge().protocols.is_empty());
    assert_ne!(UNCARRIED, CARRIER_DEFAULT);
    for kept in [CARRIER_DATAGRAM, CARRIER_STDIO] {
        assert_ne!(UNCARRIED, kept, "a carrier number the interface keeps");
    }
}

/// LIM-UNCARRIED: the uncarried sentinel is exactly `u32::MAX`; a word no transport declares
/// resolves to it, while the largest real carrier number (`u32::MAX - 1`) is a carrier like any.
#[test]
fn uncarried_sentinel_is_distinct_and_pinned() {
    assert_eq!(UNCARRIED, u32::MAX);
    assert_eq!(UNCARRIED, 4_294_967_295);
    let schemes = [declared("x-stream", false, 7080)];
    let words: [Box<str>; 1] = [Box::from("x-largest")];
    let table = SchemeTable::from_declared(&[DeclaredCarrier {
        carrier: 11,
        schemes: &schemes,
        rides_streams: false,
        messages: false,
    }])
    .expect("a valid declaration")
    .with_protocols([(u32::MAX - 1, &words[..])])
    .expect("the largest real carrier number declares a protocol");
    assert_eq!(
        table.carrier_of_protocol("x-largest"),
        Some(4_294_967_294),
        "u32::MAX - 1 is a real carrier"
    );
    assert_eq!(table.carrier_of_protocol("x-undeclared"), None);
    assert_eq!(
        carrier_of_protocol("x-f3-never-declared"),
        4_294_967_295,
        "a word no transport declares rides the uncarried sentinel"
    );
}
