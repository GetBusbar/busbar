// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The outbound carrier table (dial decision v2, sections 2.3 to 2.5): one supplier per carrier, a checked read of
//! an untrusted carrier number, the build's assignment refused when doubled, validated on described facts, and
//! bound once to the opened instances.

use std::sync::Arc;

use busbar_plugin_abi::plane::{CARRIER_DATAGRAM, CARRIER_DEFAULT, CARRIER_STDIO};
use busbar_plugin_abi::transport::{FB_CLIENT, FB_DATAGRAM, FB_SERVER};
use busbar_plugin_abi::types::KindCode;
use busbar_ports::plane::core_carrier;

use super::{CarrierRefused, Carriers, NativeFramers};
use crate::root::min3_boot::transports::tests::{declaring_framing, with_facts};

const FOUR: [(u32, &str); 4] = [
    (core_carrier::HTTP, "stream-image"),
    (core_carrier::FRAMED_MESSAGES, "rpc-image"),
    (core_carrier::FRAMED_DUPLEX, "session-image"),
    (CARRIER_DATAGRAM, "datagram-image"),
];

fn table(pairs: &[(u32, &str)]) -> Result<Carriers<Arc<str>>, String> {
    Carriers::of(
        pairs
            .iter()
            .map(|(carrier, identity)| Ok((*carrier, Arc::from(*identity)))),
    )
}

fn described<'r>(
    rows: &'r [(&'r str, KindCode, u64)],
) -> impl Fn(&str) -> Option<(KindCode, u64)> + 'r {
    move |identity| {
        rows.iter()
            .find(|(id, _, _)| *id == identity)
            .map(|(_, kind, facts)| (*kind, *facts))
    }
}

#[test]
fn the_checked_read_refuses_zero_stdio_and_out_of_range_without_a_panic() {
    let empty = table(&[]).expect("an empty assignment");
    let full = table(&FOUR).expect("the four carriers");
    for carriers in [&empty, &full] {
        assert_eq!(
            carriers.get(CARRIER_DEFAULT),
            Err(CarrierRefused::Unresolved)
        );
        assert_eq!(carriers.get(CARRIER_STDIO), Err(CarrierRefused::Stdio));
        for out in [6, 7, 1_000, u32::MAX] {
            assert_eq!(carriers.get(out), Err(CarrierRefused::OutOfRange(out)));
        }
    }
    for (carrier, _) in FOUR {
        assert_eq!(empty.get(carrier), Err(CarrierRefused::NoSupplier(carrier)));
    }
    assert!(CarrierRefused::Unresolved
        .to_string()
        .contains("core fault"));
    assert!(CarrierRefused::Stdio.to_string().contains("core fault"));
    assert!(CarrierRefused::OutOfRange(6)
        .to_string()
        .contains("the plane's exchange is refused"));
    assert!(CarrierRefused::NoSupplier(core_carrier::FRAMED_MESSAGES)
        .to_string()
        .contains("`framed-messages`"));
}

#[test]
fn each_carrier_reads_its_own_supplier() {
    let full = table(&FOUR).expect("the four carriers");
    for (carrier, identity) in FOUR {
        assert_eq!(&**full.get(carrier).expect("assigned"), identity);
    }
    let one = table(&[(core_carrier::FRAMED_DUPLEX, "ws")]).expect("one carrier");
    assert_eq!(
        &**one.get(core_carrier::FRAMED_DUPLEX).expect("assigned"),
        "ws"
    );
    for carrier in [
        core_carrier::HTTP,
        core_carrier::FRAMED_MESSAGES,
        CARRIER_DATAGRAM,
    ] {
        assert_eq!(one.get(carrier), Err(CarrierRefused::NoSupplier(carrier)));
    }
}

#[test]
fn a_doubled_carrier_an_image_under_two_carriers_and_a_bad_number_are_refused() {
    let doubled = table(&[(core_carrier::HTTP, "a"), (core_carrier::HTTP, "b")])
        .err()
        .expect("a carrier assigned twice");
    assert!(doubled.contains("`http` is assigned twice"), "{doubled}");
    let two = table(&[
        (core_carrier::HTTP, "a"),
        (core_carrier::FRAMED_MESSAGES, "a"),
    ])
    .err()
    .expect("one image under two carriers");
    assert!(
        two.contains("`a` is assigned two carriers, `http` and `framed-messages`"),
        "{two}"
    );
    for bad in [CARRIER_DEFAULT, CARRIER_STDIO, 9] {
        assert!(table(&[(bad, "a")]).is_err(), "carrier {bad} has no slot");
    }
    let admission = Carriers::of([Err::<(u32, Arc<str>), String>("refused header".into())])
        .err()
        .expect("a header that does not admit refuses the assignment");
    assert_eq!(admission, "refused header");
}

#[test]
fn validation_reads_the_described_kind_and_role() {
    let full = table(&FOUR).expect("the four carriers");
    let good = [
        ("stream-image", KindCode::Transport, FB_SERVER | FB_CLIENT),
        ("rpc-image", KindCode::Transport, FB_CLIENT),
        ("session-image", KindCode::Transport, FB_CLIENT),
        ("datagram-image", KindCode::Transport, FB_DATAGRAM),
    ];
    full.check(described(&good))
        .expect("each image holds its carrier's role");
    table(&[])
        .expect("an empty assignment")
        .check(described(&[]))
        .expect("nothing assigned, nothing to check");

    let missing = full
        .check(described(&good[1..]))
        .err()
        .expect("an assigned image that is not admitted");
    assert!(
        missing.contains("`http`") && missing.contains("not admitted"),
        "{missing}"
    );

    for (row, kind, facts, carrier) in [
        (0, KindCode::Transport, FB_SERVER, "`http`"),
        (0, KindCode::Transport, FB_CLIENT | FB_DATAGRAM, "`http`"),
        (2, KindCode::Plane, FB_CLIENT, "`framed-duplex`"),
        (3, KindCode::Transport, FB_CLIENT, "`rtc`"),
    ] {
        let mut rows = good.to_vec();
        rows[row].1 = kind;
        rows[row].2 = facts;
        let refused = full
            .check(described(&rows))
            .err()
            .expect("the wrong kind or role");
        assert!(refused.contains(carrier), "{refused}");
    }
}

#[test]
fn the_opened_table_lends_the_assigned_instance_and_refuses_the_rest() {
    let http = with_facts("stream-image", FB_SERVER | FB_CLIENT);
    let rtc = with_facts("datagram-image", FB_DATAGRAM);
    let (http_port, rtc_port) = (Arc::clone(&http.port), Arc::clone(&rtc.port));
    let assigned = table(&[
        (core_carrier::HTTP, "stream-image"),
        (CARRIER_DATAGRAM, "datagram-image"),
    ])
    .expect("two carriers");
    let framers = NativeFramers::new(vec![with_facts("other", FB_CLIENT), rtc, http])
        .carrying(&assigned)
        .expect("each assigned image is opened");

    let lent = framers
        .for_carrier(core_carrier::HTTP)
        .expect("http is assigned");
    assert_eq!(&*lent.instance, "stream-image");
    assert!(Arc::ptr_eq(&lent.port, &http_port));
    assert_eq!(
        Arc::strong_count(&http_port),
        2,
        "a lookup borrows: the served table and the test's copy hold the port, the lookup takes no count"
    );
    let rtc_lent = framers
        .for_carrier(CARRIER_DATAGRAM)
        .expect("rtc is assigned");
    assert!(Arc::ptr_eq(&rtc_lent.port, &rtc_port));

    for carrier in [core_carrier::FRAMED_MESSAGES, core_carrier::FRAMED_DUPLEX] {
        assert_eq!(
            framers.for_carrier(carrier).err(),
            Some(CarrierRefused::NoSupplier(carrier))
        );
    }
    assert_eq!(
        framers.for_carrier(CARRIER_DEFAULT).err(),
        Some(CarrierRefused::Unresolved)
    );
    assert_eq!(
        framers.for_carrier(CARRIER_STDIO).err(),
        Some(CarrierRefused::Stdio)
    );
    assert_eq!(
        framers.for_carrier(6).err(),
        Some(CarrierRefused::OutOfRange(6))
    );

    let held = framers.clone();
    drop(framers);
    assert_eq!(
        &*held
            .for_carrier(core_carrier::HTTP)
            .expect("the generation keeps its table")
            .instance,
        "stream-image"
    );
    assert_eq!(
        held.carrier_line(),
        "outbound carriers (assigned by the build): http=stream-image framed-messages=none framed-duplex=none \
         rtc=datagram-image"
    );
}

#[test]
fn an_assigned_image_with_no_opened_instance_refuses_the_boot() {
    let assigned = table(&[(core_carrier::FRAMED_MESSAGES, "rpc-image")]).expect("one carrier");
    let refused = NativeFramers::new(vec![with_facts("stream-image", FB_CLIENT)])
        .carrying(&assigned)
        .err()
        .expect("the assigned image was not opened");
    assert!(
        refused.contains("`framed-messages`") && refused.contains("no opened instance"),
        "{refused}"
    );
    let none = NativeFramers::new(Vec::new())
        .carrying(&table(&[]).expect("an empty assignment"))
        .expect("nothing assigned binds nothing");
    assert_eq!(
        none.carrier_line(),
        "outbound carriers (assigned by the build): http=none framed-messages=none framed-duplex=none rtc=none"
    );
}

#[test]
fn the_build_assignment_and_its_listing_read_the_generated_table() {
    let carriers = super::assigned(crate::LINKED_CARRIERS).expect("the build's assignment admits");
    let lines = super::listing().expect("the listing");
    assert_eq!(lines.len(), 4);
    for ((carrier, word), line) in super::CARRIERS.iter().zip(&lines) {
        assert!(line.starts_with(&format!("  {word}")), "{line}");
        // A carrier the build does not assign is carried by the separately installed image the
        // build names for it ([package.metadata.busbar.installed-carriers]; owner ruling: a former
        // built-in such as a message transport is a separate plugin), when installed; else none.
        match carriers.get(*carrier) {
            Ok(identity) => assert!(
                line.ends_with(&format!(" {identity} (assigned by the build)")),
                "{line}"
            ),
            Err(_) => match crate::INSTALLED_CARRIERS
                .iter()
                .find(|row| row.carrier == *carrier)
            {
                Some(row) => assert!(
                    line.ends_with(&format!(" {} (when installed)", row.identity)),
                    "{line}"
                ),
                None => assert!(line.ends_with(" none"), "{line}"),
            },
        }
    }
    assert!(super::assigned(&[]).is_ok());
}

/// E01 phase 2 (T_PROTOCOL): the table the root installs carries each assigned transport's protocol words
/// (`D_PROTOCOL`), so a plane's word picks the carrier of the transport that declares it; the root names no word.
/// A described image's `D_PROTOCOL` items are read as text (one that is not UTF-8 refuses the image's
/// declarations), and an assignment where no transport states a scheme installs nothing.
#[test]
fn the_installed_table_names_each_transport_by_the_words_it_declares() {
    use busbar_ports::transport::{DeclaredScheme, TransportDeclares};

    let carriers = table(&[
        (core_carrier::HTTP, "stream-image"),
        (core_carrier::FRAMED_DUPLEX, "session-image"),
    ])
    .expect("two carriers");
    let scheme = |word: &str| DeclaredScheme {
        scheme: Box::from(word),
        default_port: 7080,
        tls: false,
        datagram: false,
    };
    let declares = |identity: &str| {
        let (schemes, protocols, messages): (Vec<DeclaredScheme>, Vec<Box<str>>, bool) =
            match identity {
                "stream-image" => (vec![scheme("x-stream")], Vec::new(), false),
                "session-image" => (vec![scheme("x-session")], vec![Box::from("x-proto")], true),
                _ => return None,
            };
        Some(Ok((
            TransportDeclares {
                schemes: schemes.into(),
                messages,
                ..TransportDeclares::default()
            },
            protocols.into(),
        )))
    };
    let built = super::declared_table(&carriers, declares)
        .expect("valid declarations")
        .expect("a transport states a scheme");
    assert_eq!(
        built.carrier_of_protocol("x-proto"),
        Some(core_carrier::FRAMED_DUPLEX)
    );
    assert_eq!(built.carrier_of_protocol("x-stream"), None);
    assert!(built.dial_scheme("x-session").is_ok());

    let schemeless = super::declared_table(&carriers, |_| {
        Some(Ok((
            TransportDeclares::default(),
            Box::from([Box::from("x-proto")]),
        )))
    })
    .expect("valid declarations");
    assert!(
        schemeless.is_none(),
        "no scheme stated: nothing is installed"
    );

    let protocol = busbar_plugin_abi::transport::tag::D_PROTOCOL;
    let items: [(u16, &[u8]); 3] = [
        (protocol, b"x-proto"),
        (busbar_plugin_abi::transport::tag::D_MESSAGES, b""),
        (protocol, b"x-other"),
    ];
    assert_eq!(
        super::declared_protocols(items.into_iter()).as_deref(),
        Some(&[Box::<str>::from("x-proto"), Box::from("x-other")][..])
    );
    let broken: [(u16, &[u8]); 1] = [(protocol, b"\xff")];
    assert_eq!(super::declared_protocols(broken.into_iter()), None);
}

/// G03 (carriers from declarations): the duplex carrier is offered only by an image that DECLARES message framing
/// (`D_MESSAGES`), and a byte-stream carrier only by one that does not. An image that declares nothing is never
/// bridged to the duplex carrier: the boot binding refuses it, naming the carrier (fail closed).
#[test]
fn a_carrier_is_offered_only_when_its_admitted_image_declares_its_framing() {
    let duplex = table(&[(core_carrier::FRAMED_DUPLEX, "session-image")]).expect("one carrier");
    let silent = NativeFramers::new(vec![with_facts("session-image", FB_CLIENT)])
        .carrying(&duplex)
        .err()
        .expect("an image that declares no message framing is not offered the duplex carrier");
    assert!(
        silent.contains("`framed-duplex`") && silent.contains("D_MESSAGES"),
        "{silent}"
    );

    let declared = NativeFramers::new(vec![declaring_framing(
        "session-image",
        FB_CLIENT,
        true,
        &["x-own-a"],
    )])
    .carrying(&duplex)
    .expect("an image that declares message framing is offered the duplex carrier");
    assert_eq!(
        &*declared
            .for_carrier(core_carrier::FRAMED_DUPLEX)
            .expect("offered")
            .instance,
        "session-image"
    );

    for carrier in [core_carrier::HTTP, core_carrier::FRAMED_MESSAGES] {
        let stream = table(&[(carrier, "stream-image")]).expect("one carrier");
        let refused = NativeFramers::new(vec![declaring_framing(
            "stream-image",
            FB_CLIENT,
            true,
            &[],
        )])
        .carrying(&stream)
        .err()
        .expect("a byte-stream carrier is not offered by an image that declares message framing");
        assert!(refused.contains("D_MESSAGES"), "{refused}");
    }
}

/// G03 (handshake heads from declarations): the head lines a carrier's transport owns on its opening are exactly
/// the ones its image declares (`D_OWNED_HEAD`); core supplies none of its own for any carrier.
#[test]
fn a_handshake_head_is_owned_only_through_the_declaration() {
    let duplex = table(&[(core_carrier::FRAMED_DUPLEX, "session-image")]).expect("one carrier");
    if let Ok(framers) =
        NativeFramers::new(vec![with_facts("session-image", FB_CLIENT)]).carrying(&duplex)
    {
        for one in framers.native_carriers() {
            assert!(
                one.owned_head.is_empty() && !one.messages,
                "carrier {} owns head lines its image never declared: {:?}",
                one.carrier,
                one.owned_head
            );
        }
    }

    let framers = NativeFramers::new(vec![declaring_framing(
        "session-image",
        FB_CLIENT,
        true,
        &["x-own-a", "x-own-b"],
    )])
    .carrying(&duplex)
    .expect("a declaring image is offered");
    let carriers = framers.native_carriers();
    assert_eq!(carriers.len(), 1);
    assert!(carriers[0].messages);
    assert_eq!(
        &*carriers[0].owned_head,
        &[Box::<str>::from("x-own-a"), Box::from("x-own-b")][..]
    );

    let stream = table(&[(core_carrier::HTTP, "stream-image")]).expect("one carrier");
    let plain = NativeFramers::new(vec![with_facts("stream-image", FB_SERVER | FB_CLIENT)])
        .carrying(&stream)
        .expect("a byte-stream image that declares nothing is offered its stream carrier");
    let carriers = plain.native_carriers();
    assert_eq!(carriers.len(), 1);
    assert!(!carriers[0].messages && carriers[0].owned_head.is_empty());
}

/// G03: a claim's transport word is served when the build assigns the carrier core's own word names; core names
/// each carrier by its framing, never by a transport's protocol.
#[test]
fn a_claim_is_served_by_the_carrier_core_names_it_by() {
    let duplex = table(&[(core_carrier::FRAMED_DUPLEX, "session-image")]).expect("one carrier");
    assert!(duplex.serves_claim("framed-duplex"));
    assert!(duplex.serves_claim("FRAMED-DUPLEX"));
    assert!(!duplex.serves_claim("http"));
    assert!(!duplex.serves_claim("x-unknown"));
    let stream = table(&[(core_carrier::HTTP, "stream-image")]).expect("one carrier");
    assert!(stream.serves_claim("http"));
    assert!(!stream.serves_claim("framed-duplex"));
}
