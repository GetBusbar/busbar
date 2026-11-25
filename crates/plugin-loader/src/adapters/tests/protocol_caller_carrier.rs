// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_PROTOCOL_CALLER_CARRIER (BYOK-MODEL rule 1, INTERFACE-MOVE row 15): per protocol word, the head fields a
//! caller may present its own upstream credential on, in preference order, in the auth kind's carrier grammar
//! (one parser, `adapters::auth::decode_carrier`). The loader keeps them in describe order and refuses an
//! undeclared word, a fifth carrier for one word, a field twice for one word, a non-header place, a proof
//! flag and a body off the grammar. A describe stating none loads with none.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::auth::{self as a, CarrierRec};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{tag as g, Records, Reply, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.protocol_caller_carrier");

/// One carrier as a plane states it: (word, place, flags, field, scheme).
type Stated<'a> = (&'a str, u32, u32, &'a str, Option<&'a str>);

fn describe(carriers: &[Stated<'_>]) -> Result<PlaneDescribe, DescribeInvalid> {
    describe_shaped(carriers, Shape::Whole)
}

/// How a stated carrier's body departs from the grammar (`Whole`: it does not).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Whole,
    /// No protocol word first.
    NoWord,
    /// No DC_FIELD.
    NoField,
    /// A nested record the grammar does not hold, after the scheme.
    UnknownNested,
}

fn describe_shaped(
    carriers: &[Stated<'_>],
    shape: Shape,
) -> Result<PlaneDescribe, DescribeInvalid> {
    let mut r = Reply::new();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let rec = p::RouteRec {
        route: 1,
        methods: 1 << 2,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/plane-a/{*rest}")
        .unwrap();
    let mut admission = Vec::new();
    for word in [1u32, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"agent");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
    r.put_text(t::D_PROVIDER_PROTOCOL, "alpha").unwrap();
    for (word, place, flags, field, scheme) in carriers {
        r.put_pod_nested(
            t::D_PROTOCOL_CALLER_CARRIER,
            &CarrierRec {
                place: *place,
                flags: *flags,
            },
            |w| {
                if shape != Shape::NoWord {
                    w.put_text(g::TEXT, word)?;
                }
                if shape != Shape::NoField {
                    w.put_text(a::tag::DC_FIELD, field)?;
                }
                if let Some(scheme) = scheme {
                    w.put_text(a::tag::DC_SCHEME, scheme)?;
                }
                if shape == Shape::UnknownNested {
                    w.put_text(g::TEXT, "extra")?;
                }
                Ok(())
            },
        )
        .unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

#[test]
fn carriers_are_kept_per_word_in_preference_order() {
    let d = describe(&[
        ("alpha", a::CF_HEADER, 0, "authorization", Some("Bearer")),
        ("alpha", a::CF_HEADER, 0, "x-api-key", None),
    ])
    .expect("loads");
    let got: Vec<(&str, &str, Option<&str>)> = d
        .caller_carriers
        .iter()
        .map(|c| (&*c.protocol, &*c.carrier.field, c.carrier.scheme.as_deref()))
        .collect();
    assert_eq!(
        got,
        [
            ("alpha", "authorization", Some("Bearer")),
            ("alpha", "x-api-key", None)
        ]
    );
}

#[test]
fn a_describe_stating_none_loads_with_none() {
    assert!(describe(&[]).unwrap().caller_carriers.is_empty());
}

#[test]
fn an_undeclared_protocol_word_is_refused() {
    assert_eq!(
        describe(&[("beta", a::CF_HEADER, 0, "x-api-key", None)]).unwrap_err(),
        BAD
    );
}

#[test]
fn a_fifth_carrier_for_one_word_and_a_field_twice_are_refused() {
    let four = [
        ("alpha", a::CF_HEADER, 0, "k1", None),
        ("alpha", a::CF_HEADER, 0, "k2", None),
        ("alpha", a::CF_HEADER, 0, "k3", None),
        ("alpha", a::CF_HEADER, 0, "k4", None),
    ];
    assert_eq!(describe(&four).unwrap().caller_carriers.len(), 4);
    let mut five = four.to_vec();
    five.push(("alpha", a::CF_HEADER, 0, "k5", None));
    assert_eq!(describe(&five).unwrap_err(), BAD);
    assert_eq!(
        describe(&[
            ("alpha", a::CF_HEADER, 0, "x-api-key", None),
            ("alpha", a::CF_HEADER, 0, "x-api-key", None),
        ])
        .unwrap_err(),
        BAD
    );
}

#[test]
fn only_a_head_field_without_proof_in_the_carrier_grammar_is_admitted() {
    for (place, flags, field) in [
        (a::CF_QUERY, 0, "key"),
        (a::CF_COOKIE, 0, "session"),
        (a::CF_HEADER, a::CF_PROOF, "dpop"),
        (a::CF_HEADER, 0, "X-Api-Key"),
        (a::CF_HEADER, 0, ""),
    ] {
        assert_eq!(
            describe(&[("alpha", place, flags, field, None)]).unwrap_err(),
            BAD,
            "{place} {flags} {field}"
        );
    }
}

/// Row 15 (kinds/plane.rs D_PROTOCOL_CALLER_CARRIER): `DC_SCHEME` is only `Bearer`, and only on `authorization`. Any
/// other scheme, or a scheme on another field, is a describe the loader refuses; `Bearer` on `authorization`, and no
/// scheme on any field, load.
#[test]
fn a_scheme_is_only_bearer_on_authorization() {
    for (field, scheme) in [
        ("authorization", "Basic"),
        ("authorization", "bearer"),
        ("authorization", "Token"),
        ("x-api-key", "Bearer"),
        ("x-api-key", "Basic"),
    ] {
        assert_eq!(
            describe(&[("alpha", a::CF_HEADER, 0, field, Some(scheme))]).err(),
            Some(BAD),
            "{field} {scheme}"
        );
    }
    assert!(describe(&[("alpha", a::CF_HEADER, 0, "authorization", Some("Bearer"))]).is_ok());
    assert!(describe(&[("alpha", a::CF_HEADER, 0, "authorization", None)]).is_ok());
    assert!(describe(&[("alpha", a::CF_HEADER, 0, "x-api-key", None)]).is_ok());
}

/// Row 15: a carrier body off the grammar is refused: an unknown nested field (after the scheme), no DC_FIELD, no
/// protocol word.
#[test]
fn a_carrier_body_off_the_grammar_is_refused() {
    for (what, shape) in [
        ("unknown nested field", Shape::UnknownNested),
        ("missing DC_FIELD", Shape::NoField),
        ("missing protocol word", Shape::NoWord),
    ] {
        assert_eq!(
            describe_shaped(
                &[("alpha", a::CF_HEADER, 0, "authorization", Some("Bearer"))],
                shape
            )
            .err(),
            Some(BAD),
            "{what}"
        );
    }
}
