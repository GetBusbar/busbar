// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for plane `D_PROTOCOL_CALLER_CARRIER` describe validation and bounds.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_sdk::auth::{self as a, CarrierRec};
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.protocol_caller_carrier");

type Stated<'a> = (&'a str, u32, u32, &'a str, Option<&'a str>);

fn describe(carriers: &[Stated<'_>]) -> Result<PlaneDescribe, DescribeInvalid> {
    describe_shaped(carriers, Shape::Whole, false)
}

fn describe_then(
    carriers: &[Stated<'_>],
    then_bad: bool,
) -> Result<PlaneDescribe, DescribeInvalid> {
    describe_shaped(carriers, Shape::Whole, then_bad)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Whole,
    NoWord,
    NoField,
    UnknownNested,
}

fn describe_shaped(
    carriers: &[Stated<'_>],
    shape: Shape,
    then_bad: bool,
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
    if then_bad {
        r.put_text(t::D_HEAD_READ, "NOT A FIELD").unwrap();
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
    assert_eq!(
        describe(&[("alpha", a::CF_HEADER, 0, "authorization", None)]).err(),
        Some(BAD)
    );
    assert!(describe(&[("alpha", a::CF_HEADER, 0, "x-api-key", None)]).is_ok());
}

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
                shape,
                false
            )
            .err(),
            Some(BAD),
            "{what}"
        );
    }
}

#[test]
fn the_per_word_bound_is_judged_at_push() {
    let five: Vec<Stated<'_>> = ["k1", "k2", "k3", "k4", "k5"]
        .into_iter()
        .map(|field| ("alpha", a::CF_HEADER, 0, field, None))
        .collect();
    assert_eq!(
        describe_then(&five, true).err(),
        Some(BAD),
        "a fifth carrier"
    );
    assert_eq!(
        describe_then(
            &[
                ("alpha", a::CF_HEADER, 0, "x-api-key", None),
                ("alpha", a::CF_HEADER, 0, "x-api-key", None),
            ],
            true
        )
        .err(),
        Some(BAD),
        "a field twice for one word"
    );
    assert_eq!(
        describe_then(&five[..4], true).err(),
        Some(DescribeInvalid("describe.head_read"))
    );
}

#[test]
fn a_scheme_is_only_bearer_and_only_on_authorization() {
    for (field, scheme) in [
        ("x-api-key", "Bearer"),
        ("authorization", "Basic"),
        ("authorization", "Token"),
        ("authorization", "bearer"),
    ] {
        assert_eq!(
            describe(&[("alpha", a::CF_HEADER, 0, field, Some(scheme))]).err(),
            Some(BAD),
            "{field} {scheme}"
        );
    }
    assert!(describe(&[("alpha", a::CF_HEADER, 0, "authorization", Some("Bearer"))]).is_ok());
}

#[test]
fn a_bare_authorization_carrier_is_refused_at_load() {
    assert_eq!(
        describe(&[("alpha", a::CF_HEADER, 0, "authorization", None)]).err(),
        Some(BAD)
    );
}

#[test]
fn the_carriers_of_one_describe_are_bounded_in_total_at_push() {
    let words: Vec<String> = (0..=crate::adapters::plane::CALLER_CARRIERS_PER_DESCRIBE)
        .map(|n| format!("word{n}"))
        .collect();
    let stated: Vec<Stated<'_>> = words
        .iter()
        .map(|word| (word.as_str(), a::CF_HEADER, 0, "x-api-key", None))
        .collect();
    assert_eq!(
        describe_then(&stated, true).err(),
        Some(BAD),
        "one carrier past the total bound is refused at its push"
    );
    assert_eq!(
        describe_then(&stated[..stated.len() - 1], true).err(),
        Some(DescribeInvalid("describe.head_read")),
        "at the bound the carriers are held; the later malformed record is what is refused"
    );
}
