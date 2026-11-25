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
    describe_shaped(carriers, Shape::Whole, false)
}

/// [`describe`], the carriers followed (`then_bad`) by a malformed D_UPSTREAM_CARRIER: a describe whose
/// refusal names the carrier item was refused at the carrier's own push, before the later record was read.
fn describe_then(
    carriers: &[Stated<'_>],
    then_bad: bool,
) -> Result<PlaneDescribe, DescribeInvalid> {
    describe_shaped(carriers, Shape::Whole, then_bad)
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
        r.put_text(t::D_UPSTREAM_CARRIER, "NOT A FIELD").unwrap();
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
/// scheme on any field but `authorization`, load. A bare `authorization` is refused (designer 2A-sec-B TC3, the one
/// rule assembly reads; see `a_bare_authorization_carrier_is_refused_at_load`): byok-resit, the move's ok on it
/// changed by that ruling.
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
                shape,
                false
            )
            .err(),
            Some(BAD),
            "{what}"
        );
    }
}

/// Designer 2A-sec P7: the per-word bound (CALLER_CARRIERS_PER_PROTOCOL) and the one-field-per-word rule are
/// judged at each item's push, never after the whole describe is read: the refusal names the carrier item even
/// though a later record is malformed too (the loader never holds more than the bound for a word).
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
    // The control: four carriers then the malformed record is refused for that record.
    assert_eq!(
        describe_then(&five[..4], true).err(),
        Some(DescribeInvalid("describe.upstream_carrier"))
    );
}

/// Designer 2A-sec P7: the tag's promise made true (kinds/plane.rs D_PROTOCOL_CALLER_CARRIER: `DC_SCHEME` only
/// `Bearer`, and only on `authorization`, the reading core's carrier parser gives that field; anything else is
/// DescribeInvalid): a scheme on another field, or another scheme, is refused at load, never left to assembly.
/// `Bearer` is the scheme as the tag spells it: byok-resit, the move's text wins on row 15 (dev c1eac6b932 refuses
/// `bearer`), so the earlier ok on `bearer` is now a refusal.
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

/// Designer 2A-sec-B TC3: the scheme fact is ONE rule, judged at load: `authorization` is a caller carrier only with
/// the `Bearer` scheme stated (core's carrier parser reads that field's bearer token, never the whole line); a bare
/// `authorization` is refused here, as assembly would never read it, never admitted at load and refused later.
#[test]
fn a_bare_authorization_carrier_is_refused_at_load() {
    assert_eq!(
        describe(&[("alpha", a::CF_HEADER, 0, "authorization", None)]).err(),
        Some(BAD)
    );
}

/// Designer 2A-sec-B TC7: the carriers one describe states are bounded in TOTAL at each item's push, not only per
/// word: a describe stating one carrier for each of many words (declared or not, judged only once the describe is
/// whole) is refused at the push that passes the bound, before a later record is read; at the bound it loads.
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
        Some(DescribeInvalid("describe.upstream_carrier")),
        "at the bound the carriers are held; the later malformed record is what is refused"
    );
}
