// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_HEAD_SPAN (OBS-HEADER-ENTRY): the head-field rules of a plane's entry-span choice, read before
//! any route's D_ROUTE_SPAN. The loader keeps each rule as written, in describe order, and refuses a
//! rule off its grammar, out of its order, with no route, a route twice or a route never declared.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_ports::plane::HeadSpan;

const POST: u32 = 1 << 2;
const BAD: DescribeInvalid = DescribeInvalid("describe.head_span");

/// One declared data route (id `route`, caller class HOLDER) with its admission (scope walk, money
/// unit, shared callers).
fn route(r: &mut Reply, route: u32, pattern: &[u8]) {
    let rec = p::RouteRec {
        route,
        methods: POST,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, pattern).unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let mut admission = Vec::new();
    for word in [route, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"pool");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
}

/// One nested part of a rule: a text record, or an HS_ROUTE (route, own).
enum Part<'a> {
    Text(u16, &'a str),
    Route(u32, u32),
}

fn rule(r: &mut Reply, parts: &[Part<'_>]) {
    r.put_nested(t::D_HEAD_SPAN, |w| {
        for part in parts {
            match part {
                Part::Text(tag, text) => w.put_text(*tag, text)?,
                Part::Route(route, own) => w.put_pod(
                    t::HS_ROUTE,
                    &p::HeadRouteRec {
                        route: *route,
                        own: *own,
                    },
                )?,
            }
        }
        Ok(())
    })
    .unwrap();
}

fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

/// Two routes: the rules below are read on them.
fn two_routes() -> Reply {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/chat");
    route(&mut r, 2, b"/v1/x/{*rest}");
    r
}

/// A rule with every part, and one with the field alone, are kept as written, in describe order.
#[test]
fn stated_head_rules_are_kept_in_describe_order() {
    let mut r = two_routes();
    rule(
        &mut r,
        &[
            Part::Text(t::HS_FIELD, "authorization"),
            Part::Text(t::HS_PREFIX, "example-prefix"),
            Part::Route(1, 0),
            Part::Route(2, 1),
        ],
    );
    rule(
        &mut r,
        &[
            Part::Text(t::HS_FIELD, "x-goog-api-key"),
            Part::Text(t::HS_SPAN, "example_ingress"),
            Part::Route(1, 0),
        ],
    );
    let d = describe(&r).expect("two rules load");
    assert_eq!(
        d.head_spans,
        [
            HeadSpan {
                field: "authorization".into(),
                prefix: Some("example-prefix".into()),
                span: None,
                routes: vec![(1, false), (2, true)].into(),
            },
            HeadSpan {
                field: "x-goog-api-key".into(),
                prefix: None,
                span: Some("example_ingress".into()),
                routes: vec![(1, false)].into(),
            },
        ]
    );
}

#[test]
fn a_describe_without_head_rules_loads_with_none() {
    assert!(describe(&two_routes()).unwrap().head_spans.is_empty());
}

/// A field off `[a-z0-9-]{1,128}`, a prefix outside 1..=128 bytes and a span name off D_ROUTE_SPAN's
/// grammar, or one of core's own spans, are each refused.
#[test]
fn a_rule_off_its_grammar_is_refused() {
    let long_field = "a".repeat(129);
    let long_prefix = "a".repeat(129);
    let refused: [&[Part<'_>]; 9] = [
        &[Part::Text(t::HS_FIELD, ""), Part::Route(1, 0)],
        &[Part::Text(t::HS_FIELD, "X-Goog-Api-Key"), Part::Route(1, 0)],
        &[Part::Text(t::HS_FIELD, "x_example"), Part::Route(1, 0)],
        &[Part::Text(t::HS_FIELD, &long_field), Part::Route(1, 0)],
        &[
            Part::Text(t::HS_FIELD, "authorization"),
            Part::Text(t::HS_PREFIX, ""),
            Part::Route(1, 0),
        ],
        &[
            Part::Text(t::HS_FIELD, "authorization"),
            Part::Text(t::HS_PREFIX, &long_prefix),
            Part::Route(1, 0),
        ],
        &[
            Part::Text(t::HS_FIELD, "x-api-key"),
            Part::Text(t::HS_SPAN, "Named"),
            Part::Route(1, 0),
        ],
        &[
            Part::Text(t::HS_FIELD, "x-api-key"),
            Part::Text(t::HS_SPAN, "forward"),
            Part::Route(1, 0),
        ],
        &[
            Part::Text(t::HS_FIELD, "x-api-key"),
            Part::Text(t::HS_SPAN, "forward_once"),
            Part::Route(1, 0),
        ],
    ];
    for (n, parts) in refused.iter().enumerate() {
        let mut r = two_routes();
        rule(&mut r, parts);
        assert_eq!(describe(&r).unwrap_err(), BAD, "case {n}");
    }
}

/// No route, a route twice, an `own` other than 0 or 1, a route never declared and parts out of
/// order are each refused.
#[test]
fn a_rule_with_no_route_a_route_twice_an_undeclared_route_or_out_of_order_is_refused() {
    let refused: [&[Part<'_>]; 6] = [
        &[Part::Text(t::HS_FIELD, "x-api-key")],
        &[
            Part::Text(t::HS_FIELD, "x-api-key"),
            Part::Route(1, 0),
            Part::Route(1, 1),
        ],
        &[Part::Text(t::HS_FIELD, "x-api-key"), Part::Route(1, 2)],
        &[Part::Text(t::HS_FIELD, "x-api-key"), Part::Route(3, 0)],
        &[
            Part::Text(t::HS_FIELD, "x-api-key"),
            Part::Route(1, 0),
            Part::Text(t::HS_SPAN, "named"),
        ],
        &[
            Part::Text(t::HS_SPAN, "named"),
            Part::Text(t::HS_FIELD, "x-api-key"),
            Part::Route(1, 0),
        ],
    ];
    for (n, parts) in refused.iter().enumerate() {
        let mut r = two_routes();
        rule(&mut r, parts);
        assert_eq!(describe(&r).unwrap_err(), BAD, "case {n}");
    }
}

/// At most 64 rules.
#[test]
fn a_65th_rule_is_refused() {
    let mut r = two_routes();
    for _ in 0..64 {
        rule(
            &mut r,
            &[Part::Text(t::HS_FIELD, "x-api-key"), Part::Route(1, 0)],
        );
    }
    assert_eq!(describe(&r).unwrap().head_spans.len(), 64);
    rule(
        &mut r,
        &[Part::Text(t::HS_FIELD, "x-api-key"), Part::Route(1, 0)],
    );
    assert_eq!(describe(&r).unwrap_err(), BAD);
}
