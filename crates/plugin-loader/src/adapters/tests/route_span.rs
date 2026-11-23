// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_ROUTE_SPAN (DESIGN-REFINE section 14): the entry-span name a plane states for one route, data the
//! kernel builds one callsite per name from at bind. The loader keeps it as written and refuses a second
//! name on one route, a name of core's own spans, a name off the grammar and a route never declared.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};

const POST: u32 = 1 << 2;
const BAD: DescribeInvalid = DescribeInvalid("describe.route_span");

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

fn span(r: &mut Reply, route: u32, reserved: u32, name: &str) {
    r.put_pod_tail(
        t::D_ROUTE_SPAN,
        &p::RouteHeaderRec {
            route,
            _r: reserved,
        },
        name.as_bytes(),
    )
    .unwrap();
}

fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

/// Two routes, one span each, the second at the 32-byte limit.
#[test]
fn a_stated_route_span_is_kept_per_route() {
    let longest = format!("a{}", "b_9".repeat(10)) + "z";
    assert_eq!(longest.len(), 32);
    let mut r = Reply::new();
    route(&mut r, 1, b"/{pool}/v1/messages");
    route(&mut r, 2, b"/{provider}/{model}/invoke");
    span(&mut r, 1, 0, "named");
    span(&mut r, 2, 0, &longest);
    let d = describe(&r).expect("a span per route loads");
    assert_eq!(
        d.route_spans,
        [(1, Box::from("named")), (2, Box::from(longest.as_str()))]
    );
}

#[test]
fn a_describe_without_route_spans_loads_with_none() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/x");
    assert!(describe(&r).unwrap().route_spans.is_empty());
}

#[test]
fn two_spans_on_one_route_are_refused() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/x");
    span(&mut r, 1, 0, "named");
    span(&mut r, 1, 0, "adhoc");
    assert_eq!(describe(&r).unwrap_err(), BAD);
    // The same name twice on one route is still two spans.
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/x");
    span(&mut r, 1, 0, "named");
    span(&mut r, 1, 0, "named");
    assert_eq!(describe(&r).unwrap_err(), BAD);
}

/// `forward` and `forward_once` are core's own spans: a plane may not state either as an entry span.
#[test]
fn a_reserved_route_span_name_is_refused() {
    for reserved in ["forward", "forward_once"] {
        let mut r = Reply::new();
        route(&mut r, 1, b"/v1/x");
        span(&mut r, 1, 0, reserved);
        assert_eq!(describe(&r).unwrap_err(), BAD, "{reserved}");
    }
}

#[test]
fn a_33_byte_route_span_name_is_refused() {
    let name = "a".repeat(33);
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/x");
    span(&mut r, 1, 0, &name);
    assert_eq!(describe(&r).unwrap_err(), BAD);
}

#[test]
fn a_route_span_name_off_the_grammar_is_refused() {
    for name in [
        "", "9named", "_named", "Named", "na-med", "na.med", "na med", "námed",
    ] {
        let mut r = Reply::new();
        route(&mut r, 1, b"/v1/x");
        span(&mut r, 1, 0, name);
        assert_eq!(describe(&r).unwrap_err(), BAD, "{name:?}");
    }
}

#[test]
fn a_route_span_for_no_declared_route_or_with_a_reserved_word_set_is_refused() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/x");
    span(&mut r, 2, 0, "named");
    assert_eq!(describe(&r).unwrap_err(), BAD);
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/x");
    span(&mut r, 1, 1, "named");
    assert_eq!(describe(&r).unwrap_err(), BAD);
}
