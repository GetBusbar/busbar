// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PIN GUARD (GENERIC-UNITS, fail closed): core derives no unit sum of its own, so a cap on a
//! sum counts a plane's lanes only when that plane declared the sum (D_UNIT_SUM). An image that
//! declares a usage class in the ABI unit kind `UNIT_TOKENS` (the one kind core used to sum by
//! itself) and no D_UNIT_SUM adding that class is an image built before sums existed: a cap
//! written for the old built-in sum can no longer reach its counts. The loader refuses it at
//! admission (`describe.unit_sum_missing`), so the node refuses to boot with it instead of running
//! an uncapped lane. The same describe with a sum adding every such class loads.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_plugin_abi::unit_sum;
use busbar_plugin_abi::vocab::route1;

const POST: u32 = 1 << 2;
const MISSING: DescribeInvalid = DescribeInvalid("describe.unit_sum_missing");

/// One declared data route (id 1, caller class HOLDER) that moves money by unit.
fn route(r: &mut Reply) {
    let rec = p::RouteRec {
        route: 1,
        methods: POST,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/r1").unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let mut admission = Vec::new();
    for word in [
        1,
        route1::SCOPE_WALK,
        route1::MONEY_UNIT,
        route1::CALLERS_SHARED,
    ] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"pool");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
}

/// The plane's declared classes: two in the token unit kind, one plain count.
fn classes(r: &mut Reply) {
    for (class, unit) in [
        ("widgets", p::UNIT_TOKENS),
        ("gadgets", p::UNIT_TOKENS),
        ("per_request", p::UNIT_COUNT),
    ] {
        let rec = p::UsageClassRec {
            unit,
            _r: 0,
            expected_units: f64::NAN,
        };
        r.put_pod_tail(t::D_USAGE_CLASS, &rec, class.as_bytes())
            .unwrap();
    }
}

fn sum(r: &mut Reply, name: &str, members: &[&str]) {
    r.put(t::D_UNIT_SUM, &unit_sum::body(name, members).unwrap())
        .unwrap();
}

fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

/// An image built before sums: token-unit classes and no D_UNIT_SUM. Refused at load.
#[test]
fn a_token_unit_class_with_no_sum_is_refused_as_a_pre_sum_image() {
    let mut r = Reply::new();
    route(&mut r);
    classes(&mut r);
    assert_eq!(describe(&r).unwrap_err(), MISSING);
}

/// A sum that adds only some of the token-unit classes leaves the others out of every cap on it:
/// refused as well, whichever class is left out.
#[test]
fn a_token_unit_class_left_out_of_every_sum_is_refused() {
    for members in [&["widgets"][..], &["gadgets", "per_request"][..]] {
        let mut r = Reply::new();
        route(&mut r);
        classes(&mut r);
        sum(&mut r, "widget_points", members);
        assert_eq!(describe(&r).unwrap_err(), MISSING, "{members:?}");
    }
}

/// The same describe with a sum adding every token-unit class loads, in any item order, and keeps
/// the sum; two sums that together add every token-unit class load too.
#[test]
fn the_same_describe_with_a_sum_adding_each_token_unit_class_loads() {
    let mut r = Reply::new();
    sum(&mut r, "widget_points", &["widgets", "gadgets"]);
    route(&mut r);
    classes(&mut r);
    let d = describe(&r).expect("a summed token-unit plane loads");
    assert_eq!(d.unit_sums.len(), 1);
    assert_eq!(&*d.unit_sums[0].name, "widget_points");

    let mut r = Reply::new();
    route(&mut r);
    classes(&mut r);
    sum(&mut r, "widget_points", &["widgets"]);
    sum(&mut r, "gadget_points", &["gadgets", "per_request"]);
    assert_eq!(
        describe(&r).expect("two sums cover both").unit_sums.len(),
        2
    );
}

/// The guard is about the token unit kind only: a plane whose classes are all plain counts and
/// that declares no sum loads as before.
#[test]
fn a_plane_with_no_token_unit_class_needs_no_sum() {
    let mut r = Reply::new();
    route(&mut r);
    for class in ["widgets", "per_request"] {
        let rec = p::UsageClassRec {
            unit: p::UNIT_COUNT,
            _r: 0,
            expected_units: f64::NAN,
        };
        r.put_pod_tail(t::D_USAGE_CLASS, &rec, class.as_bytes())
            .unwrap();
    }
    assert!(describe(&r).unwrap().unit_sums.is_empty());
}
