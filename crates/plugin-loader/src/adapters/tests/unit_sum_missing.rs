// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PIN GUARD (GENERIC-UNITS, fail closed): core derives no unit sum of its own, so a cap on a
//! sum counts a plane's lanes only when that plane declared the sum (D_UNIT_SUM). An image built
//! before sums stated its summed classes in a unit the ABI has since retired; the loader refuses
//! any class in that unit (`describe.usage_class`), with or without a sum, so the node refuses to
//! boot with such an image instead of running a lane no cap can count. The same classes stated as
//! plain counts, with the sum the plane declares over them, load.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_plugin_abi::unit_sum;
use busbar_plugin_abi::vocab::route1;

const POST: u32 = 1 << 2;
const REFUSED: DescribeInvalid = DescribeInvalid("describe.usage_class");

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

/// The unit number an image built before sums stated for a class core summed by itself: retired,
/// read off the plane's retired list (the ABI keeps no constant for it).
fn retired_unit() -> u32 {
    p::RETIRED_VALUES
        .iter()
        .find(|(name, _)| *name == "UNIT_TOKENS")
        .map(|(_, number)| *number)
        .expect("the retired unit is on the plane retired list")
}

/// The plane's declared classes: `widgets` and `gadgets` in `unit`, and one plain count.
fn classes(r: &mut Reply, unit: u32) {
    for (class, unit) in [
        ("widgets", unit),
        ("gadgets", unit),
        ("per_request", p::UNIT_COUNT),
    ] {
        let rec = p::UsageClassRec {
            unit,
            flags: 0,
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

/// An image built before sums: classes in the retired unit and no D_UNIT_SUM. Refused at load.
#[test]
fn a_class_in_the_retired_unit_with_no_sum_is_refused_as_a_pre_sum_image() {
    let mut r = Reply::new();
    route(&mut r);
    classes(&mut r, retired_unit());
    assert_eq!(describe(&r).unwrap_err(), REFUSED);
}

/// Stating a sum does not make a pre-sum unit loadable: whichever classes the sum adds, a class in
/// the retired unit refuses the image. No image can carry the old built-in total in any form.
#[test]
fn a_class_in_the_retired_unit_is_refused_whatever_sum_is_declared() {
    for members in [
        &["widgets"][..],
        &["gadgets", "per_request"][..],
        &["widgets", "gadgets"][..],
    ] {
        let mut r = Reply::new();
        route(&mut r);
        classes(&mut r, retired_unit());
        sum(&mut r, "widget_points", members);
        assert_eq!(describe(&r).unwrap_err(), REFUSED, "{members:?}");
    }
}

/// The same describe with its classes stated as plain counts and a sum adding them loads, in any
/// item order, and keeps the sum; two sums load too.
#[test]
fn the_same_describe_with_counted_classes_and_a_sum_loads() {
    let mut r = Reply::new();
    sum(&mut r, "widget_points", &["widgets", "gadgets"]);
    route(&mut r);
    classes(&mut r, p::UNIT_COUNT);
    let d = describe(&r).expect("a plane that declares its sum loads");
    assert_eq!(d.unit_sums.len(), 1);
    assert_eq!(&*d.unit_sums[0].name, "widget_points");

    let mut r = Reply::new();
    route(&mut r);
    classes(&mut r, p::UNIT_COUNT);
    sum(&mut r, "widget_points", &["widgets"]);
    sum(&mut r, "gadget_points", &["gadgets", "per_request"]);
    assert_eq!(describe(&r).expect("two sums load").unit_sums.len(), 2);
}

/// A plane whose classes are all plain counts and that declares no sum loads: each class is a
/// unit under its own name, and a cap naming a sum it does not declare is refused where the cap
/// is written (`config_validate::scoped_units`, the limit grammar), never silently uncounted.
#[test]
fn a_plane_of_counted_classes_needs_no_sum() {
    let mut r = Reply::new();
    route(&mut r);
    classes(&mut r, p::UNIT_COUNT);
    assert!(describe(&r).unwrap().unit_sums.is_empty());
}
