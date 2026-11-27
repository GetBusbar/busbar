// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PIN GUARD (GENERIC-UNITS, fail closed): core derives no unit sum of its own, so a cap on a
//! sum counts a plane's lanes only when that plane declared the sum (D_LEDGER_SUM). An image built
//! before the generic ledger stated its classes and sums in the retired money items (D_USAGE_CLASS,
//! D_UNIT_SUM); the loader refuses any such item (`describe.retired`), with or without a sum, so the
//! node refuses to boot with such an image instead of running a lane no cap can count. The same
//! things stated as D_LEDGER items, with the sum the plane declares over them, load.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::tag as g;
use busbar_plugin_sdk::records::{LedgerDeclRec, Records, Reply, Writer};
use busbar_plugin_sdk::unit_sum;
use busbar_plugin_sdk::vocab::route1;

const POST: u32 = 1 << 2;
const REFUSED: DescribeInvalid = DescribeInvalid("describe.retired");
// The retired money describe items, by number (their constants left the ABI).
const D_USAGE_CLASS: u16 = 0x0183;
const D_UNIT_SUM: u16 = 0x01C8;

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

/// The plane's declared things: `widgets`, `gadgets` and `per_request`, as generic D_LEDGER items.
fn classes(r: &mut Reply) {
    for class in ["widgets", "gadgets", "per_request"] {
        r.put_pod_tail(
            g::D_LEDGER,
            &LedgerDeclRec { flags: 0, _r: 0 },
            class.as_bytes(),
        )
        .unwrap();
    }
}

/// The retired money items of an image built before the generic ledger: the class in its old layout
/// (unit word, flags word, expectation) and the sum.
fn retired_items(r: &mut Reply) {
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&f64::NAN.to_le_bytes());
    body.extend_from_slice(b"widgets");
    r.put(D_USAGE_CLASS, &body).unwrap();
}

fn sum(r: &mut Reply, name: &str, members: &[&str]) {
    r.put(g::D_LEDGER_SUM, &unit_sum::body(name, members).unwrap())
        .unwrap();
}

fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

/// An image built before the generic ledger: a D_USAGE_CLASS and no sum. Refused at load.
#[test]
fn a_retired_usage_class_item_with_no_sum_is_refused_as_a_pre_ledger_image() {
    let mut r = Reply::new();
    route(&mut r);
    retired_items(&mut r);
    assert_eq!(describe(&r).unwrap_err(), REFUSED);
}

/// Stating a sum does not make a retired item loadable: whichever things the sum adds, and whether the
/// sum is the generic D_LEDGER_SUM or the retired D_UNIT_SUM, the retired item refuses the image.
#[test]
fn a_retired_money_item_is_refused_whatever_sum_is_declared() {
    for members in [
        &["widgets"][..],
        &["gadgets", "per_request"][..],
        &["widgets", "gadgets"][..],
    ] {
        let mut r = Reply::new();
        route(&mut r);
        classes(&mut r);
        retired_items(&mut r);
        sum(&mut r, "widget_points", members);
        assert_eq!(describe(&r).unwrap_err(), REFUSED, "{members:?}");

        let mut r = Reply::new();
        route(&mut r);
        classes(&mut r);
        r.put(
            D_UNIT_SUM,
            &unit_sum::body("widget_points", members).unwrap(),
        )
        .unwrap();
        assert_eq!(describe(&r).unwrap_err(), REFUSED, "{members:?}");
    }
}

/// The same describe with its things stated as D_LEDGER items and a sum adding them loads, in any
/// item order, and keeps the sum; two sums load too.
#[test]
fn the_same_describe_with_ledger_things_and_a_sum_loads() {
    let mut r = Reply::new();
    sum(&mut r, "widget_points", &["widgets", "gadgets"]);
    route(&mut r);
    classes(&mut r);
    let d = describe(&r).expect("a plane that declares its sum loads");
    assert_eq!(d.unit_sums.len(), 1);
    assert_eq!(&*d.unit_sums[0].name, "widget_points");

    let mut r = Reply::new();
    route(&mut r);
    classes(&mut r);
    sum(&mut r, "widget_points", &["widgets"]);
    sum(&mut r, "gadget_points", &["gadgets", "per_request"]);
    assert_eq!(describe(&r).expect("two sums load").unit_sums.len(), 2);
}

/// A plane whose things are declared and that declares no sum loads: each thing is a unit under its
/// own name, and a cap naming a sum it does not declare is refused where the cap is written
/// (`config_validate::scoped_units`, the limit grammar), never silently uncounted.
#[test]
fn a_plane_of_ledger_things_needs_no_sum() {
    let mut r = Reply::new();
    route(&mut r);
    classes(&mut r);
    assert!(describe(&r).unwrap().unit_sums.is_empty());
}
