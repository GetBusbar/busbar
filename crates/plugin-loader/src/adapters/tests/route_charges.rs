// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_ROUTE_CHARGES (DESIGN-REFINE MONEY-DECLARED-UNITS): the money units one route may charge, a
//! subset of the plane's own D_USAGE_CLASS names. The loader keeps them per route and refuses an item
//! on a route that moves no money, a class the plane never declared, a name stated twice, a second
//! item on one route and a route never declared. A route without the item charges every class.

use std::sync::Arc;

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_plugin_abi::vocab::route1;

const POST: u32 = 1 << 2;
const BAD: DescribeInvalid = DescribeInvalid("describe.route_charges");

/// One declared data route (id `route`, caller class HOLDER) with its admission: scope walk, `money`,
/// shared callers.
fn route(r: &mut Reply, route: u32, money: u32) {
    let rec = p::RouteRec {
        route,
        methods: POST,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, format!("/v1/r{route}").as_bytes())
        .unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let mut admission = Vec::new();
    for word in [route, route1::SCOPE_WALK, money, route1::CALLERS_SHARED] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"pool");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
}

/// The plane's declared classes: two token classes and its request fee.
fn classes(r: &mut Reply) {
    for class in ["input", "output", "per_request"] {
        let rec = p::UsageClassRec {
            unit: p::UNIT_COUNT,
            flags: 0,
            expected_units: f64::NAN,
        };
        r.put_pod_tail(t::D_USAGE_CLASS, &rec, class.as_bytes())
            .unwrap();
    }
}

fn charges(r: &mut Reply, route: u32, names: &[&str]) {
    r.put(
        t::D_ROUTE_CHARGES,
        &route1::charges_body(route, names).unwrap(),
    )
    .unwrap();
}

fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

/// A billed route names its classes, a counted route names none, and the item may stand before the
/// route and the classes it names.
#[test]
fn stated_route_charges_are_kept_per_route_in_any_order() {
    let mut r = Reply::new();
    charges(&mut r, 2, &[]);
    route(&mut r, 1, route1::MONEY_UNIT);
    route(&mut r, 2, route1::MONEY_UNIT);
    route(&mut r, 3, route1::MONEY_UNIT);
    charges(&mut r, 1, &["input", "output", "per_request"]);
    classes(&mut r);
    let d = describe(&r).expect("charges on billed routes load");
    let billed: Arc<[Box<str>]> = ["input", "output", "per_request"]
        .into_iter()
        .map(Box::from)
        .collect();
    assert_eq!(d.route_charges, [(2, Arc::from([])), (1, billed)]);
    // Route 3 states no item: it charges every class, which the port says as "not stated".
    assert!(!d.route_charges.iter().any(|(route, _)| *route == 3));
}

#[test]
fn a_describe_without_route_charges_loads_with_none() {
    let mut r = Reply::new();
    route(&mut r, 1, route1::MONEY_UNIT);
    classes(&mut r);
    assert!(describe(&r).unwrap().route_charges.is_empty());
}

/// Charges on a route that moves no money: the route has nothing to charge them on.
#[test]
fn charges_on_a_route_that_moves_no_money_are_refused() {
    for names in [&["input"][..], &[][..]] {
        let mut r = Reply::new();
        route(&mut r, 1, route1::MONEY_NONE);
        classes(&mut r);
        charges(&mut r, 1, names);
        assert_eq!(describe(&r).unwrap_err(), BAD, "{names:?}");
    }
}

#[test]
fn a_class_the_plane_never_declared_or_a_repeated_name_is_refused() {
    for names in [
        &["input", "images"][..],
        &["output", "output"][..],
        &[""][..],
    ] {
        let mut r = Reply::new();
        route(&mut r, 1, route1::MONEY_UNIT);
        classes(&mut r);
        charges(&mut r, 1, names);
        assert_eq!(describe(&r).unwrap_err(), BAD, "{names:?}");
    }
}

#[test]
fn two_items_on_one_route_or_one_on_no_declared_route_are_refused() {
    let mut r = Reply::new();
    route(&mut r, 1, route1::MONEY_UNIT);
    classes(&mut r);
    charges(&mut r, 1, &["input"]);
    charges(&mut r, 1, &["input"]);
    assert_eq!(describe(&r).unwrap_err(), BAD);
    let mut r = Reply::new();
    route(&mut r, 1, route1::MONEY_UNIT);
    classes(&mut r);
    charges(&mut r, 2, &[]);
    assert_eq!(describe(&r).unwrap_err(), BAD);
    // A body too short to hold its route id.
    let mut r = Reply::new();
    route(&mut r, 1, route1::MONEY_UNIT);
    classes(&mut r);
    r.put(t::D_ROUTE_CHARGES, &[1, 0]).unwrap();
    assert_eq!(describe(&r).unwrap_err(), BAD);
}
