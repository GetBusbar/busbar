// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE R6: one route writer in the SDK. It writes the three route items in the one legal shape,
//! judged by the contract's own load rules first, so a plane cannot write a route the loader refuses.

use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply};
use busbar_plugin_abi::vocab::route1::{
    self, Has, RouteAdmissionRec, RouteFault, RouteRec, WriteFault, MONEY_NONE, MONEY_UNIT,
    SCOPE_NONE, SCOPE_WALK,
};

const POST: u32 = 1 << 2;

fn has() -> Has {
    Has {
        render: true,
        select_resources: false,
        upstream: true,
        selected_kinds: 0,
        walk_kind: false,
        method_get: 1,
    }
}

fn route() -> RouteRec {
    RouteRec {
        route: 1,
        methods: POST,
        flags: 0,
        auth: 0,
    }
}

fn admission(scope: u32, money: u32) -> RouteAdmissionRec {
    RouteAdmissionRec {
        route: 1,
        scope,
        money,
        callers: route1::CALLERS_SHARED,
    }
}

#[test]
fn every_class_round_trips_through_the_load_rules() {
    for (class, scope, money, walk) in [
        (p::CALLER_HOLDER, SCOPE_WALK, MONEY_UNIT, "xyz_kind"),
        (p::CALLER_SIGNED, SCOPE_WALK, MONEY_UNIT, "xyz_kind"),
        (p::CALLER_ANYONE, SCOPE_NONE, MONEY_NONE, ""),
        (p::CALLER_PUBLIC, SCOPE_NONE, MONEY_NONE, ""),
    ] {
        let mut out = Reply::new();
        route1::write_route(
            &mut out,
            &route(),
            "/x",
            &admission(scope, money),
            walk,
            class,
            has(),
        )
        .expect("a legal route is written");
        let recs: Vec<_> = Records::new(out.as_bytes())
            .map(|r| r.expect("framing"))
            .collect();
        assert_eq!(
            recs.iter().map(|r| r.tag).collect::<Vec<_>>(),
            [t::D_ROUTE, t::D_ROUTE_ADMISSION, t::D_ROUTE_CALLER]
        );
        let (r, path) = recs[0].pod_tail::<RouteRec>().expect("route");
        assert_eq!(
            (r.auth, path),
            (0, &b"/x"[..]),
            "the mask is left to the class"
        );
        let (a, kind) = recs[1].pod_tail::<RouteAdmissionRec>().expect("admission");
        assert_eq!((a, kind), (admission(scope, money), walk.as_bytes()));
        let c: p::RouteCallerRec = recs[2].pod().expect("caller");
        assert_eq!((c.route, c.class), (1, class));
        // The written route is what the contract's load rules accept for the class.
        assert_eq!(
            route1::check_caller(
                &r,
                Some(&a),
                class,
                Has {
                    walk_kind: !kind.is_empty(),
                    ..has()
                }
            ),
            Ok(())
        );
    }
}

#[test]
fn money_without_a_principal_is_refused_and_nothing_is_written() {
    let mut out = Reply::new();
    let got = route1::write_route(
        &mut out,
        &route(),
        "/x",
        &admission(SCOPE_WALK, MONEY_UNIT),
        "xyz_kind",
        p::CALLER_ANYONE,
        has(),
    );
    assert_eq!(
        got,
        Err(WriteFault::Rule(RouteFault::OpenCallerScopedOrBilled))
    );
    assert!(out.as_bytes().is_empty());
    let got = route1::write_route(
        &mut out,
        &route(),
        "/x",
        &admission(SCOPE_NONE, MONEY_NONE),
        "",
        5,
        has(),
    );
    assert_eq!(got, Err(WriteFault::Caller));
    assert!(out.as_bytes().is_empty());
}

#[test]
fn public_is_refused_where_scope_or_money_apply() {
    let mut out = Reply::new();
    let got = route1::write_route(
        &mut out,
        &route(),
        "/x",
        &admission(SCOPE_WALK, MONEY_UNIT),
        "xyz_kind",
        p::CALLER_PUBLIC,
        has(),
    );
    assert_eq!(
        got,
        Err(WriteFault::Rule(RouteFault::OpenCallerScopedOrBilled))
    );
    assert!(out.as_bytes().is_empty());
}
