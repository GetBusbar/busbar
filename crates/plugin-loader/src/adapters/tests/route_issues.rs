// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_ROUTE_ISSUES (SECURITY + money, RETRO-ISSUE-GATE G2): a plane states which of its routes' units issue
//! a credential, so core can judge the caller and reserve the ticket-quota place before money and before
//! any dial. The loader keeps the stated routes and refuses an item that names an undeclared route, a route
//! with a class bit, a route whose callers are not credential holders, a second item for one route and a
//! nonzero reserved word. A describe stating none loads with none (core then refuses every issue).

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, U32Rec, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.route_issues");

/// Route 1: a billed data route of credential holders (the mint door's shape). Route 2: a billed upgrade
/// route of credential holders. Route 3: an unbilled data route of anyone.
fn describe(items: &[(u32, u32)]) -> Result<PlaneDescribe, DescribeInvalid> {
    let mut r = Reply::new();
    for (route, flags, class, methods, money) in [
        (1u32, 0u32, p::CALLER_HOLDER, 1u32 << 2, p::MONEY_UNIT),
        (2, p::ROUTE_UPGRADE, p::CALLER_HOLDER, 1, p::MONEY_UNIT),
        (3, 0, p::CALLER_ANYONE, 1 << 2, p::MONEY_NONE),
    ] {
        r.put_pod(t::D_ROUTE_CALLER, &p::RouteCallerRec { route, class })
            .unwrap();
        let rec = p::RouteRec {
            route,
            methods,
            flags,
            auth: 0,
        };
        let pattern = format!("/plane-a/r{route}");
        r.put_pod_tail(t::D_ROUTE, &rec, pattern.as_bytes())
            .unwrap();
        let mut admission = Vec::new();
        for word in [route, p::SCOPE_NONE, money, p::CALLERS_DISTINCT] {
            admission.extend_from_slice(&word.to_le_bytes());
        }
        r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
    }
    for &(value, _r) in items {
        r.put_pod(t::D_ROUTE_ISSUES, &U32Rec { value, _r }).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

#[test]
fn a_holder_data_route_that_issues_is_kept() {
    let d = describe(&[(1, 0)]).expect("loads");
    assert_eq!(d.issue_routes, [1]);
}

#[test]
fn a_describe_without_the_item_states_no_issuing_route() {
    assert!(describe(&[]).expect("loads").issue_routes.is_empty());
}

#[test]
fn an_undeclared_route_is_refused() {
    assert_eq!(describe(&[(9, 0)]).unwrap_err(), BAD);
}

#[test]
fn a_route_with_a_class_bit_is_refused() {
    assert_eq!(describe(&[(2, 0)]).unwrap_err(), BAD);
}

#[test]
fn a_route_whose_callers_are_not_holders_is_refused() {
    assert_eq!(describe(&[(3, 0)]).unwrap_err(), BAD);
}

#[test]
fn a_second_item_for_one_route_is_refused() {
    assert_eq!(describe(&[(1, 0), (1, 0)]).unwrap_err(), BAD);
}

#[test]
fn a_nonzero_reserved_word_is_refused() {
    assert_eq!(describe(&[(1, 1)]).unwrap_err(), BAD);
}
