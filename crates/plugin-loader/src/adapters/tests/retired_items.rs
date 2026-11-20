// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Phase 2 of the 1.6 growth (D9): a describe that states an item the growth replaced is refused, never
//! read. Red until the retire phase puts those items on their kind's retired list.

use crate::adapters::plane::{decode_describe, DescribeInvalid};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};

const POST: u32 = 1 << 2;

fn admitted_route(r: &mut Reply, auth: u32) {
    let rec = p::RouteRec { route: 1, methods: POST, flags: 0, auth };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/x").unwrap();
    let mut body = Vec::new();
    for word in [1u32, 1, 1, 1] {
        body.extend_from_slice(&word.to_le_bytes());
    }
    r.put(t::D_ROUTE_ADMISSION, &body).unwrap();
}

fn refused(r: &Reply) -> bool {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0).is_err()
}

#[test]
fn a_describe_stating_a_retired_route_credential_header_is_refused() {
    let mut r = Reply::new();
    admitted_route(&mut r, p::AUTH_OPTIONAL);
    r.put_pod_tail(t::D_ROUTE_CRED_HEADER, &p::RouteHeaderRec { route: 1, _r: 0 }, b"x-signature")
        .unwrap();
    assert!(refused(&r), "D_ROUTE_CRED_HEADER is retired: core binds route auth in config (D6)");
}

#[test]
fn a_route_stating_the_ticket_mask_is_refused() {
    let mut r = Reply::new();
    admitted_route(&mut r, p::AUTH_PRINCIPAL | p::AUTH_TICKET);
    r.put_pod(t::D_ROUTE_CALLER, &p::RouteCallerRec { route: 1, class: p::CALLER_HOLDER }).unwrap();
    assert!(refused(&r), "the AUTH_* mask is retired: a route states only its caller class (D6)");
}

#[test]
fn a_describe_stating_any_retired_plane_tag_is_refused() {
    for &tag in p::RETIRED_TAGS {
        let mut r = Reply::new();
        r.put(tag, b"").unwrap();
        assert_eq!(
            decode_describe(Records::new(r.as_bytes()), p::ALL, 0).unwrap_err(),
            DescribeInvalid("describe.retired"),
            "{tag:#06x}"
        );
    }
    // The model catalog item and the dialect items are among them once retired.
    for tag in [t::CAT_MODEL, t::D_DIALECT, t::D_DIALECT_AUTH, t::D_ROUTE_CHALLENGE] {
        assert!(p::RETIRED_TAGS.contains(&tag), "{tag:#06x} is retired");
    }
}
