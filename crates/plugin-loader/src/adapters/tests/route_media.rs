// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_ROUTE_MEDIA (media sessions): a route that opens media sessions declares it at
//! describe time, and the loader keeps the policy as written. It refuses an item for a route never declared,
//! a second item for one route, `accepts` outside 1..=1, an unknown flag bit, MS_REMOTE without
//! MS_MIRROR_ONLY, a reserved word that is not 0 and a body that is not one RouteMediaRec.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_ports::plane::RouteMedia;

const POST: u32 = 1 << 2;
const BAD: DescribeInvalid = DescribeInvalid("describe.route_media");
const BOTH: u32 = p::MS_REMOTE | p::MS_MIRROR_ONLY;

/// One declared data route (id `route`, caller class HOLDER) with its admission (scope walk, money unit,
/// shared callers).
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

fn media(r: &mut Reply, route: u32, accepts: u32, flags: u32, reserved: u32) {
    r.put_pod(
        t::D_ROUTE_MEDIA,
        &p::RouteMediaRec {
            route,
            accepts,
            flags,
            _r: reserved,
        },
    )
    .unwrap();
}

fn describe(r: &Reply) -> Result<PlaneDescribe, DescribeInvalid> {
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

/// Two routes, one declaring a call shape (one accept, its mirrored remote) and one declaring
/// accepts only; a third route states nothing and is not in the list.
#[test]
fn a_declared_media_route_is_kept_as_written() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    route(&mut r, 2, b"/v1/accept");
    route(&mut r, 3, b"/v1/other");
    media(&mut r, 1, 1, BOTH, 0);
    media(&mut r, 2, 1, p::MS_MIRROR_ONLY, 0);
    let d = describe(&r).expect("a declared media route loads");
    assert_eq!(
        d.route_media,
        [
            (
                1,
                RouteMedia {
                    accepts: 1,
                    flags: BOTH
                }
            ),
            (
                2,
                RouteMedia {
                    accepts: 1,
                    flags: p::MS_MIRROR_ONLY
                }
            ),
        ]
    );
    // No flag at all is a route that accepts its caller's offer and opens no remote leg.
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    media(&mut r, 1, 1, 0, 0);
    assert_eq!(
        describe(&r).expect("accepts only loads").route_media,
        [(
            1,
            RouteMedia {
                accepts: 1,
                flags: 0
            }
        )]
    );
}

/// The item may stand before its route: the route is judged once the describe is whole.
#[test]
fn the_item_may_precede_its_route() {
    let mut r = Reply::new();
    media(&mut r, 1, 1, BOTH, 0);
    route(&mut r, 1, b"/v1/calls");
    assert_eq!(describe(&r).expect("loads").route_media.len(), 1);
}

#[test]
fn a_describe_without_the_item_declares_no_media_route() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    assert!(describe(&r).expect("loads").route_media.is_empty());
}

#[test]
fn an_undeclared_route_is_refused() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    media(&mut r, 9, 1, BOTH, 0);
    assert_eq!(describe(&r).unwrap_err(), BAD);
}

#[test]
fn a_second_item_for_one_route_is_refused() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    media(&mut r, 1, 1, BOTH, 0);
    media(&mut r, 1, 1, p::MS_MIRROR_ONLY, 0);
    assert_eq!(describe(&r).unwrap_err(), BAD);
}

#[test]
fn accepts_outside_one_is_refused() {
    for accepts in [0, 2, u32::MAX] {
        let mut r = Reply::new();
        route(&mut r, 1, b"/v1/calls");
        media(&mut r, 1, accepts, BOTH, 0);
        assert_eq!(describe(&r).unwrap_err(), BAD, "accepts {accepts}");
    }
}

#[test]
fn an_unknown_flag_bit_is_refused() {
    for flags in [4, BOTH | 4, 1 << 31] {
        let mut r = Reply::new();
        route(&mut r, 1, b"/v1/calls");
        media(&mut r, 1, 1, flags, 0);
        assert_eq!(describe(&r).unwrap_err(), BAD, "flags {flags:#x}");
    }
}

#[test]
fn a_remote_leg_without_mirror_only_is_refused() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    media(&mut r, 1, 1, p::MS_REMOTE, 0);
    assert_eq!(describe(&r).unwrap_err(), BAD);
}

#[test]
fn a_reserved_word_that_is_not_zero_or_a_short_body_is_refused() {
    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    media(&mut r, 1, 1, BOTH, 7);
    assert_eq!(describe(&r).unwrap_err(), BAD);

    let mut r = Reply::new();
    route(&mut r, 1, b"/v1/calls");
    let mut short = Vec::new();
    for word in [1u32, 1, BOTH] {
        short.extend_from_slice(&word.to_le_bytes());
    }
    r.put(t::D_ROUTE_MEDIA, &short).unwrap();
    assert_eq!(describe(&r).unwrap_err(), BAD);
}
