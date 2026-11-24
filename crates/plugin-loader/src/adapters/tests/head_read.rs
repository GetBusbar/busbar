// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_HEAD_READ (SECURITY, Z2-16): the client head field names a plane reads. The loader keeps them as
//! written, in describe order, and refuses a name off the grammar, a 65th item and a duplicate. A describe
//! stating none loads with none (core then lends that plane no client head field).

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.head_read");

fn describe(names: &[&str]) -> Result<PlaneDescribe, DescribeInvalid> {
    let mut r = Reply::new();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let rec = p::RouteRec {
        route: 1,
        methods: 1 << 2,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/plane-a/{*rest}")
        .unwrap();
    let mut admission = Vec::new();
    for word in [1u32, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"agent");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
    for name in names {
        r.put(t::D_HEAD_READ, name.as_bytes()).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

#[test]
fn exact_and_prefix_names_are_kept_in_order() {
    let d = describe(&["accept", "x-trace-id", "x-vendor-*", "a1-b2"]).expect("loads");
    let got: Vec<&str> = d.head_read.iter().map(|n| &**n).collect();
    assert_eq!(got, ["accept", "x-trace-id", "x-vendor-*", "a1-b2"]);
}

#[test]
fn a_describe_without_the_item_states_none() {
    assert!(describe(&[]).unwrap().head_read.is_empty());
}

#[test]
fn a_name_off_the_grammar_is_refused() {
    let long = "a".repeat(129);
    for name in [
        "",
        "*",
        "Accept",
        "x_a",
        "x*y",
        "x-**",
        "x-*-*",
        "*x",
        "x y",
        "ä",
        long.as_str(),
    ] {
        assert_eq!(describe(&[name]).unwrap_err(), BAD, "{name:?}");
    }
}

#[test]
fn sixty_four_load_and_a_sixty_fifth_is_refused() {
    let names: Vec<String> = (0..65).map(|i| format!("x-{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(describe(&refs[..64]).unwrap().head_read.len(), 64);
    assert_eq!(describe(&refs).unwrap_err(), BAD);
}

#[test]
fn a_duplicate_is_refused() {
    assert_eq!(describe(&["x-a", "x-a"]).unwrap_err(), BAD);
    assert_eq!(describe(&["x-*", "x-*"]).unwrap_err(), BAD);
}
