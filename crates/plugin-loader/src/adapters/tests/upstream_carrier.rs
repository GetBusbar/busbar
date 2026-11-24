// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_UPSTREAM_CARRIER (SECURITY, Z2-16 step 2): the head fields a plane's upstream protocol carries a credential
//! in, which core unions into its declared carrier set (never lent, never labelled, never seen by a hook). The
//! loader keeps them as written, in describe order, and refuses a name off the grammar (a prefix included), a
//! 17th item and a duplicate. A describe stating none loads with none.

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.upstream_carrier");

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
        r.put(t::D_UPSTREAM_CARRIER, name.as_bytes()).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

#[test]
fn exact_names_are_kept_in_order() {
    let d = describe(&[
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "x-amz-security-token",
    ])
    .expect("loads");
    let got: Vec<&str> = d.upstream_carriers.iter().map(|n| &**n).collect();
    assert_eq!(
        got,
        [
            "x-api-key",
            "api-key",
            "x-goog-api-key",
            "x-amz-security-token"
        ]
    );
}

#[test]
fn a_describe_without_the_item_states_none() {
    assert!(describe(&[]).unwrap().upstream_carriers.is_empty());
}

#[test]
fn a_name_off_the_grammar_or_a_prefix_is_refused() {
    let long = "a".repeat(129);
    for name in [
        "",
        "*",
        "x-*",
        "X-Api-Key",
        "x_a",
        "x y",
        "ä",
        long.as_str(),
    ] {
        assert_eq!(describe(&[name]).unwrap_err(), BAD, "{name:?}");
    }
}

#[test]
fn sixteen_load_and_a_seventeenth_is_refused() {
    let names: Vec<String> = (0..17).map(|i| format!("x-c{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(describe(&refs[..16]).unwrap().upstream_carriers.len(), 16);
    assert_eq!(describe(&refs).unwrap_err(), BAD);
}

#[test]
fn a_duplicate_is_refused() {
    assert_eq!(describe(&["x-api-key", "x-api-key"]).unwrap_err(), BAD);
}
