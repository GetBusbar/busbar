// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_REWRITE_KEY (SECURITY, PT2b F13G, Z2-35 old-key bypass): the top-level keys a hook's REWRITE may carry
//! for a plane. The loader keeps them as written, in describe order, and refuses a key off the grammar, a
//! 17th item and a duplicate. A describe stating none loads with none (core then hands that plane no REWRITE).

use crate::adapters::plane::{decode_describe, DescribeInvalid, PlaneDescribe};
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{Records, Reply, Writer};

const BAD: DescribeInvalid = DescribeInvalid("describe.rewrite_key");

fn describe(keys: &[&str]) -> Result<PlaneDescribe, DescribeInvalid> {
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
    for key in keys {
        r.put(t::D_REWRITE_KEY, key.as_bytes()).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0)
}

#[test]
fn keys_are_kept_in_order() {
    let d = describe(&["messages", "tools", "toolChoice"]).expect("loads");
    let got: Vec<&str> = d.rewrite_keys.iter().map(|k| &**k).collect();
    assert_eq!(got, ["messages", "tools", "toolChoice"]);
}

#[test]
fn a_describe_without_the_item_states_none() {
    assert!(describe(&[]).unwrap().rewrite_keys.is_empty());
}

#[test]
fn a_key_off_the_grammar_is_refused() {
    let long = "a".repeat(65);
    for key in ["", "1a", "_a", "a b", "a.b", "a*", "ä", long.as_str()] {
        assert_eq!(describe(&[key]).unwrap_err(), BAD, "{key:?}");
    }
}

#[test]
fn sixteen_load_and_a_seventeenth_is_refused() {
    let keys: Vec<String> = (0..17).map(|i| format!("k{i}")).collect();
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    assert_eq!(describe(&refs[..16]).unwrap().rewrite_keys.len(), 16);
    assert_eq!(describe(&refs).unwrap_err(), BAD);
}

#[test]
fn a_duplicate_is_refused() {
    assert_eq!(describe(&["messages", "messages"]).unwrap_err(), BAD);
}
