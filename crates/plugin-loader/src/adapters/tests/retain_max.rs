// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_RETAIN_MAX (PS-8, DECISIONS-LOG 20 Nov 08:40): how many LK_RETAIN records core keeps for one instance of a
//! plane, across every caller scope (plane-a2a's 4,096 finished tasks, its docs/a2a.md). The loader keeps the
//! number as written, refuses 0 and a second statement, and a describe written without it still loads.

use crate::adapters::plane::{decode_describe, DescribeInvalid};
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, U64Rec, Writer};

const POST: u32 = 1 << 2;

fn describe(stated: &[u64]) -> Result<Option<u64>, DescribeInvalid> {
    let mut r = Reply::new();
    let rec = p::RouteRec {
        route: 1,
        methods: POST,
        flags: 0,
        auth: 0,
    };
    r.put_pod_tail(t::D_ROUTE, &rec, b"/v1/x").unwrap();
    r.put_pod(
        t::D_ROUTE_CALLER,
        &p::RouteCallerRec {
            route: 1,
            class: p::CALLER_HOLDER,
        },
    )
    .unwrap();
    let mut admission = Vec::new();
    for word in [1u32, 2, 2, 1] {
        admission.extend_from_slice(&word.to_le_bytes());
    }
    admission.extend_from_slice(b"pool");
    r.put(t::D_ROUTE_ADMISSION, &admission).unwrap();
    for value in stated {
        r.put_pod(t::D_RETAIN_MAX, &U64Rec { value: *value })
            .unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0).map(|d| d.retain_max)
}

#[test]
fn a_stated_retention_bound_is_kept_as_written() {
    assert_eq!(describe(&[4096]), Ok(Some(4096)));
    assert_eq!(describe(&[u64::MAX]), Ok(Some(u64::MAX)));
}

#[test]
fn a_describe_without_the_bound_still_loads_and_states_none() {
    assert_eq!(describe(&[]), Ok(None));
}

#[test]
fn zero_and_a_second_statement_are_refused() {
    let bad = Err(DescribeInvalid("describe.retain_max"));
    assert_eq!(
        describe(&[0]),
        bad,
        "a plane that keeps none states nothing"
    );
    assert_eq!(describe(&[4096, 4096]), bad, "at most once");
}
