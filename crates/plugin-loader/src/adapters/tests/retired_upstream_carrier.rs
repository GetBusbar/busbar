// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! D_UPSTREAM_CARRIER (0x01CC) is retired (PT2b F22R): nothing in core read it, credential stripping uses the
//! generic fields, the distribution-stated lists and the auth carrier. The number is reserved for ever: an
//! image still stating it is refused as a grammar fault, whatever the body.

use crate::adapters::plane::{decode_describe, DescribeInvalid};
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{Records, Reply, Writer};

const RETIRED_TAG: u16 = 0x01CC;

fn describe(stated: &[&[u8]]) -> Result<(), DescribeInvalid> {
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
    for body in stated {
        r.put(RETIRED_TAG, body).unwrap();
    }
    decode_describe(Records::new(r.as_bytes()), p::ALL, 0).map(|_| ())
}

#[test]
fn a_describe_without_the_retired_item_loads() {
    assert_eq!(describe(&[]), Ok(()));
}

#[test]
fn an_image_still_stating_it_is_refused_as_a_grammar_fault() {
    let bad = Err(DescribeInvalid("describe.retired"));
    // A body that was valid, one that was not, and an empty one: the number is refused, not its body.
    assert_eq!(describe(&[b"x-api-key"]), bad);
    assert_eq!(describe(&[b"NOT A FIELD"]), bad);
    assert_eq!(describe(&[b""]), bad);
}
