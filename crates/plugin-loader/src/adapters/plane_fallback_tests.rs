// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests that retired attempt-accounting facts and answer tags are refused at load and decode.

use super::*;
use busbar_ports::codec::fallback_usage::Declaration;

fn attempt_describe() -> Reply {
    let mut reply = Reply::new();
    reply
        .put(busbar_plugin_sdk::records::tag::D_LEDGER, b"tokens.in")
        .unwrap();
    reply
        .put(
            busbar_plugin_sdk::records::tag::D_LEDGER_SUM,
            &busbar_plugin_sdk::unit_sum::body("tokens", &["tokens.in"]).unwrap(),
        )
        .unwrap();
    reply
}

#[test]
fn a_plane_declaring_attempt_usage_is_refused_at_load_with_its_code() {
    let reply = attempt_describe();
    for (facts, code) in [
        (FB_ATTEMPT_USAGE, "describe.attempt_usage"),
        (FB_PREPARED_ESTIMATES, "describe.prepared_estimates"),
        (
            FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES,
            "describe.attempt_usage",
        ),
    ] {
        assert_eq!(
            decode_describe(Records::new(reply.as_bytes()), p::M_UPSTREAM, facts).err(),
            Some(DescribeInvalid(code)),
            "facts {facts:#x}"
        );
    }
}

#[test]
fn each_attempt_word_from_a_plane_without_its_fact_is_a_plane_fault() {
    let cases = [
        (rt::SELECTED_RESOURCE, Call::Upstream),
        (rt::PREPARED_ESTIMATES, Call::Upstream),
        (rt::ATTEMPT_USAGE, Call::Piece(p::FROM_UPSTREAM)),
        (rt::ATTEMPT_USAGE_END, Call::Piece(p::FROM_UPSTREAM)),
    ];
    for (tag, call) in cases {
        let mut reply = Reply::new();
        reply.put(tag, &[0u8; 8]).unwrap();
        let mut callbacks = 0;
        assert_eq!(
            decode_answer(
                call,
                false,
                Declaration::legacy(),
                Records::new(reply.as_bytes()),
                &mut |_| callbacks += 1
            ),
            Err(misplaced(tag)),
            "tag {tag:#06x}"
        );
        assert_eq!(callbacks, 0, "tag {tag:#06x}");
    }
}
