// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CN1 and REVIEW M9: the retired attempt words. Their decoders and the plane's attempt path are deleted; what
//! stays is the refusal of an image declaring their facts and of an answer stating one of their records.

use super::*;
use busbar_ports::codec::fallback_usage::Declaration;

/// The describe of a plane that states attempt accounting: one usage class and the sum that adds it (the facts
/// are refused before any item is read).
fn attempt_describe() -> Reply {
    let mut reply = Reply::new();
    reply
        .put(busbar_plugin_sdk::records::tag::D_LEDGER, b"tokens.in")
        .unwrap();
    // The token-unit class is added by a declared sum (the pin guard refuses an image without one).
    reply
        .put(
            busbar_plugin_sdk::records::tag::D_LEDGER_SUM,
            &busbar_plugin_sdk::unit_sum::body("tokens", &["tokens.in"]).unwrap(),
        )
        .unwrap();
    reply
}

/// CN1 (designer ruling DELETE, 2026-11-24): attempt usage and prepared estimates are not served.
/// A plane that declares either fact is refused at load, and the refusal names the fact it declared.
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

/// CN1: a plane that could load (neither fact declared) and still sends one of the attempt words is a plane fault
/// at the answer, before any callback: one case per word, whatever its body.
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
