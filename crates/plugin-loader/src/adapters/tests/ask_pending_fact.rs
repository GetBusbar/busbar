// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! F4 asks on output-gated routes (owner ruling R6.15 (ii), 1 Dec 21:10 PST: one additive plane revision 4 word): a
//! plane states that the client output of a `piece(FROM_UPSTREAM)` answer is an ask the caller must answer as the fact
//! F_ASK_PENDING (0x20F, a FACT number, 1 = pending; 0 = not pending, the same as absent), an ADDED item of plane
//! revision 4. It stands once, beside the answer's to-client records, in a `piece` answer (FROM_UPSTREAM, or the FROM_CORE answer that writes a committed ask) only. As text,
//! with any other value, twice, with no to-client record, in any other answer, or from an image built below revision 4
//! it is a plane fault.
//!
//! The compatibility twin: an answer that does not state it decodes to exactly the same items at revisions 1..=3 as at
//! revision 4 (a revision 3 plugin is untouched).
//!
//! The fact is named by its number here: these tests state the rule before the item exists.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::additions_of;
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::PlaneOut;
use busbar_ports::FactRef;

/// F_ASK_PENDING, by number.
const F_ASK_PENDING: u32 = 0x20F;
/// The revision that adds it.
const SINCE: u32 = 4;
/// An MCP elicitation, as an SSE event the plane hands the caller.
const ASK: &[u8] =
    b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"elicitation/create\"}\n\n";

/// Every item a `call` answer decodes to (its body bytes or its fact, in order), judged for an image at plane revision `revision`.
fn decoded(
    call: Call,
    revision: u32,
    write: impl FnOnce(&mut Reply),
) -> Result<Vec<String>, FaultReason> {
    let mut reply = Reply::new();
    write(&mut reply);
    let declaration = Declaration::new(0, &[])
        .expect("a plane declaring no attempt usage")
        .with_additions(additions_of(KindCode::Plane, revision));
    let mut seen = Vec::new();
    decode_answer(
        call,
        false,
        declaration,
        Records::new(reply.as_bytes()),
        &mut |out: PlaneOut<'_>| {
            seen.push(match out {
                PlaneOut::Body(b) => format!("body {b:?}"),
                PlaneOut::Fact(key, FactRef::U(v)) => format!("fact {key:#x} = {v}"),
                PlaneOut::Fact(key, FactRef::Text(v)) => format!("fact {key:#x} text {v}"),
                _ => "other".to_owned(),
            })
        },
    )?;
    Ok(seen)
}

/// A streamed piece of client output: one BODY.
fn body(reply: &mut Reply) {
    reply.put(t::BODY, ASK).unwrap();
}

/// The piece, its client output stated an ask.
fn asking(reply: &mut Reply) {
    body(reply);
    reply.put_fact(F_ASK_PENDING, 1).unwrap();
}

fn refused(answer: &Result<Vec<String>, FaultReason>) -> bool {
    matches!(answer, Err(FaultReason::BadRecords(_)))
}

#[test]
fn a_revision_4_piece_without_the_word_decodes_exactly_as_before() {
    let upstream = Call::Piece(p::FROM_UPSTREAM);
    let current = decoded(upstream, SINCE, body).expect("a plain streamed piece");
    assert_eq!(current.len(), 1, "{current:?}");
    for revision in 1..SINCE {
        assert_eq!(
            decoded(upstream, revision, body),
            Ok(current.clone()),
            "revision {revision}: the same items, in the same order"
        );
    }
}

#[test]
fn the_ask_pending_word_is_read_from_a_revision_4_upstream_piece() {
    let upstream = Call::Piece(p::FROM_UPSTREAM);
    let read = decoded(upstream, SINCE, asking).expect("a revision 4 image states it");
    assert_eq!(read.len(), 2, "{read:?}");
    assert_eq!(read[1], "fact 0x20f = 1", "{read:?}");
    // Not pending is the same as absent.
    let cleared = decoded(upstream, SINCE, |r| {
        body(r);
        r.put_fact(F_ASK_PENDING, 0).unwrap();
    });
    assert!(cleared.is_ok(), "{cleared:?}");
    for revision in 1..SINCE {
        let answer = decoded(upstream, revision, asking);
        assert!(refused(&answer), "revision {revision}: {answer:?}");
    }
}

#[test]
fn the_ask_pending_word_stands_once_as_a_number_beside_client_output() {
    let upstream = Call::Piece(p::FROM_UPSTREAM);
    let twice = decoded(upstream, SINCE, |r| {
        asking(r);
        r.put_fact(F_ASK_PENDING, 1).unwrap();
    });
    assert!(refused(&twice), "{twice:?}");
    let text = decoded(upstream, SINCE, |r| {
        body(r);
        r.put_fact_text(F_ASK_PENDING, "1").unwrap();
    });
    assert!(refused(&text), "{text:?}");
    let two = decoded(upstream, SINCE, |r| {
        body(r);
        r.put_fact(F_ASK_PENDING, 2).unwrap();
    });
    assert!(refused(&two), "{two:?}");
    let alone = decoded(upstream, SINCE, |r| r.put_fact(F_ASK_PENDING, 1).unwrap());
    assert!(refused(&alone), "no client output: {alone:?}");
    for call in [Call::Request, Call::Upstream, Call::End] {
        let elsewhere = decoded(call, SINCE, asking);
        assert!(refused(&elsewhere), "{call:?}: {elsewhere:?}");
    }
}

/// plane-mcp writes an ask only once its record is committed: the ask's client output rides the answer to
/// piece(FROM_CORE, P_COMMITTED), so the word stands there too, beside it (W2B-F4-PLANE, !252 asks.rs).
#[test]
fn the_ask_pending_word_rides_the_committed_answer_that_writes_the_ask() {
    let committed = Call::Piece(p::FROM_CORE);
    let read = decoded(committed, SINCE, asking).expect("the answer that writes the ask states it");
    assert_eq!(read[1], "fact 0x20f = 1", "{read:?}");
    let alone = decoded(committed, SINCE, |r| r.put_fact(F_ASK_PENDING, 1).unwrap());
    assert!(refused(&alone), "no client output: {alone:?}");
    for revision in 1..SINCE {
        let answer = decoded(committed, revision, asking);
        assert!(refused(&answer), "revision {revision}: {answer:?}");
    }
}
