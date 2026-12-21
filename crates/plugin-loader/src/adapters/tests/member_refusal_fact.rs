// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for plane revision-4 `F_MEMBER_REFUSAL` fact decoding, bounds, and revision gating.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::additions_of;
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::PlaneOut;
use busbar_ports::FactRef;

const F_MEMBER_REFUSAL: u32 = 0x20E;
const CHALLENGE: &str = "Bearer resource_metadata=\"https://m/.well-known/oauth-protected-resource\", scope=\"mcp:basic\"";

fn facts(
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
            if let PlaneOut::Fact(F_MEMBER_REFUSAL, FactRef::Text(text)) = out {
                seen.push(text.to_owned());
            }
        },
    )?;
    Ok(seen)
}

fn challenged(reply: &mut Reply, text: &str) {
    reply
        .put_pod_tail(
            t::ATTEMPT,
            &p::AttemptRec {
                verdict: p::ATT_HARD,
                class: p::FC_AUTH,
                retry_after_s: 0,
            },
            b"unauthorized",
        )
        .unwrap();
    reply.put_fact_text(F_MEMBER_REFUSAL, text).unwrap();
}

fn refused(answer: &Result<Vec<String>, FaultReason>) -> bool {
    matches!(answer, Err(FaultReason::BadRecords(_)))
}

#[test]
fn the_member_refusal_fact_is_read_from_a_revision_4_upstream_piece() {
    let upstream = Call::Piece(p::FROM_UPSTREAM);
    assert_eq!(
        facts(upstream, 4, |r| challenged(r, CHALLENGE)),
        Ok(vec![CHALLENGE.to_owned()])
    );
    for revision in [1, 2, 3] {
        let answer = facts(upstream, revision, |r| challenged(r, CHALLENGE));
        assert!(refused(&answer), "revision {revision}: {answer:?}");
    }
}

#[test]
fn the_member_refusal_fact_stands_once_as_bounded_text_in_an_upstream_piece() {
    let upstream = Call::Piece(p::FROM_UPSTREAM);
    let twice = facts(upstream, 4, |r| {
        challenged(r, CHALLENGE);
        r.put_fact_text(F_MEMBER_REFUSAL, CHALLENGE).unwrap();
    });
    assert!(refused(&twice), "{twice:?}");
    let number = facts(upstream, 4, |r| r.put_fact(F_MEMBER_REFUSAL, 1).unwrap());
    assert!(refused(&number), "{number:?}");
    let empty = facts(upstream, 4, |r| challenged(r, ""));
    assert!(refused(&empty), "{empty:?}");
    let long = format!("Bearer scope=\"{}\"", "a".repeat(1024));
    let over = facts(upstream, 4, |r| challenged(r, &long));
    assert!(refused(&over), "over 1 KiB");
    let bounded = format!("Bearer scope=\"{}\"", "a".repeat(1024 - 15));
    assert_eq!(bounded.len(), 1024);
    assert_eq!(
        facts(upstream, 4, |r| challenged(r, &bounded)),
        Ok(vec![bounded.clone()])
    );
    let from_core = facts(Call::Piece(p::FROM_CORE), 4, |r| {
        r.put_fact_text(F_MEMBER_REFUSAL, CHALLENGE).unwrap();
    });
    assert!(refused(&from_core), "{from_core:?}");
}
