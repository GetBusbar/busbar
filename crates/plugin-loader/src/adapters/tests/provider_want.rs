// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for plane revision-3 `W_PROVIDER` want validation and revision gating.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{additions_of, Additions};
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::PlaneOut;
use busbar_ports::FactRef;

const W_PROVIDER: u32 = 0x10A;

fn wants(
    call: Call,
    revision: u32,
    write: impl FnOnce(&mut Reply),
) -> Result<Vec<String>, FaultReason> {
    judged(call, additions_of(KindCode::Plane, revision), write)
}

fn judged(
    call: Call,
    additions: Additions,
    write: impl FnOnce(&mut Reply),
) -> Result<Vec<String>, FaultReason> {
    let mut reply = Reply::new();
    write(&mut reply);
    let declaration = Declaration::new(0, &[])
        .expect("a plane declaring no attempt usage")
        .with_additions(additions);
    let mut seen = Vec::new();
    decode_answer(
        call,
        false,
        declaration,
        Records::new(reply.as_bytes()),
        &mut |out: PlaneOut<'_>| match out {
            PlaneOut::Want(key, FactRef::Text(text)) => seen.push(format!("{key:#x} {text}")),
            PlaneOut::Want(key, FactRef::U(n)) => seen.push(format!("{key:#x} {n}")),
            _ => {}
        },
    )?;
    Ok(seen)
}

fn forward(reply: &mut Reply) {
    reply
        .put_pod(t::FORWARD, &p::Forward { flags: 0, _r: 0 })
        .unwrap();
}

fn forward_on_mock(reply: &mut Reply) {
    forward(reply);
    reply.put_fact_text(p::W_MEMBER, "m").unwrap();
    reply.put_fact_text(W_PROVIDER, "mock").unwrap();
}

fn refused(answer: &Result<Vec<String>, FaultReason>) -> bool {
    matches!(answer, Err(FaultReason::BadRecords(_)))
}

#[test]
fn a_plane_built_before_revision_3_cannot_state_the_provider_want() {
    for revision in [1, 2] {
        let answer = wants(Call::Request, revision, forward_on_mock);
        assert!(
            refused(&answer),
            "an image at plane revision {revision} states W_PROVIDER: {answer:?}"
        );
        let answer = wants(Call::Piece(p::FROM_CORE), revision, forward_on_mock);
        assert!(refused(&answer), "a deferred FORWARD: {answer:?}");
        assert_eq!(
            wants(Call::Request, revision, |r| {
                forward(r);
                r.put_fact_text(p::W_MEMBER, "m").unwrap();
            }),
            Ok(vec!["0x106 m".to_owned()])
        );
    }
    for call in [Call::Request, Call::Piece(p::FROM_CORE)] {
        assert_eq!(
            wants(call, 3, forward_on_mock),
            Ok(vec!["0x106 m".to_owned(), "0x10a mock".to_owned()]),
            "an image at revision 3 states it after its FORWARD"
        );
    }
    assert!(refused(&judged(
        Call::Request,
        Additions::NONE,
        forward_on_mock
    )));
}

#[test]
fn the_provider_want_stands_once_as_text_after_a_forward() {
    for second in ["mock", "other"] {
        let answer = wants(Call::Request, 3, |r| {
            forward_on_mock(r);
            r.put_fact_text(W_PROVIDER, second).unwrap();
        });
        assert!(refused(&answer), "{second}: {answer:?}");
    }
    let answer = wants(Call::Request, 3, |r| {
        forward(r);
        r.put_fact(W_PROVIDER, 1).unwrap();
    });
    assert!(refused(&answer), "{answer:?}");
    let answer = wants(Call::Request, 3, |r| {
        r.put_fact_text(W_PROVIDER, "mock").unwrap();
    });
    assert!(refused(&answer), "{answer:?}");
}
