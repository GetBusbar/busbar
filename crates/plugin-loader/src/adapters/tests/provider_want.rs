// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S-LLM-PROVIDER-MISMATCH (PT1 item 35; 2A-sec RULING 25 Nov 03:05): a plane states the configured provider a
//! request names (the ad-hoc route's `/{provider}/{model}/...` word) as a MEMBER-SELECTION CONSTRAINT, the want
//! W_PROVIDER (0x10A, FACT_TEXT), an ADDED item of plane revision 3 (designs/ABI-CHANGE-FLOW.md 2 A-D, as
//! UP_ORIGIN_PATH at revision 2). It stands after a FORWARD, once, as text; never beside an accept, never as a
//! number. An image whose revision is below 3 (its `Admitted::additions`, on the declaration it is judged
//! under) cannot state it: one that does is a plane fault, as an ADDED tag it does not know is.
//!
//! The want is named by its number here: these tests state the rule before the item exists.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_abi::fail::FaultReason;
use busbar_plugin_abi::plane::{self as p, tag as t};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use busbar_plugin_abi::types::KindCode;
use busbar_plugin_abi::versions::{additions_of, Additions};
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::PlaneOut;
use busbar_ports::FactRef;

/// W_PROVIDER, by number.
const W_PROVIDER: u32 = 0x10A;

/// The wants a `call` answer decodes to (`<key> <text>`), judged as the answer of an image built at plane
/// revision `revision`, or the fault that refused it.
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
    let declaration = Declaration::new(0, &[], &[])
        .expect("a plane declaring no attempt usage")
        .with_additions(additions);
    let mut seen = Vec::new();
    decode_answer(
        call,
        false,
        declaration,
        None,
        None,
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

/// A FORWARD naming the model `m` (W_MEMBER) and the provider `mock` (W_PROVIDER).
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
        // Its FORWARD without the want is read as always.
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
    // An entry admitted with no additions at all (a unit test's) knows no ADDED item either.
    assert!(refused(&judged(
        Call::Request,
        Additions::NONE,
        forward_on_mock
    )));
}

#[test]
fn the_provider_want_stands_once_as_text_after_a_forward() {
    // Twice, the same word or another: the constraint is one word, never the first or the last.
    for second in ["mock", "other"] {
        let answer = wants(Call::Request, 3, |r| {
            forward_on_mock(r);
            r.put_fact_text(W_PROVIDER, second).unwrap();
        });
        assert!(refused(&answer), "{second}: {answer:?}");
    }
    // A number is no provider's name.
    let answer = wants(Call::Request, 3, |r| {
        forward(r);
        r.put_fact(W_PROVIDER, 1).unwrap();
    });
    assert!(refused(&answer), "{answer:?}");
    // No FORWARD before it: a want with no walk to constrain.
    let answer = wants(Call::Request, 3, |r| {
        r.put_fact_text(W_PROVIDER, "mock").unwrap();
    });
    assert!(refused(&answer), "{answer:?}");
}
