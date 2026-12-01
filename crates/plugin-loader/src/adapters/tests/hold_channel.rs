// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MCP F2 §C.1 (plane revision 4, CH_WATCH): a hold is a held request's CHANNEL with the hold role. Its tail may
//! name the member (FACT_TEXT W_UPSTREAM) before the head and carry the held request's body (UP_BODY*, at most
//! CH_BODY_MAX). An image built below revision 4 cannot state any of it; CH_WATCH on stdio, a
//! W_UPSTREAM or UP_BODY without CH_WATCH, and an over-long body are faults.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::additions_of;
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::PlaneOut;

// Wire values keep this behavioral regression runnable against the pre-addition SDK.
const HOLD_FLAG: u32 = 4;
const BODY_MAX: usize = 65_536;

fn hold_upstream(mut head: Records<'_>) -> Option<&str> {
    let first = head.next()?.ok()?;
    if first.tag != g::FACT_TEXT {
        return None;
    }
    let (fact, text) = first
        .pod_tail::<busbar_plugin_sdk::records::FactTextRec>()
        .ok()?;
    (fact.key == p::W_UPSTREAM)
        .then(|| std::str::from_utf8(text).ok())
        .flatten()
}

/// One decoded channel: flags, key, the W_UPSTREAM its tail names, its head's record count.
type SeenChannel = (u32, String, Option<String>, usize);

/// One fault case: why, carrier, flags, the member named, the body.
type FaultCase<'a> = (&'a str, u32, u32, Option<&'a str>, &'a [u8]);

/// The channels a `request` answer decodes to (flags, key, the W_UPSTREAM its tail names, its head's record
/// count), judged as the answer of an image built at plane `revision`, or the fault that refused it.
fn decoded(revision: u32, write: impl FnOnce(&mut Reply)) -> Result<Vec<SeenChannel>, FaultReason> {
    let mut reply = Reply::new();
    write(&mut reply);
    let declaration = Declaration::new(0, &[])
        .expect("a plane declaring no attempt usage")
        .with_additions(additions_of(KindCode::Plane, revision));
    let mut seen = Vec::new();
    decode_answer(
        Call::Request,
        true,
        declaration,
        Records::new(reply.as_bytes()),
        &mut |out: PlaneOut<'_>| {
            if let PlaneOut::Channel {
                flags, key, head, ..
            } = out
            {
                seen.push((
                    flags,
                    key.to_owned(),
                    hold_upstream(head).map(str::to_owned),
                    head.count(),
                ));
            }
        },
    )?;
    Ok(seen)
}

/// One CHANNEL record: `carrier`, `flags`, key `busbar-watch`, then the nested `tail` records.
fn channel(reply: &mut Reply, carrier: u32, flags: u32, tail: impl FnOnce(&mut Reply)) {
    let mut nested = Reply::new();
    nested.put_text(g::TEXT, "member-a").unwrap();
    tail(&mut nested);
    reply
        .put_pod_tail(
            t::CHANNEL,
            &p::ChanRec {
                exchange: 9,
                carrier,
                flags,
                framing: p::CH_FRAME_SSE,
            },
            nested.as_bytes(),
        )
        .unwrap();
}

/// A 2026-07-28 listen POST to the member `member-a`, with `body`.
fn listen(nested: &mut Reply, member: Option<&str>, body: &[u8]) {
    if let Some(member) = member {
        nested.put_fact_text(p::W_UPSTREAM, member).unwrap();
    }
    nested.put_text(g::H_METHOD, "POST").unwrap();
    nested.put_text(g::H_PATH, "/mcp").unwrap();
    nested
        .put_pair(g::PAIR, "content-type", b"application/json")
        .unwrap();
    if !body.is_empty() {
        nested.put(t::UP_BODY, body).unwrap();
    }
}

#[test]
fn a_revision_4_plane_states_a_hold_with_its_member_and_body() {
    let seen = decoded(4, |r| {
        channel(r, p::CARRIER_DEFAULT, HOLD_FLAG, |n| {
            listen(n, Some("member-a"), br#"{"method":"subscriptions/listen"}"#)
        })
    })
    .expect("a hold from a revision-4 image is read");
    assert_eq!(
        seen,
        [(
            HOLD_FLAG,
            "member-a".to_owned(),
            Some("member-a".to_owned()),
            5
        )],
        "the hold keeps its flag, and its tail carries the member, the head and the body"
    );
    let unnamed = decoded(4, |r| {
        channel(r, p::CARRIER_DEFAULT, HOLD_FLAG | p::CH_PER_CALLER, |n| {
            listen(n, None, b"{}")
        })
    })
    .expect("a hold may leave the member to the current target");
    assert_eq!(unnamed[0].2, None);
}

#[test]
fn a_plane_built_below_revision_4_cannot_state_a_hold() {
    for revision in [1, 2, 3] {
        assert!(
            decoded(revision, |r| {
                channel(r, p::CARRIER_DEFAULT, HOLD_FLAG, |n| {
                    listen(n, Some("member-a"), b"{}")
                })
            })
            .is_err(),
            "revision {revision}"
        );
    }
}

#[test]
fn a_hold_on_stdio_or_its_items_without_the_hold_role_are_faults() {
    let faults: [FaultCase<'_>; 3] = [
        ("stdio", p::CARRIER_STDIO, HOLD_FLAG, None, b""),
        ("member without hold", p::CARRIER_DEFAULT, 0, Some("m"), b""),
        ("body without hold", p::CARRIER_DEFAULT, 0, None, b"{}"),
    ];
    for (why, carrier, flags, member, body) in faults {
        let got = decoded(4, |r| {
            channel(r, carrier, flags, |n| {
                if carrier == p::CARRIER_STDIO {
                    return;
                }
                listen(n, member, body)
            })
        });
        assert!(got.is_err(), "{why}: {got:?}");
    }
}

#[test]
fn a_hold_body_is_at_most_64_kib_and_its_member_names_w_upstream() {
    let whole = vec![b'x'; BODY_MAX];
    assert!(
        decoded(4, |r| channel(r, p::CARRIER_DEFAULT, HOLD_FLAG, |n| {
            listen(n, None, &whole)
        }))
        .is_ok()
    );
    let over = vec![b'x'; BODY_MAX + 1];
    assert!(
        decoded(4, |r| channel(r, p::CARRIER_DEFAULT, HOLD_FLAG, |n| {
            listen(n, None, &over)
        }))
        .is_err()
    );
    // A body split over two UP_BODY records counts together.
    let half = vec![b'x'; BODY_MAX / 2 + 1];
    assert!(
        decoded(4, |r| channel(r, p::CARRIER_DEFAULT, HOLD_FLAG, |n| {
            listen(n, None, &half);
            n.put(t::UP_BODY, &half).unwrap();
        }))
        .is_err()
    );
    // Another fact than W_UPSTREAM before the head is a fault.
    assert!(
        decoded(4, |r| channel(r, p::CARRIER_DEFAULT, HOLD_FLAG, |n| {
            n.put_fact_text(p::W_PROVIDER, "openai").unwrap();
            listen(n, None, b"");
        }))
        .is_err()
    );
}

#[test]
fn a_hold_preserves_the_shared_channels_serial_policy() {
    assert!(decoded(4, |r| channel(
        r,
        p::CARRIER_DEFAULT,
        HOLD_FLAG | p::CH_SERIAL,
        |n| listen(n, None, b"{}")
    ))
    .is_ok());
}
