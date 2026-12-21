// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests that revision-gated `ADDED` plane tags are refused as `UnknownTag` for older plugin revisions.

use crate::adapters::plane::{decode_answer, Call};
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::plane::{self as p, tag as t};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{added_of, additions_of, revision_of, Additions};
use busbar_ports::codec::fallback_usage::Declaration;

fn decoded(
    call: Call,
    additions: Additions,
    write: impl FnOnce(&mut Reply),
) -> Result<usize, FaultReason> {
    let mut reply = Reply::new();
    write(&mut reply);
    let declaration = Declaration::new(0, &[])
        .expect("a plane declaring no attempt usage")
        .with_additions(additions);
    let mut items = 0usize;
    decode_answer(
        call,
        false,
        declaration,
        Records::new(reply.as_bytes()),
        &mut |_| items += 1,
    )?;
    Ok(items)
}

fn flagged_post(reply: &mut Reply) {
    reply
        .put_pod(
            t::UP_NEW,
            &p::UpNew {
                exchange: 1,
                carrier: p::CARRIER_DEFAULT,
                outbound: p::OUTBOUND_DEFAULT,
                _r: 0,
            },
        )
        .unwrap();
    reply.put_text(g::H_METHOD, "POST").unwrap();
    reply.put_text(g::H_PATH, "/messages?sessionId=s1").unwrap();
    reply.put(t::UP_ORIGIN_PATH, &[]).unwrap();
    reply.put(t::UP_BODY, b"{}").unwrap();
}

#[test]
fn a_revision_1_plane_stating_the_origin_relative_flag_is_unknown_tag() {
    assert_eq!(
        decoded(
            Call::Request,
            additions_of(KindCode::Plane, 1),
            flagged_post
        ),
        Err(FaultReason::UnknownTag(t::UP_ORIGIN_PATH)),
        "an image built at plane revision 1 cannot state UP_ORIGIN_PATH (since 2)"
    );
    assert_eq!(
        decoded(
            Call::Request,
            additions_of(KindCode::Plane, 2),
            flagged_post
        ),
        Ok(5),
        "an image at revision 2 states it"
    );
    assert_eq!(
        decoded(
            Call::Request,
            additions_of(KindCode::Plane, revision_of(KindCode::Plane)),
            flagged_post
        ),
        Ok(5),
        "an image at this engine's own revision states it"
    );
}

#[test]
fn every_added_plane_tag_is_unknown_to_an_image_below_its_revision() {
    let added = added_of(KindCode::Plane);
    assert!(!added.is_empty(), "the plane has ADDED items to judge");
    for item in added {
        let older = additions_of(KindCode::Plane, item.since - 1);
        assert!(!older.knows(item.tag));
        for call in [Call::Request, Call::Upstream, Call::Piece(p::FROM_UPSTREAM)] {
            assert_eq!(
                decoded(call, older, |r| r.put(item.tag, &[]).unwrap()),
                Err(FaultReason::UnknownTag(item.tag)),
                "{:#06x} (since {}) from an image at revision {}",
                item.tag,
                item.since,
                item.since - 1
            );
        }
    }
}
