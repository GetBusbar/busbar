// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(feature = "host")]

use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::host_side::codec::plane::answer::{Call, Silent, decode_answer};
use busbar_plugin_sdk::host_side::codec::plane::out::PlaneOut;
use busbar_plugin_sdk::host_side::codec::plane::usage::Declaration;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{RecErr, Records, Reply, Writer as _};
use busbar_plugin_sdk::typed::plane::{SightWriter, Staged};
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::additions_of;

#[test]
fn sight_writer_encodes_raw_json_manifest_doc_and_items_and_decodes_cleanly() {
    let mut staged = Staged::new();
    let mut sw = SightWriter::new("risk-v2").expect("party fits");
    sw.manifest_json(br#"{"b":1,"a":2}"#)
        .expect("manifest doc fits")
        .manifest_item_json("score", br#"{"version":1}"#)
        .expect("manifest item fits");
    sw.finish(&mut staged).expect("sight fits");

    let mut seen = false;
    decode_answer(
        Call::End,
        false,
        Declaration::legacy(),
        Records::new(staged.as_bytes()),
        &mut |item| {
            if let PlaneOut::Sight {
                party,
                flags,
                catalog,
                manifest_doc,
                items,
            } = item
            {
                assert_eq!(party, "risk-v2");
                assert_eq!(flags, p::SIGHT_RAW_JSON);
                assert!(catalog.is_none());
                assert_eq!(manifest_doc, Some(&br#"{"b":1,"a":2}"#[..]));
                let raw_items: Vec<_> = items
                    .flatten()
                    .map(|r| (r.tag, r.pair().expect("pair")))
                    .collect();
                assert_eq!(
                    raw_items,
                    vec![(
                        p::tag::TR_MANIFEST_ITEM,
                        ("score", &br#"{"version":1}"#[..])
                    )]
                );
                seen = true;
            }
        },
        &mut Silent,
    )
    .expect("rev 6 raw JSON SIGHT decodes");
    assert!(seen);
}

#[test]
fn sight_writer_mark_stale_encodes_and_decodes_cleanly() {
    let mut staged = Staged::new();
    let mut sw = SightWriter::new("billing").expect("party fits");
    sw.mark_stale();
    sw.finish(&mut staged).expect("sight fits");

    let mut seen = false;
    decode_answer(
        Call::End,
        false,
        Declaration::legacy(),
        Records::new(staged.as_bytes()),
        &mut |item| {
            if let PlaneOut::Sight {
                party,
                flags,
                catalog,
                manifest_doc,
                ..
            } = item
            {
                assert_eq!(party, "billing");
                assert_eq!(flags, p::SIGHT_STALE);
                assert!(catalog.is_none());
                assert!(manifest_doc.is_none());
                seen = true;
            }
        },
        &mut Silent,
    )
    .expect("rev 6 SIGHT_STALE decodes");
    assert!(seen);
}

#[test]
fn sight_flags_from_an_image_built_before_them_are_refused() {
    let judge = |revision: u32, flags: u32| {
        let mut tail = Reply::new();
        tail.put_text(p::tag::TR_PARTY, "billing").expect("fits");
        let mut out = Reply::new();
        out.put_pod_tail(
            p::tag::SIGHT,
            &p::SightRec { flags, _r: 0 },
            tail.as_bytes(),
        )
        .expect("fits");
        decode_answer(
            Call::End,
            false,
            Declaration::legacy().with_additions(additions_of(KindCode::Plane, revision)),
            Records::new(out.as_bytes()),
            &mut |_| {},
            &mut Silent,
        )
    };
    assert_eq!(
        judge(5, p::SIGHT_STALE),
        Err(FaultReason::BadRecords(RecErr::Unknown(p::tag::SIGHT)))
    );
    assert_eq!(judge(5, 0), Ok(()));
    assert_eq!(judge(6, p::SIGHT_STALE), Ok(()));
}

#[test]
fn raw_manifest_records_without_sight_raw_json_flag_are_rejected() {
    let mut tail = Reply::new();
    tail.put_text(p::tag::TR_PARTY, "billing").expect("fits");
    tail.put(p::tag::TR_MANIFEST_DOC, br#"{"a":1}"#)
        .expect("fits");
    let mut out = Reply::new();
    out.put_pod_tail(
        p::tag::SIGHT,
        &p::SightRec { flags: 0, _r: 0 },
        tail.as_bytes(),
    )
    .expect("fits");

    let err = decode_answer(
        Call::End,
        false,
        Declaration::legacy(),
        Records::new(out.as_bytes()),
        &mut |_| {},
        &mut Silent,
    );
    assert!(
        err.is_err(),
        "TR_MANIFEST_DOC without SIGHT_RAW_JSON must fail closed"
    );
}
