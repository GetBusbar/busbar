// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(feature = "host")]

use busbar_plugin_sdk::host_side::codec::fallback_usage::Declaration;
use busbar_plugin_sdk::host_side::codec::plane::answer::{Call, Silent, decode_answer};
use busbar_plugin_sdk::host_side::codec::plane::out::PlaneOut;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::records::{Records, Reply, Writer as _};
use busbar_plugin_sdk::typed::plane::{SightWriter, Sink as _, Staged};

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
        Declaration::default(),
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
        Declaration::default(),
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
        Declaration::default(),
        Records::new(out.as_bytes()),
        &mut |_| {},
        &mut Silent,
    );
    assert!(
        err.is_err(),
        "TR_MANIFEST_DOC without SIGHT_RAW_JSON must fail closed"
    );
}
