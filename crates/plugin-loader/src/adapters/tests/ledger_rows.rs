// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SDK rc.2 (owner): a non-plane answer's LEDGER rows are POSTED, never faulted: read once by the sdk decoder,
//! checked against the image's D_LEDGER things (all or nothing), and kept as the latest total per (request,
//! instance, thing) on the request the call was made for (`CallCx::ledger`).

use std::sync::Arc;

use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::records::{ledger, Reply, Writer};
use busbar_plugin_sdk::types::{KindCode, Status};
use busbar_ports::ledger::{open, InstanceLedger, LedgerKey};

use crate::adapters::{record_answer, Sinks};

fn door(kind: KindCode) -> InstanceLedger {
    InstanceLedger::new(
        kind,
        "corp",
        Arc::from(vec![Box::<str>::from("connections")]),
        None,
    )
}

fn answer(rows: &[(&str, u64)], unread: Option<u8>) -> Reply {
    let mut r = Reply::new();
    for (thing, total) in rows {
        r.put_ledger(thing, *total).expect("row");
    }
    if let Some(reason) = unread {
        r.put_ledger_unread(reason).expect("unread");
    }
    r
}

fn record(door: Option<&InstanceLedger>, key: LedgerKey, reply: &Reply) -> bool {
    let a = Answer::parse(Status::OK, reply.as_bytes()).expect("a valid envelope");
    record_answer(
        &a,
        Sinks {
            metrics: None,
            ledger: door,
            key,
        },
    )
    .is_ok()
}

#[test]
fn every_kind_keeps_the_latest_total_on_the_calls_request() {
    for kind in [
        KindCode::Auth,
        KindCode::Hook,
        KindCode::Store,
        KindCode::Secret,
        KindCode::Export,
        KindCode::Transport,
    ] {
        let unit = u64::MAX - 200 - kind as u64;
        let request = open(unit, None).expect("a unit");
        let door = door(kind);
        let rows = answer(
            &[("connections", 3_000_000), ("connections", 2_000_000)],
            None,
        );
        assert!(
            record(Some(&door), request.key(), &rows),
            "{kind:?} posts its rows"
        );
        let lower = answer(&[("connections", 1_000_000)], None);
        assert!(record(Some(&door), request.key(), &lower));
        assert!(
            record(Some(&door), request.key(), &lower),
            "the same total again changes nothing"
        );
        let kept = request.take();
        assert_eq!(
            kept[door.stater()]["connections"],
            1_000_000,
            "{kind:?}: a lower total lowers the bill"
        );
        assert!(request.take().is_empty(), "posted once");
    }
}

#[test]
fn an_undeclared_thing_or_an_image_without_things_faults_and_keeps_nothing() {
    let request = open(u64::MAX - 300, None).expect("a unit");
    let door = door(KindCode::Auth);
    let mixed = answer(&[("connections", 1), ("bytes", 1)], None);
    assert!(!record(Some(&door), request.key(), &mixed));
    assert!(!record(
        None,
        request.key(),
        &answer(&[("connections", 1)], None)
    ));
    assert!(request.take().is_empty(), "all or nothing");
    let unread = answer(&[], Some(ledger::LU_UNREADABLE));
    assert!(
        record(Some(&door), request.key(), &unread),
        "an unread mark is taken"
    );
    assert!(
        record(Some(&door), request.key(), &answer(&[], None)),
        "no row, no door needed"
    );
}

/// An answer whose rows find core's ledger channel full faults whole: nothing of it is kept or sent.
#[test]
fn an_answer_that_finds_cores_ledger_channel_full_faults_and_keeps_nothing() {
    let (core, _drain) = busbar_ports::ledger::bounded(1);
    let door = InstanceLedger::new(
        KindCode::Hook,
        "corp",
        Arc::from(vec![Box::<str>::from("connections")]),
        Some(core),
    );
    let request = open(u64::MAX - 400, None).expect("a unit");
    let two = answer(&[("connections", 1), ("connections", 2)], None);
    assert!(!record(Some(&door), request.key(), &two), "refused whole");
    assert!(request.take().is_empty(), "nothing kept");
    assert!(
        record(
            Some(&door),
            request.key(),
            &answer(&[("connections", 3)], None)
        ),
        "an answer that fits is taken"
    );
}
