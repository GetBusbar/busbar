// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from the flight suites deleted at D3: governance/tests/fee_debt_tests.rs,
//! metering_flush_custody.rs, exact_debt_async_flush_ownership_tests.rs
//! (MONEY-COLD-PATH-DELETION section 4, rows 6, 7, 18 (fee once), 20, 21).
//!
//! Kept money assertions, against today's appliers with the seam's capture, the fold, the tail
//! and the node's own rows in a real Store:
//! - fee_debt:89: a neutral capture (a fee charged and given back) writes nothing;
//! - fee_debt:512: a refund lands on exactly the legs (bucket, window, era) it was charged on;
//! - fee_debt:45 and :365 (a fee settled once by its owner): a unit's fee is charged once, by its
//!   end tail (net at end, M10-RT-FINDINGS B); nothing is built at its admission;
//! - fee_debt:288: a refused change changes nothing (all or nothing);
//! - metering_flush_custody:293: a lost acknowledgement then an unknown outcome applies the
//!   metering rows once, before and beside fresh arrivals;
//! - metering_flush_custody:472: a day-old metering batch resends and applies once;
//! - metering_flush_custody:396: independent rows each apply; an empty flush writes nothing;
//! - metering_flush_custody:204: rows that differ only in their priced-from time stay apart;
//! - fee_debt:512 across nodes: a fee given back on a node whose own rows did not charge it nets
//!   the fleet total to zero. RED on dev: per-node rows refuse a negative own total; green once
//!   node rows are SIGNED (binding rule; money/join3's node_cells).
//!
//! Not ported here (carrier named in ledger-M10-DEL.md): fee_debt:559 key delete keeps a cell a
//! unit still owes (an UNWIRE test: key delete waits for the batch with the key's last tail);
//! exact_debt_async_flush_ownership:8, :20 (B6 `final_flush_tests` two_concurrent_stops_drive_
//! one_batch). Dropped with the flights: capture markers, deferred witnesses, owner pinning,
//! flight unwinds and requeues (no flight exists on the cold path).

use std::collections::BTreeMap;

use super::ported_support::*;
use crate::governance::batch::build::era_tag;
use crate::governance::batch::seam;
use crate::governance::batch::{fold, CellKey, MoneyBatch, MoneyTail, Segment, TailEvent};
use crate::off_path::governance::persistence::node_cells::{Counter, MeterCell};
use crate::plane_driver::MoneySeam;
use busbar_contract::UnitKey;

/// Every fee cell of a tail: (bucket, window, era) -> count.
fn fees(tail: &MoneyTail) -> BTreeMap<(String, u64, Option<String>), i128> {
    tail.cells()
        .filter_map(|(key, n)| match &key.segment {
            Segment::Fee { era } => Some(((key.bucket.clone(), key.window, era.clone()), *n)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_neutral_capture_writes_nothing() {
    let charged = tail_of(&[(cell(BUCKET, Segment::Fee { era: era_a() }), 1)]);
    let given_back = tail_of(&[(cell(BUCKET, Segment::Fee { era: era_a() }), -1)]);
    let batch = fold([charged.clone(), given_back.clone()].iter()).expect("folds");
    assert!(batch.is_empty(), "nothing to write: {batch:?}");

    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 21);
    assert_eq!(
        node.flush(&[charged, given_back]).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(stored(&store, BUCKET).await, BTreeMap::new(), "no row");
}

/// NET AT END (designer ruling M10-RT-FINDINGS B; doctor RULING SW-NET): the admission's charge is
/// in memory until its unit ends and rides that ONE end tail, so a refund on exactly the charged
/// legs nets every fee leg of the end tail to zero; a refund on any other leg (bucket, window or
/// era) would leave a fee cell behind.
#[tokio::test]
async fn a_refund_lands_on_exactly_the_legs_it_was_charged_on() {
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 1, LANE);
    assert!(
        capture.take().is_empty(),
        "an admission builds no tail before its unit ends"
    );
    // The legs the admission charged: what its end reports (`build::admitted`, the one builder).
    let mut admission = MoneyTail::new();
    crate::governance::batch::admitted(&mut admission, &charge).expect("the charge builds");
    let era = era_tag(charge.era);
    let charged = fees(&admission);
    assert_eq!(
        charged.keys().cloned().collect::<Vec<_>>(),
        buckets_of(&charge)
            .into_iter()
            .map(|(bucket, window)| (bucket, window, era.clone()))
            .collect::<Vec<_>>(),
        "the admission charged every cell of its charge, in its cohort"
    );

    // Answered 502: the fee is given back, on the same legs, nothing else, in the same tail.
    r.money.settle_end_as(UnitKey::new(1), end(502, false));
    let ended = only(capture.take(), TailEvent::UnitEnd { unit: 1 });
    assert_eq!(
        fees(&ended),
        BTreeMap::new(),
        "the refund uses the charged legs: charge and refund net to zero on every leg"
    );
    for (bucket, window) in buckets_of(&charge) {
        let requests = CellKey {
            bucket: bucket.clone(),
            window,
            segment: Segment::Requests,
        };
        assert!(
            ended.cells().any(|(key, n)| *key == requests && *n == 1),
            "{bucket}: the admission rode its end tail (its request is kept)"
        );
    }
}

/// NET AT END (designer ruling M10-RT-FINDINGS B; doctor RULING SW-NET): a unit's fee is charged
/// once, by its end tail; nothing is built at its admission and no other tail charges it.
#[tokio::test]
async fn a_unit_s_fee_is_charged_once_by_its_end_tail_and_never_at_its_admission() {
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 2, LANE);
    assert!(
        capture.take().is_empty(),
        "the admission charges in memory only"
    );
    let _ = r
        .money
        .checkpoint(&ctx(2), &[reported_micros(0, 1_500_000)]);
    r.money.settle_end(UnitKey::new(2), 200);
    let ended = only(capture.take(), TailEvent::UnitEnd { unit: 2 });
    let tails = vec![ended];
    let batch = fold(tails.iter()).expect("folds");
    for (bucket, window) in buckets_of(&charge) {
        assert_eq!(
            crate::governance::batch::fee_count(&tails[0], &bucket, window),
            1,
            "bucket {bucket}: the end tail carries the admission's fee"
        );
        let fee: i128 = batch
            .cells()
            .filter(|(key, _)| key.bucket == bucket && key.window == window)
            .filter(|(key, _)| matches!(key.segment, Segment::Fee { .. }))
            .map(|(_, n)| n)
            .sum();
        assert_eq!(fee, 1, "bucket {bucket}: one fee for one unit");
    }
}

#[test]
fn a_refused_change_changes_nothing() {
    let full = cell(BUCKET, Segment::Fee { era: era_a() });
    let other = cell(KEY, Segment::Requests);
    let mut batch = MoneyBatch::default();
    batch
        .add_tail(&tail_of(&[(full.clone(), i128::MAX)]))
        .expect("at the bound");
    let before = batch.clone();
    let both = tail_of(&[(other.clone(), 1), (full.clone(), 1)]);
    assert!(batch.add_tail(&both).is_err(), "past the bound");
    assert_eq!(batch, before, "refused whole: neither cell moved");
    assert_eq!(batch.cell(&other), 0);
}

/// One unit's metering row for `key_id`: one request, 1.5 widgets.
fn metered(key_id: &str, priced_from_ms: u64) -> MoneyTail {
    let mut tail = tail_of(&[(cell(BUCKET, Segment::Requests), 1)]);
    tail.add_meter(
        meter_identity(key_id, priced_from_ms),
        meter_delta(1, "1.5"),
    )
    .expect("a metering row");
    tail
}

/// The stored metering rows of `key_id`: counter -> total.
fn rows_of(rows: &BTreeMap<MeterCell, i128>, key_id: &str) -> BTreeMap<Counter, i128> {
    let mut out = BTreeMap::new();
    for (cell, n) in rows.iter().filter(|(cell, _)| cell.key_id == key_id) {
        *out.entry(cell.counter.clone()).or_default() += *n;
    }
    out
}

fn units_of(n: i128) -> BTreeMap<Counter, i128> {
    BTreeMap::from([
        (Counter::Requests, n),
        (Counter::Unit("widgets".into()), n * micros("1.5")),
    ])
}

#[tokio::test]
async fn a_lost_ack_then_an_unknown_outcome_applies_metering_once() {
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 22);
    node.lose_next_ack = true;
    assert_eq!(
        node.flush(&[metered(KEY, 5), metered(KEY, 5)])
            .await
            .unwrap(),
        Flushed::AckLost
    );
    assert_eq!(rows_of(&stored_meters(&store).await, KEY), units_of(2));
    // The unknown batch is re-driven first and alone (its exact rows); a fresh arrival waits.
    let flushed = node.flush(&[metered(KEY, 5)]).await.unwrap();
    assert_eq!(flushed, Flushed::AppliedByHeadRead);
    assert_eq!(
        rows_of(&stored_meters(&store).await, KEY),
        units_of(2),
        "the unknown outcome applied once"
    );
    assert_eq!(
        node.carried(),
        1,
        "the fresh arrival waits for the next pass"
    );
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(rows_of(&stored_meters(&store).await, KEY), units_of(3));
    assert_eq!(
        node.flush(&[metered(KEY, 5)]).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(
        rows_of(&stored_meters(&store).await, KEY),
        units_of(4),
        "every unit's metering, once"
    );
}

#[tokio::test]
async fn a_day_old_metering_batch_resends_and_applies_once() {
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 23);
    node.down = true;
    assert_eq!(node.flush(&[metered(KEY, 5)]).await.unwrap(), Flushed::Down);
    assert!(stored_meters(&store).await.is_empty(), "nothing sent");
    node.down = false;
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(rows_of(&stored_meters(&store).await, KEY), units_of(1));
}

#[tokio::test]
async fn independent_rows_each_apply_and_an_empty_flush_writes_nothing() {
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 24);
    assert_eq!(
        node.flush(&[metered("vk_widgets", 5), metered("vk_gadgets", 5)])
            .await
            .unwrap(),
        Flushed::Applied
    );
    let rows = stored_meters(&store).await;
    assert_eq!(rows_of(&rows, "vk_widgets"), units_of(1));
    assert_eq!(rows_of(&rows, "vk_gadgets"), units_of(1));
    let head = node.stored_head().await;
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(
        node.stored_head().await,
        head,
        "an empty flush commits nothing"
    );
    assert_eq!(stored_meters(&store).await, rows);
}

#[tokio::test]
async fn rows_that_differ_only_in_their_priced_from_time_stay_apart() {
    let tails = [metered(KEY, 5), metered(KEY, 6)];
    let batch = fold(tails.iter()).expect("folds");
    assert_eq!(batch.meters().count(), 2, "two metering identities");

    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 25);
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    let rows = stored_meters(&store).await;
    for priced_from_ms in [5, 6] {
        let one: BTreeMap<MeterCell, i128> = rows
            .iter()
            .filter(|(cell, _)| cell.key_id == KEY && cell.priced_from_ms == priced_from_ms)
            .map(|(cell, n)| (cell.clone(), *n))
            .collect();
        assert_eq!(
            one.values().copied().collect::<Vec<_>>().len(),
            2,
            "priced from {priced_from_ms}: its own requests and widgets rows"
        );
        assert_eq!(
            one.into_iter()
                .map(|(cell, n)| (cell.counter, n))
                .collect::<BTreeMap<_, _>>(),
            units_of(1)
        );
    }
}

/// RED until node rows are SIGNED.
#[tokio::test]
async fn a_fee_given_back_on_a_node_that_did_not_charge_it_nets_the_fleet_to_zero() {
    let store = crate::real_store::core().await;
    let fee: CellKey = cell(BUCKET, Segment::Fee { era: era_a() });
    let mut charging = Node::fresh(&store, 26);
    assert_eq!(
        charging
            .flush(&[tail_of(&[(fee.clone(), 1)])])
            .await
            .unwrap(),
        Flushed::Applied
    );
    let mut giving_back = Node::fresh(&store, 27);
    assert_eq!(
        giving_back
            .flush(&[tail_of(&[(fee.clone(), -1)])])
            .await
            .expect("a node's own row is signed: only the fleet total may not be negative"),
        Flushed::Applied
    );
    let held = stored(&store, BUCKET).await;
    let billable: i128 = held
        .iter()
        .filter(|(cell, _)| cell.counter == Counter::BillableRequests)
        .map(|(_, n)| *n)
        .sum();
    assert_eq!(billable, 0, "charged once, given back once");
    assert_eq!(of_bucket(&held, BUCKET).len(), held.len());
}
