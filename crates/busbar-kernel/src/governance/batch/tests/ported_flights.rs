// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from the flight suites deleted at D3: governance/tests/fee_debt_tests.rs,
//! metering_flush_custody.rs, exact_debt_async_flush_ownership_tests.rs
//! (MONEY-COLD-PATH-DELETION section 4, rows 6, 7, 18 (fee once), 20, 21).
//!
//! Kept money assertions, against today's appliers with the seam's capture, the fold, the tail
//! and the node's own rows in a real Store:
//! - fee_debt:89: a neutral capture (a fee charged and given back) writes nothing;
//! - fee_debt:512: a refund lands on exactly the legs (bucket, window, era) it was charged on, and
//!   the Store then holds the request and no fee on every leg;
//! - fee_debt:45 and :365 (a fee settled once by its owner): a unit's fee is charged once, by its
//!   end tail (net at end, M10-RT-FINDINGS B); nothing is built at its admission; the Store holds
//!   one fee per leg, and later ticks charge nothing again;
//! - a batch overflow is refused whole (the fold; fee_debt:288 itself, an observer of another
//!   governance refused by identity, is dropped with the observer: no observer on the cold path);
//! - metering_flush_custody:293: a lost acknowledgement then an unknown outcome applies the
//!   metering rows once, before and beside fresh arrivals;
//! - metering_flush_custody:443 and :472: a day-old metering batch after eight unknown outcomes is
//!   resent as the identical attempt and applies once, its pricing version (the fee evidence the
//!   row key keeps, CORRECT-NOW-MONEY 4.3) stored with it;
//! - metering_flush_custody:396: independent rows each apply; an empty flush writes nothing;
//! - metering_flush_custody:204: two entries with the SAME priced-from time stay apart by their
//!   pricing version; and the pricing version the seam takes from the rate era reaches the
//!   stored row (the real appliers, not a hand-built tail);
//! - metering_recovery_live_append:116: a metered request is visible to the /admin/usage reader
//!   within 3 ticks while units keep arriving (the reader sums node rows: SW-ADMIN);
//! - fee_debt:512 (second half) and :559: a deleted key's id is never reissued, so a refund for
//!   it can never reach a re-created key's cell; money committed for a deleted key stays;
//! - fee_debt:512 across nodes: a fee given back on a node whose own rows did not charge it nets
//!   the fleet total to zero (node rows are signed, so a negative own total is carried).
//!
//! Not ported here (carrier named in ledger-M10-DEL.md): fee_debt:559 key delete keeps a cell a
//! unit still owes (an UNWIRE test: key delete waits for the batch with the key's last tail);
//! exact_debt_async_flush_ownership:8, :20 (B6 `final_flush_tests` two_concurrent_stops_drive_
//! one_batch). Dropped with the flights: capture markers, deferred witnesses, owner pinning,
//! flight unwinds and requeues (no flight exists on the cold path).

use std::collections::{BTreeMap, BTreeSet};

use super::ported_support::*;
use crate::governance::batch::build::era_tag;
use crate::governance::batch::seam;
use crate::governance::batch::{
    fold, metering_totals, CellKey, MoneyBatch, MoneyTail, Segment, TailEvent,
};
use crate::governance::metering_bucket;
use crate::off_path::governance::persistence::node_cells::{Counter, MeterCell, UsageCell};
use crate::plane_driver::MoneySeam;
use busbar_contract::count::Count;
use busbar_contract::UnitKey;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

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
    let mut node = Node::fresh(&store, 21).await;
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
    assert!(
        !charged.is_empty() && charged.values().all(|n| *n == 1),
        "the admission charged one fee on every leg: {charged:?}"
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

    // THE STORE: the end tail commits through the real writer; every leg keeps its request and
    // holds no fee (charged and given back on the same leg), and a later tick moves nothing.
    let mut node = Node::fresh(&r.store, 42).await;
    assert_eq!(
        node.flush(std::slice::from_ref(&ended)).await.unwrap(),
        Flushed::Applied
    );
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 0, "nothing more to send");
    for (bucket, window) in buckets_of(&charge) {
        let held = stored_at(&r.store, &bucket, window).await;
        assert_eq!(
            counted(&held, &Counter::Requests),
            1,
            "{bucket}: the request, stored once"
        );
        assert_eq!(
            counted(&held, &Counter::BillableRequests),
            0,
            "{bucket}: the fee given back on its own leg: no fee stored"
        );
    }
}

/// The sum of one counter over `cells`.
fn counted(cells: &BTreeMap<UsageCell, i128>, counter: &Counter) -> i128 {
    cells
        .iter()
        .filter(|(cell, _)| &cell.counter == counter)
        .map(|(_, n)| *n)
        .sum()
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

    // THE STORE: the end tail commits through the real writer; every leg holds one fee and one
    // request, and later ticks charge nothing again.
    let mut node = Node::fresh(&r.store, 43).await;
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    for pass in 0..2 {
        for (bucket, window) in buckets_of(&charge) {
            let held = stored_at(&r.store, &bucket, window).await;
            assert_eq!(
                counted(&held, &Counter::BillableRequests),
                1,
                "pass {pass}: {bucket}: the fee, stored once"
            );
            assert_eq!(
                counted(&held, &Counter::Requests),
                1,
                "pass {pass}: {bucket}: the request, stored once"
            );
        }
        assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
        assert_eq!(node.chunks(), 0, "pass {pass}: nothing more to send");
    }
}

#[test]
fn a_batch_overflow_is_refused_whole_and_changes_nothing() {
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

/// `n` units' metering rows as the money writer stores them: a metered request is counted on
/// its requests row and its billable-requests row (MW `meter_rows`), its widgets on their own.
fn units_of(n: i128) -> BTreeMap<Counter, i128> {
    BTreeMap::from([
        (Counter::Requests, n),
        (Counter::BillableRequests, n),
        (Counter::Unit("widgets".into()), n * micros("1.5")),
    ])
}

#[tokio::test]
async fn a_lost_ack_then_an_unknown_outcome_applies_metering_once() {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 22).await;
    // The batch applies, its reply is lost; its re-drive is answered unknown; then the store.
    faults.script([Reply::Lost, Reply::Unknown]);
    assert_eq!(
        node.flush(&[metered(KEY, 5), metered(KEY, 5)])
            .await
            .unwrap(),
        Flushed::Uncertain
    );
    assert_eq!(rows_of(&stored_meters(&store).await, KEY), units_of(2));
    // The batch in doubt is re-driven first and alone (the identical attempt); a fresh arrival
    // waits behind it.
    assert_eq!(
        node.flush(&[metered(KEY, 5)]).await.unwrap(),
        Flushed::Uncertain
    );
    assert_eq!(
        rows_of(&stored_meters(&store).await, KEY),
        units_of(2),
        "an unknown outcome adds nothing"
    );
    assert_eq!(
        node.carried(),
        3,
        "the batch in doubt and the fresh arrival"
    );
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(
        node.chunks(),
        2,
        "the identical re-drive, then the fresh arrival's batch"
    );
    let sends = faults.sends();
    assert_eq!(sends.len(), 4, "{sends:?}");
    assert!(sends[..3].iter().all(|send| *send == sends[0]), "{sends:?}");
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
    assert_eq!(
        versions_of(&stored_meters(&store).await, KEY),
        BTreeSet::from([version_of(1)]),
        "the pricing version is stored with every row"
    );
}

/// The pricing versions the stored metering rows of `key_id` keep.
fn versions_of(rows: &BTreeMap<MeterCell, i128>, key_id: &str) -> BTreeSet<String> {
    rows.keys()
        .filter(|cell| cell.key_id == key_id)
        .map(|cell| cell.pricing_version.clone())
        .collect()
}

/// One unit's metering row for `key_id` on `day`, priced under `version`.
fn metered_on(key_id: &str, day: u64, version: &str) -> MoneyTail {
    let mut tail = MoneyTail::new();
    tail.add_meter(
        meter_identity_at(key_id, day, 5, version),
        meter_delta(1, "1.5"),
    )
    .expect("a metering row");
    tail
}

/// The source sends one body eight times without an answer, first sent a day and a second ago.
/// Here, THE REAL WRITER: yesterday's metering day, a first send applied with its answer lost,
/// seven unknown answers (nothing applied), then the store's answer to the identical attempt;
/// every resend the identical attempt; the arrivals that waited follow in the tick it decides.
/// The ATTEMPT is a day and a second old when resent: the runtime clock is paused and moved
/// 24 h + 1 s after the first send (the source's `backdate_first_send`).
#[tokio::test(start_paused = true)]
async fn a_day_old_metering_batch_after_eight_unknown_outcomes_applies_once_with_its_version() {
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 23).await;
    let day = metering_bucket(NOW - 86_400);
    let version = version_of(5);
    faults.script([Reply::Lost]);
    faults.script(std::iter::repeat(Reply::Unknown).take(7));
    assert_eq!(
        node.flush(&[metered_on(KEY, day, &version)]).await.unwrap(),
        Flushed::Uncertain
    );
    // The ATTEMPT is a day and a second old before it is resent (metering_flush_custody:489).
    tokio::time::advance(std::time::Duration::from_secs(24 * 60 * 60 + 1)).await;
    for _ in 0..7 {
        assert_eq!(
            node.flush(&[metered(KEY, 5)]).await.unwrap(),
            Flushed::Uncertain
        );
    }
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(node.chunks(), 2, "the replayed attempt, then what waited");
    let sends = faults.sends();
    assert_eq!(sends.len(), 10, "{sends:?}");
    assert!(sends[..9].iter().all(|send| *send == sends[0]), "{sends:?}");
    let yesterday = stored_meters_on(&store, day).await;
    assert_eq!(rows_of(&yesterday, KEY), units_of(1), "applied once");
    assert_eq!(
        versions_of(&yesterday, KEY),
        BTreeSet::from([version]),
        "the pricing version is stored with the row"
    );
    assert_eq!(
        rows_of(&stored_meters(&store).await, KEY),
        units_of(7),
        "the arrivals that waited, once"
    );
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(rows_of(&stored_meters(&store).await, KEY), units_of(7));
    assert_eq!(
        rows_of(&stored_meters_on(&store, day).await, KEY),
        units_of(1)
    );
}

#[tokio::test]
async fn independent_rows_each_apply_and_an_empty_flush_writes_nothing() {
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 24).await;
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

/// metering_flush_custody:204: two rate-card entries with the SAME priced-from time are two
/// metering identities, kept apart by their pricing version, in the fold and in the Store.
#[tokio::test]
async fn two_entries_of_one_timestamp_stay_apart_by_their_pricing_version() {
    let day = metering_bucket(NOW);
    let (first, second) = (version_of(1), version_of(2));
    let tails = [metered_on(KEY, day, &first), metered_on(KEY, day, &second)];
    let batch = fold(tails.iter()).expect("folds");
    assert_eq!(batch.meters().count(), 2, "two metering identities");

    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 25).await;
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    let rows = stored_meters(&store).await;
    assert_eq!(
        versions_of(&rows, KEY),
        BTreeSet::from([first.clone(), second.clone()])
    );
    for version in [first, second] {
        let one: BTreeMap<Counter, i128> = rows
            .iter()
            .filter(|(cell, _)| cell.key_id == KEY && cell.pricing_version == version)
            .map(|(cell, n)| (cell.counter.clone(), *n))
            .collect();
        assert_eq!(one, units_of(1), "version {version}: its own rows, once");
    }
}

/// The fee evidence the real appliers attach (CORRECT-NOW-MONEY 4.3): counts served in a dated
/// rate-card entry's era carry that entry's pricing version in the tail's metering identity,
/// and the stored row keeps it (read through the metering facade the switch points readers at).
#[tokio::test]
async fn the_pricing_version_the_seam_takes_from_the_rate_era_reaches_the_stored_row() {
    let r = rig().await;
    let capture = seam::capture();
    let era = RawRateEra::entry(7, EntryId([3; 12]));
    r.g.record_counts_served_in_era(
        &r.cost,
        &r.key,
        "",
        LANE,
        Some("widget-works"),
        &BTreeMap::from([("widgets".to_string(), Count::parse("0.25").unwrap())]),
        NOW,
        era,
    )
    .expect("accrued");
    let tail = only(capture.take(), TailEvent::Alone);
    let versions: BTreeSet<String> = tail
        .meters()
        .map(|(identity, _)| identity.common.6.clone())
        .collect();
    assert_eq!(
        versions,
        BTreeSet::from([EntryId([3; 12]).metering_version()]),
        "the tail's metering row is keyed by the entry's pricing version"
    );
    let mut node = Node::fresh(&r.store, 28).await;
    assert_eq!(node.flush(&[tail]).await.unwrap(), Flushed::Applied);
    let rows = metering_totals(&r.store, metering_bucket(NOW))
        .await
        .expect("the metering facade reads");
    let mine: Vec<_> = rows.iter().filter(|row| row.key_id == KEY).collect();
    assert!(!mine.is_empty(), "the key's metering row is stored");
    assert!(
        mine.iter()
            .all(|row| row.pricing_version == EntryId([3; 12]).metering_version()),
        "{mine:?}"
    );
}

/// metering_recovery_live_append:116: a metered request is visible to /admin/usage within 3 ticks
/// while units keep arriving. The facade sees it at once; the shipped reader
/// (`GovState::metering_for_async`, what /admin/usage serves) must too: it reads the node rows
/// through `batch::metering_totals` (SW-ADMIN, native_runtime.rs).
#[tokio::test]
async fn a_metered_request_is_visible_to_admin_usage_within_three_ticks_while_units_arrive() {
    const SETTLE_TICKS: u64 = 3;
    let r = rig().await;
    let capture = seam::capture();
    let mut node = Node::fresh(&r.store, 29).await;
    let day = metering_bucket(NOW);
    for tick in 1..=SETTLE_TICKS {
        // A unit served this tick, metered at its end.
        admit(&r, tick, LANE);
        // Net at end (M10-RT-FINDINGS B; doctor RULING SW-NET): the admission builds no tail; its
        // request rides the unit's one end tail.
        assert!(capture.take().is_empty(), "an admission builds no tail");
        let mut tails = Vec::new();
        let _ = r
            .money
            .checkpoint(&ctx(tick), &[reported_micros(0, 1_000_000)]);
        r.money.settle_end(UnitKey::new(tick), 200);
        tails.push(only(capture.take(), TailEvent::UnitEnd { unit: tick }));
        assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
        let facade: u64 = metering_totals(&r.store, day)
            .await
            .expect("reads")
            .iter()
            .filter(|row| row.key_id == KEY)
            .map(|row| row.requests)
            .sum();
        assert_eq!(facade, tick, "tick {tick}: every metered request, once");
    }
    let served: u64 =
        r.g.metering_for_async(day)
            .await
            .expect("/admin/usage reads")
            .iter()
            .filter(|row| row.key_id == KEY)
            .map(|row| row.requests)
            .sum();
    assert_eq!(
        served, SETTLE_TICKS,
        "/admin/usage shows the served requests within {SETTLE_TICKS} ticks"
    );
}

/// fee_debt:512 (second half): a deleted key's id is never reissued (the identity tombstone), so
/// no later key can own its cells and a late refund for it can never take from a re-created
/// key's cell. fee_debt:559 on the cold path: money committed for a key stays after the key is
/// deleted (rows are by bucket, never by the key's existence).
#[tokio::test]
async fn a_deleted_key_id_is_never_reissued_and_its_committed_money_stays() {
    let store = crate::real_store::core().await;
    let key = busbar_contract::records::VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        revision: 1,
        ..Default::default()
    };
    store.identity().put_key(&key).await.expect("the key");
    let mut node = Node::fresh(&store, 30).await;
    let owed = tail_of(&[
        (cell(KEY, Segment::Requests), 1),
        (cell(KEY, unit(LANE, "widgets", None)), micros("2")),
    ]);
    store.identity().delete_key(KEY).await.expect("deleted");
    assert!(
        store.identity().put_key(&key).await.is_err(),
        "a tombstoned key id is never reissued"
    );
    assert_eq!(
        node.flush(std::slice::from_ref(&owed)).await.unwrap(),
        Flushed::Applied,
        "the unit's money still commits after its key is gone"
    );
    assert_eq!(stored(&store, KEY).await, expected(&[owed]));
}

/// Signed node rows: a negative delta on a node whose own rows hold less nets the fleet total once.
#[tokio::test]
async fn a_fee_given_back_on_a_node_that_did_not_charge_it_nets_the_fleet_to_zero() {
    let store = crate::real_store::core().await;
    let fee: CellKey = cell(BUCKET, Segment::Fee { era: era_a() });
    let mut charging = Node::fresh(&store, 26).await;
    assert_eq!(
        charging
            .flush(&[tail_of(&[(fee.clone(), 1)])])
            .await
            .unwrap(),
        Flushed::Applied
    );
    let mut giving_back = Node::fresh(&store, 27).await;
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
