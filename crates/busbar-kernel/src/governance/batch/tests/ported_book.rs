// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED (designer CHANGE round 3, item 3: money tests with no port) from the suites D1-D4
//! delete: governance/tests/unit_checkpoint_book_tests.rs (:619, :734), fee_debt_tests.rs (:559),
//! ledger_correction_fee_split_tests.rs (:170), ledger_correction_cases.rs (:268, :751) and root
//! durability/unit_checkpoint_tests.rs (:1033). Each against what survives the deletion: today's
//! appliers with the seam's capture, the tail, the REAL money writer (MW `MoneyWriter`, through
//! [`Node`]) and the Store. Every expected value is written out as a literal.
//!
//! The correction ports of the same round (:1092, :1186, :1427, ledger_correction_tests:22) are in
//! ported_corrections.rs. The port of :268 (a correction sees the counts still in memory) is kept
//! ONCE, in governance/tests/correction_memory_tests.rs (SW-CORR, the same test verbatim).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::ported_support::*;
use crate::governance::batch::seam::{self, Built};
use crate::governance::batch::{metering_totals, MoneyTail, Segment, TailEvent};
use crate::governance::state::ledger_adjust::{AdjustRefused, Adjustment};
use crate::governance::{
    cohort_lane, cohort_tag, metering_bucket, BudgetEra, LimitBlocked, ERA_FEE_UNIT,
};
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, CorrectionOutcome,
};
use crate::off_path::governance::correction_cells::NodeCorrectionCells;
use crate::off_path::governance::correction_rows::read_ledger_cell;
use crate::off_path::governance::persistence::node_cells::Counter;
use crate::persistence::facade::CoreStore;
use crate::plane_driver::MoneySeam;
use busbar_contract::count::{Count, COUNT_SCALE};
use busbar_contract::records::{MeteringDelta, OpId, RecordStoreResult, UsageLedger};
use busbar_contract::UnitKey;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

/// The widgets the in-memory cell of `bucket` holds on [`LANE`] (the current window).
fn widgets_in_memory(r: &Rig, bucket: &str) -> Option<Count> {
    let cells = r.g.budget.read(bucket);
    cells.get(bucket).and_then(|cell| {
        cell.lanes
            .iter()
            .find(|row| &*row.lane == LANE)
            .and_then(|row| row.cur.get("widgets").copied())
    })
}

/// The stored unit counters of one bucket-window (widgets, gadgets), summed across nodes and eras.
async fn stored_units(store: &CoreStore, bucket: &str, window: u64) -> BTreeMap<Counter, i128> {
    let mut out = BTreeMap::new();
    for (cell, n) in stored_at(store, bucket, window).await {
        if matches!(cell.counter, Counter::Unit(_)) {
            *out.entry(cell.counter).or_default() += n;
        }
    }
    out
}

/// Net at end (M10-RT-FINDINGS B; doctor RULING SW-NET): an admission builds no tail.
fn nothing_at_admission(capture: &seam::Capture) {
    let built = capture.take();
    assert!(built.is_empty(), "an admission builds no tail: {built:?}");
}

/// The unit's money: EXACTLY ONE tail since the last take, the end of `unit` (no tail per report).
fn one_end_tail(capture: &seam::Capture, unit: u64) -> MoneyTail {
    let mut built = capture.take();
    assert_eq!(
        built.len(),
        1,
        "exactly one tail, the unit's end: {built:?}"
    );
    let Built { event, tail } = built.remove(0);
    assert_eq!(event, TailEvent::UnitEnd { unit }, "the unit's end");
    tail.expect("the tail was built")
}

/// The stored (requests, billable requests) of one bucket-window, summed across nodes and eras.
async fn stored_fees(store: &CoreStore, bucket: &str, window: u64) -> (i128, i128) {
    let held = stored_at(store, bucket, window).await;
    let sum = |counter: Counter| -> i128 {
        held.iter()
            .filter(|(cell, _)| cell.counter == counter)
            .map(|(_, n)| *n)
            .sum()
    };
    (sum(Counter::Requests), sum(Counter::BillableRequests))
}

/// unit_checkpoint_book_tests:734: a unit whose reports run on and on (the custody book's revision
/// bound) still bills its LAST report, once: on the cold path a report replaces the last one and
/// its revision wraps (no bound that could end a unit without its counts). 1,000 cumulative
/// reports, then the end: the admission builds no tail and the reports none either; the end's ONE
/// tail carries the last report's 1,000 widgets, which the in-memory cell holds; the real writer
/// commits them once with the request and its fee, and the day's metering bills the request and
/// the last report's widgets once (the source's usage AND metering operations).
///
/// THE BOUND ITSELF (B9B's RULED-CHANGE-ASKED, exercised by FX-SWEEP): the cold path's report
/// revision (`plane_driver/money.rs` `Open::rev`, a u32 bumped by `wrapping_add` per replacing
/// report) is set just below its wrap after the first report
/// (`PlaneMoney::set_revision_for_test`), so the reports run THROUGH the wrap (and through
/// revision 0); after every report the unit's last counts (the fold the revision caches) are that
/// report's, and the end still bills the last report once.
#[tokio::test]
async fn a_unit_whose_reports_run_on_is_still_counted_and_billed_its_last_report_once() {
    const REPORTS: u64 = 1_000;
    /// Reports 2..=501 bump the revision to u32::MAX; report 502 wraps it to 0.
    const WRAP_AFTER: u32 = 500;
    let r = priced_rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 0x60, LANE);
    nothing_at_admission(&capture);
    let unit = UnitKey::new(0x60);
    for widgets in 1..=REPORTS {
        let _ = r.money.checkpoint(&ctx(0x60), &[reported(0, widgets)]);
        if widgets == 1 {
            assert!(
                r.money.set_revision_for_test(unit, u32::MAX - WRAP_AFTER),
                "the unit is open"
            );
        }
        assert_eq!(
            r.money
                .last_counts(unit)
                .and_then(|counts| counts.into_iter().find(|(class, _)| *class == 0))
                .map(|(_, count)| count),
            Some(Count::from(widgets)),
            "report {widgets}: the unit's last counts are this report's, across the revision's wrap"
        );
    }
    r.money.settle_end(unit, 200);
    let tails = vec![one_end_tail(&capture, 0x60)];
    let buckets = buckets_of(&charge);
    assert_eq!(
        buckets.len(),
        3,
        "the key's bucket, its group's and the pool's: {buckets:?}"
    );
    for (bucket, _) in &buckets {
        assert_eq!(
            widgets_in_memory(&r, bucket),
            Some(Count::from(REPORTS)),
            "bucket {bucket}: the ended unit's last report is counted where caps read it"
        );
    }
    let mut node = Node::fresh(&r.store, 61).await;
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    for (bucket, window) in &buckets {
        assert_eq!(
            stored_fees(&r.store, bucket, *window).await,
            (1, 1),
            "bucket {bucket}: the request and its fee, once"
        );
        assert_eq!(
            stored_units(&r.store, bucket, *window).await,
            BTreeMap::from([(
                Counter::Unit("widgets".into()),
                i128::from(REPORTS) * 1_000_000
            )]),
            "bucket {bucket}: billed its last report, once"
        );
    }
    let meter_rows: Vec<_> = metering_totals(&r.store, metering_bucket(NOW))
        .await
        .expect("the day's metering reads")
        .into_iter()
        .filter(|row| row.key_id == KEY)
        .collect();
    assert_eq!(
        meter_rows.iter().map(|row| row.requests).sum::<u64>(),
        1,
        "the request is metered once: {meter_rows:?}"
    );
    let billed: i128 = meter_rows
        .iter()
        .filter_map(|row| {
            row.usage_units
                .get("widgets")
                .map(|n| Count::from_stored(*n, row.scale).expect("a count").micros())
        })
        .sum();
    assert_eq!(
        billed,
        i128::from(REPORTS) * 1_000_000,
        "the metering bills the last report, not the sum, once: {meter_rows:?}"
    );
}

/// unit_checkpoint_book_tests:619: `close()` racing 32 threads of real governed admissions: every
/// admission was either counted before the close or refused `Draining`; once closed the live
/// count never rises; every count falls with its grant. (The admission gate is kept by the
/// deletion: governance/drain.rs.)
#[tokio::test(flavor = "multi_thread")]
async fn close_racing_governed_admissions_counts_each_once() {
    for _ in 0..50 {
        let r = rig().await;
        let gov = &r.g;
        let barrier = std::sync::Barrier::new(33);
        let (admitted, live_at_close) = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..32)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        match gov.try_admit(&r.cost, &r.key, "", NOW) {
                            Ok(grant) => Some(grant),
                            Err(LimitBlocked::Draining) => None,
                            Err(other) => panic!("only a drain refusal is expected: {other:?}"),
                        }
                    })
                })
                .collect();
            barrier.wait();
            gov.admissions().close();
            let live_at_close = gov.admissions().live();
            let grants: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
            (grants, live_at_close)
        });
        let counted = admitted.iter().filter(|grant| grant.is_some()).count() as u64;
        assert_eq!(
            gov.admissions().live(),
            counted,
            "each admission counted once"
        );
        assert!(
            counted <= live_at_close,
            "no admission is counted after close"
        );
        assert!(matches!(
            gov.try_admit(&r.cost, &r.key, "", NOW),
            Err(LimitBlocked::Draining)
        ));
        drop(admitted);
        assert_eq!(
            gov.admissions().live(),
            0,
            "every count falls with its grant"
        );
    }
}

/// fee_debt_tests:559 on the cold path: deleting the key while one of its units is still open
/// never discards what that unit owes. The unit's fee and its 100 widgets stay in the in-memory
/// cell, its tails still commit after the key is gone, and the Store holds them once.
/// (The F2 retire rule, "a deleted key's cell retires when its last tail is committed", needs
/// the switch's key-delete wait (SW-D5) and is not written here.)
#[tokio::test]
async fn deleting_a_key_with_an_open_unit_keeps_what_the_unit_owes() {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let charge = admit(&r, 0x61, LANE);
    nothing_at_admission(&capture);
    r.store.identity().delete_key(KEY).await.expect("deleted");
    let _ = r.money.checkpoint(&ctx(0x61), &[reported(0, 100)]);
    r.money.settle_end(UnitKey::new(0x61), 200);
    let tails = vec![one_end_tail(&capture, 0x61)];
    let buckets = buckets_of(&charge);
    assert_eq!(
        buckets.len(),
        3,
        "the key's bucket, its group's and the pool's: {buckets:?}"
    );
    for (bucket, _) in &buckets {
        assert_eq!(
            widgets_in_memory(&r, bucket),
            Some(Count::from(100u64)),
            "bucket {bucket}: the open unit's counts survive its key's delete"
        );
    }
    let mut node = Node::fresh(&r.store, 62).await;
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    for (bucket, window) in &buckets {
        let (requests, fees) = stored_fees(&r.store, bucket, *window).await;
        assert_eq!(requests, 1, "bucket {bucket}: the request, once");
        assert_eq!(fees, 1, "bucket {bucket}: the fee it owes, once");
        assert_eq!(
            stored_units(&r.store, bucket, *window).await,
            BTreeMap::from([(Counter::Unit("widgets".into()), 100_000_000)]),
            "bucket {bucket}: the widgets it owes, once"
        );
    }
}

/// root unit_checkpoint_tests:1033: a unit whose money never reached the Store (its batch's send
/// answered unknown, nothing applied) is re-posted by the writer and charged exactly once.
#[tokio::test]
async fn a_batch_that_never_landed_is_reposted_and_charged_once() {
    let money = tail_of(&[
        (cell(BUCKET, Segment::Requests), 1),
        (cell(BUCKET, unit(LANE, "widgets", None)), micros("12")),
    ]);
    let (store, faults) = fault_store().await;
    let mut node = Node::fresh(&store, 63).await;
    faults.script([Reply::Unknown]);
    assert_eq!(
        node.flush(std::slice::from_ref(&money)).await.unwrap(),
        Flushed::Uncertain
    );
    assert_eq!(stored(&store, BUCKET).await, BTreeMap::new(), "not landed");
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    let once = BTreeMap::from([
        (usage_at(BUCKET, WINDOW, "", Counter::Requests, None), 1),
        (
            usage_at(BUCKET, WINDOW, LANE, Counter::Unit("widgets".into()), None),
            12_000_000,
        ),
    ]);
    assert_eq!(
        stored(&store, BUCKET).await,
        once,
        "re-posted, charged once"
    );
    assert_eq!(node.flush(&[]).await.unwrap(), Flushed::Applied);
    assert_eq!(stored(&store, BUCKET).await, once);
    let sends = faults.sends();
    assert_eq!(sends.len(), 2, "{sends:?}");
    assert_eq!(sends[0], sends[1], "the re-post is the identical attempt");
}

/// One day's charges on [`LANE`] in `cohort`: `n` billable requests and `n` widgets.
fn day_charges(cohort: BudgetEra, n: i128) -> MoneyTail {
    let tag = Some(cohort_tag(cohort));
    tail_of(&[
        (cell(BUCKET, Segment::Fee { era: tag.clone() }), n),
        (cell(BUCKET, unit(LANE, "widgets", tag)), n * 1_000_000),
    ])
}

/// The key's frozen shared metering of `day` on [`LANE`], priced under `version` (empty: the
/// legacy era) at timestamp 0: what a correction of that day is judged on.
async fn metered(store: &CoreStore, day: u64, version: &str, widgets: i128) {
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: COUNT_SCALE,
            key_id: KEY.into(),
            bucket: day,
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: version.into(),
            priced_from_ms: 0,
            usage_units: BTreeMap::from([("widgets".to_owned(), widgets)]),
        })
        .await
        .expect("the day's metering");
}

/// THE COLD CORRECTION (C1 `apply_correction_candidate` over the C2X per-node correction rows,
/// `NodeCorrectionCells`, as `GovState::correct_usage_cold` runs it): `widgets` micro-units on
/// [`LANE`] of the key, priced under `raw`, for a unit that arrived at `arrived` (seconds),
/// written by `node` on the rig's group bucket.
async fn correct(
    store: &Arc<CoreStore>,
    node: u64,
    op: OpId,
    raw: RawRateEra,
    arrived: u64,
    widgets: i128,
) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
    let delta = BTreeMap::from([("widgets".to_owned(), Count::from_micros(widgets))]);
    let adjustment = Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: raw.effective_from,
        entry_id: raw.entry_id,
        rate_card_epoch_ms: arrived * 1_000,
        delta: &delta,
        now: crate::store::now(),
    };
    apply_correction_candidate(
        &NodeCorrectionCells::new(Arc::clone(store), node),
        op,
        &adjustment,
        &[(BUCKET.to_owned(), WINDOW)],
        None,
        crate::store::now_ms(),
    )
    .await
}

fn applied(outcome: &RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>>) -> bool {
    matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_))))
}

/// What every reader reads of the rig's group bucket in `window` (the frozen base, every node's
/// usage rows and every node's correction rows, as one observation): the aggregate row and the
/// dated row. No total reads below zero.
async fn read(store: &CoreStore, window: u64) -> (UsageLedger, UsageLedger) {
    let reading = read_ledger_cell(store, BUCKET, window)
        .await
        .expect("the bucket-window reads")
        .reading()
        .expect("the bucket-window sums");
    assert!(
        reading.deficits.is_empty(),
        "no total below zero: {:?}",
        reading.deficits
    );
    (reading.plain, reading.dated)
}

/// The micro-units of `unit` a reader row holds on `lane` (0 when absent).
fn lane_units(row: &UsageLedger, lane: &str, unit: &str) -> i128 {
    row.lanes
        .iter()
        .filter(|tokens| tokens.lane == lane)
        .filter_map(|tokens| tokens.usage_units.get(unit))
        .sum()
}

/// ledger_correction_fee_split_tests:170 THROUGH THE COLD CORRECTION: model and fee counts move
/// only within their own day. Day a is charged 3 widgets and 3 fees, day b 1 and 1 (the source's
/// `before`), committed by THE REAL WRITER; the operator then corrects day a down by 1 and day b
/// up by 3 (to the source's `accepted`: a 2, b 4). Each correction moves only its own day's
/// dated widgets, never the other day's, and no correction moves a fee: each day keeps its own
/// fee count (3 and 1) and the aggregate keeps every fee (4).
///
/// CHANGED MECHANISM: the source moved a pending correction's custody branch
/// (`positive_current`, `RawCell` capture and restore: deleted at D4); the cold correction is one
/// candidate with no branch, so what is kept is its effect on the two days' rows.
#[tokio::test]
async fn model_and_fee_counts_move_only_within_the_same_day() {
    let raw = RawRateEra::legacy(0);
    let (day_a, day_b) = (NOW - 86_400, NOW);
    let (a, b) = (BudgetEra::at(raw, day_a), BudgetEra::at(raw, day_b));
    let (tag_a, tag_b) = (cohort_tag(a), cohort_tag(b));
    assert_ne!(tag_a, tag_b, "two days are two cohorts");
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    metered(&r.store, metering_bucket(day_a), "", 3_000_000).await;
    metered(&r.store, metering_bucket(day_b), "", 1_000_000).await;
    let mut node = Node::fresh(&r.store, 64).await;
    assert_eq!(
        node.flush(&[day_charges(a, 3), day_charges(b, 1)])
            .await
            .unwrap(),
        Flushed::Applied
    );

    let down = correct(
        &r.store,
        64,
        OpId::from_parts(170, 1),
        raw,
        day_a,
        -1_000_000,
    )
    .await;
    assert!(applied(&down), "day a corrected down by 1: {down:?}");
    let (plain, dated) = read(&r.store, WINDOW).await;
    assert_eq!(
        (
            lane_units(&dated, &cohort_lane(a, LANE), "widgets"),
            lane_units(&dated, &cohort_lane(b, LANE), "widgets"),
            lane_units(&plain, LANE, "widgets"),
        ),
        (2_000_000, 1_000_000, 3_000_000),
        "the debit moves day a's widgets only"
    );

    let up = correct(
        &r.store,
        64,
        OpId::from_parts(170, 2),
        raw,
        day_b,
        3_000_000,
    )
    .await;
    assert!(applied(&up), "day b corrected up by 3: {up:?}");
    let (plain, dated) = read(&r.store, WINDOW).await;
    assert_eq!(
        (
            lane_units(&dated, &cohort_lane(a, LANE), "widgets"),
            lane_units(&dated, &cohort_lane(b, LANE), "widgets"),
            lane_units(&plain, LANE, "widgets"),
        ),
        (2_000_000, 4_000_000, 6_000_000),
        "each day keeps its own widgets: a 2, b 4"
    );
    assert_eq!(
        (
            lane_units(&dated, &tag_a, ERA_FEE_UNIT),
            lane_units(&dated, &tag_b, ERA_FEE_UNIT),
            plain.billable_requests,
        ),
        (3_000_000, 1_000_000, 4),
        "no correction moves a fee across days (or at all): a 3, b 1"
    );
}

/// ledger_correction_cases:751 THROUGH THE COLD CORRECTION: two rate-card entries with the SAME
/// timestamp. The old entry's unit (one request, its fee, 100 widgets) is committed; the operator
/// corrects the old entry's widgets from 100 to 40; then the concurrent work commits: the old
/// entry's fee is refunded and the new entry's charged with one more request and 7 widgets of
/// the new entry, in the same window and (the source's second branch) across a window roll. The
/// two entries' fees and units never net: the old fee ends at zero, the new keeps its one fee,
/// each entry its own widgets (40 and 7), every request counted.
///
/// CHANGED MECHANISM: the source took a pending correction branch's positives
/// (`take_correction_positives`, deleted at D4) and kept the old refund dependent on the unknown
/// correction; the cold correction is decided before the concurrent work commits, so what is
/// kept is that the correction and the refund each land on their own entry.
#[tokio::test]
async fn same_timestamp_fee_refunds_stay_with_their_entry_in_both_branches() {
    let old = RawRateEra::entry(0, EntryId([1; 12]));
    let new = RawRateEra::entry(0, EntryId([2; 12]));
    let (cohort_old, cohort_new) = (BudgetEra::at(old, NOW), BudgetEra::at(new, NOW));
    let (tag_old, tag_new) = (cohort_tag(cohort_old), cohort_tag(cohort_new));
    assert_ne!(tag_old, tag_new, "same timestamp, two entries, two cohorts");
    for roll in [false, true] {
        let later = if roll { WINDOW + 86_400 } else { WINDOW };
        let at = |window: u64, segment: Segment| crate::governance::batch::CellKey {
            bucket: BUCKET.into(),
            window,
            segment,
        };
        let first = tail_of(&[
            (at(WINDOW, Segment::Requests), 1),
            (
                at(
                    WINDOW,
                    Segment::Fee {
                        era: Some(tag_old.clone()),
                    },
                ),
                1,
            ),
            (
                at(WINDOW, unit(LANE, "widgets", Some(tag_old.clone()))),
                100_000_000,
            ),
        ]);
        let concurrent = tail_of(&[
            (at(later, Segment::Requests), 1),
            (
                at(
                    WINDOW,
                    Segment::Fee {
                        era: Some(tag_old.clone()),
                    },
                ),
                -1,
            ),
            (
                at(
                    later,
                    Segment::Fee {
                        era: Some(tag_new.clone()),
                    },
                ),
                1,
            ),
            (
                at(later, unit(LANE, "widgets", Some(tag_new.clone()))),
                7_000_000,
            ),
        ]);
        let r = rig().await;
        r.store.identity().put_key(&r.key).await.expect("the key");
        let day = metering_bucket(NOW);
        metered(
            &r.store,
            day,
            &EntryId([1; 12]).metering_version(),
            100_000_000,
        )
        .await;
        metered(
            &r.store,
            day,
            &EntryId([2; 12]).metering_version(),
            7_000_000,
        )
        .await;
        let mut node = Node::fresh(&r.store, 65).await;
        assert_eq!(
            node.flush(std::slice::from_ref(&first)).await.unwrap(),
            Flushed::Applied,
            "roll {roll}"
        );
        let corrected = correct(
            &r.store,
            65,
            OpId::from_parts(751, 1),
            old,
            NOW,
            -60_000_000,
        )
        .await;
        assert!(
            applied(&corrected),
            "roll {roll}: the old entry corrected from 100 to 40: {corrected:?}"
        );
        assert_eq!(
            node.flush(std::slice::from_ref(&concurrent)).await.unwrap(),
            Flushed::Applied,
            "roll {roll}"
        );

        let (plain, dated) = read(&r.store, WINDOW).await;
        let (old_widgets, old_fee) = (
            lane_units(&dated, &cohort_lane(cohort_old, LANE), "widgets"),
            lane_units(&dated, &tag_old, ERA_FEE_UNIT),
        );
        assert_eq!(
            (old_widgets, old_fee),
            (40_000_000, 0),
            "roll {roll}: the old entry keeps its corrected widgets; its fee is refunded to zero"
        );
        let (later_plain, later_dated) = if roll {
            assert_eq!(
                (plain.requests, plain.billable_requests),
                (1, 0),
                "roll {roll}: the old window: its request, no fee left"
            );
            assert_eq!(lane_units(&plain, LANE, "widgets"), 40_000_000);
            read(&r.store, later).await
        } else {
            (plain, dated)
        };
        assert_eq!(
            (
                lane_units(&later_dated, &cohort_lane(cohort_new, LANE), "widgets"),
                lane_units(&later_dated, &tag_new, ERA_FEE_UNIT),
            ),
            (7_000_000, 1_000_000),
            "roll {roll}: the new entry keeps its own widgets and its one fee"
        );
        let (requests, billable, widgets) = (
            later_plain.requests,
            later_plain.billable_requests,
            lane_units(&later_plain, LANE, "widgets"),
        );
        if roll {
            assert_eq!(
                (requests, billable, widgets),
                (1, 1, 7_000_000),
                "roll {roll}: the later window"
            );
        } else {
            assert_eq!(
                (requests, billable, widgets),
                (2, 1, 47_000_000),
                "roll {roll}: every request counted, one fee, both entries' widgets"
            );
        }
    }
}
