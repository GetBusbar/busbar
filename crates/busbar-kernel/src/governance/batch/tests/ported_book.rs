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
//! ported_corrections.rs.

use std::collections::BTreeMap;

use super::ported_support::*;
use crate::governance::batch::seam;
use crate::governance::batch::{MoneyTail, Segment};
use crate::governance::state::ledger_adjust::Adjustment;
use crate::governance::{cohort_tag, metering_bucket, BudgetEra, LimitBlocked};
use crate::off_path::governance::persistence::node_cells::{Counter, UsageCell};
use crate::persistence::facade::CoreStore;
use crate::plane_driver::MoneySeam;
use busbar_contract::count::Count;
use busbar_contract::records::MeteringDelta;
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

/// Every tail the seam built since the last take, in order.
fn taken(capture: &seam::Capture) -> Vec<MoneyTail> {
    capture
        .take()
        .into_iter()
        .map(|built| built.tail.expect("the tail was built"))
        .collect()
}

/// unit_checkpoint_book_tests:734: a unit whose reports run on and on (the custody book's revision
/// bound) still bills its LAST report, once: on the cold path a report replaces the last one and
/// its revision wraps (no bound that could end a unit without its counts). 1,000 cumulative
/// reports, then the end: the in-memory cell holds the last report's 1,000 widgets, the end's
/// tail carries them, and the real writer commits them once.
#[tokio::test]
async fn a_unit_whose_reports_run_on_is_still_counted_and_billed_its_last_report_once() {
    const REPORTS: u64 = 1_000;
    let r = rig().await;
    let capture = seam::capture();
    let charge = admit(&r, 0x60, LANE);
    let mut tails = taken(&capture);
    for widgets in 1..=REPORTS {
        let _ = r.money.checkpoint(&ctx(0x60), &[reported(0, widgets)]);
    }
    r.money.settle_end(UnitKey::new(0x60), 200);
    tails.extend(taken(&capture));
    let buckets = buckets_of(&charge);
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
            stored_units(&r.store, bucket, *window).await,
            BTreeMap::from([(
                Counter::Unit("widgets".into()),
                i128::from(REPORTS) * 1_000_000
            )]),
            "bucket {bucket}: billed its last report, once"
        );
    }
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
    let mut tails = taken(&capture);
    r.store.identity().delete_key(KEY).await.expect("deleted");
    let _ = r.money.checkpoint(&ctx(0x61), &[reported(0, 100)]);
    r.money.settle_end(UnitKey::new(0x61), 200);
    tails.extend(taken(&capture));
    let buckets = buckets_of(&charge);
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
        let held = stored_at(&r.store, bucket, *window).await;
        let requests: i128 = held
            .iter()
            .filter(|(cell, _)| cell.counter == Counter::Requests)
            .map(|(_, n)| *n)
            .sum();
        let fees: i128 = held
            .iter()
            .filter(|(cell, _)| cell.counter == Counter::BillableRequests)
            .map(|(_, n)| *n)
            .sum();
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

/// ledger_correction_fee_split_tests:170: model and fee counts move only within their own day.
/// Day a is charged 3 then gives 1 back; day b is charged 1 then 3 more: each day keeps exactly
/// its own (2 and 4, for the widgets and the fee alike), never netted across days.
#[tokio::test]
async fn model_and_fee_counts_move_only_within_the_same_day() {
    let raw = RawRateEra::legacy(0);
    let (a, b) = (BudgetEra::at(raw, NOW - 86_400), BudgetEra::at(raw, NOW));
    let (tag_a, tag_b) = (cohort_tag(a), cohort_tag(b));
    assert_ne!(tag_a, tag_b, "two days are two cohorts");
    let tails = [
        day_charges(a, 3),
        day_charges(b, 1),
        day_charges(a, -1),
        day_charges(b, 3),
    ];
    let store = crate::real_store::core().await;
    let mut node = Node::fresh(&store, 64).await;
    assert_eq!(node.flush(&tails).await.unwrap(), Flushed::Applied);
    let fee = |tag: &str| {
        usage_at(
            BUCKET,
            WINDOW,
            "",
            Counter::BillableRequests,
            Some(tag.into()),
        )
    };
    let widgets = |tag: &str| {
        usage_at(
            BUCKET,
            WINDOW,
            LANE,
            Counter::Unit("widgets".into()),
            Some(tag.into()),
        )
    };
    assert_eq!(
        stored(&store, BUCKET).await,
        BTreeMap::from([
            (fee(&tag_a), 2),
            (fee(&tag_b), 4),
            (widgets(&tag_a), 2_000_000),
            (widgets(&tag_b), 4_000_000),
        ]),
        "each day keeps its own counts"
    );
}

/// ledger_correction_cases:751: two rate-card entries with the SAME timestamp; the old entry's
/// fee is charged and refunded while the new entry's is charged, in the same window and (the
/// source's second branch) across a window roll. The two entries' fees and units never net: old
/// ends at zero, new keeps its one fee and its own widgets, every request counted.
#[tokio::test]
async fn same_timestamp_fee_refunds_stay_with_their_entry_in_both_branches() {
    let old = RawRateEra::entry(0, EntryId([1; 12]));
    let new = RawRateEra::entry(0, EntryId([2; 12]));
    let (tag_old, tag_new) = (
        cohort_tag(BudgetEra::at(old, NOW)),
        cohort_tag(BudgetEra::at(new, NOW)),
    );
    assert_ne!(tag_old, tag_new, "same timestamp, two entries, two cohorts");
    for roll in [false, true] {
        let later = if roll { WINDOW + 86_400 } else { WINDOW };
        let at = |window: u64, segment: Segment| crate::governance::batch::CellKey {
            bucket: BUCKET.into(),
            window,
            segment,
        };
        let tails = [
            tail_of(&[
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
            ]),
            tail_of(&[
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
            ]),
        ];
        let store = crate::real_store::core().await;
        let mut node = Node::fresh(&store, 65).await;
        assert_eq!(
            node.flush(&tails).await.unwrap(),
            Flushed::Applied,
            "roll {roll}"
        );
        let mut held: BTreeMap<UsageCell, i128> = stored_at(&store, BUCKET, WINDOW).await;
        if roll {
            held.extend(stored_at(&store, BUCKET, later).await);
        }
        let mut want = BTreeMap::from([
            (usage_at(BUCKET, later, "", Counter::Requests, None), 1),
            (
                usage_at(
                    BUCKET,
                    later,
                    "",
                    Counter::BillableRequests,
                    Some(tag_new.clone()),
                ),
                1,
            ),
            (
                usage_at(
                    BUCKET,
                    WINDOW,
                    LANE,
                    Counter::Unit("widgets".into()),
                    Some(tag_old.clone()),
                ),
                100_000_000,
            ),
            (
                usage_at(
                    BUCKET,
                    later,
                    LANE,
                    Counter::Unit("widgets".into()),
                    Some(tag_new.clone()),
                ),
                7_000_000,
            ),
        ]);
        *want
            .entry(usage_at(BUCKET, WINDOW, "", Counter::Requests, None))
            .or_default() += 1;
        assert_eq!(
            held, want,
            "roll {roll}: old fee refunded to zero, new fee kept, apart"
        );
    }
}

/// ledger_correction_cases:268, the REAL cold-path risk the designer names: a correction accepted
/// while the counts it corrects are still IN MEMORY (accrued, not yet in any committed batch;
/// the day's metering is in the Store). The correction must see them: it is applied, never
/// refused for counts it cannot see. Driven through `GovState::adjust_usage_exact_async`, the
/// shipped entry point (today's custody path on money/MW; the cold path once the switch routes it
/// to `correct_usage_cold`). If the cold path reads the Store alone, this test is RED on the
/// switch: a finding against the switch, not a fixture fault.
#[tokio::test]
async fn a_correction_sees_the_counts_still_in_memory() {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let now = crate::store::now();
    let era = crate::rate_apply::effective_from_at(crate::store::now_ms());
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    r.g.record_counts_served_in_era(
        &r.cost,
        &r.key,
        "",
        LANE,
        None,
        &BTreeMap::from([("widgets".to_string(), Count::from(100u64))]),
        now,
        RawRateEra::legacy(era),
    )
    .expect("accrued, in memory only");
    r.store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: KEY.into(),
            bucket: metering_bucket(now),
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: era,
            usage_units: BTreeMap::from([("widgets".to_string(), 100)]),
        })
        .await
        .expect("the day's metering");
    let delta = BTreeMap::from([("widgets".to_string(), Count::from_micros(-60_000_000))]);
    let correction = Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: era,
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    let outcome =
        r.g.adjust_usage_exact_async(&r.cost, &correction)
            .await
            .expect("the correction reads");
    assert_eq!(
        outcome,
        Ok(()),
        "a correction of counts still in memory is applied, never refused"
    );
}
