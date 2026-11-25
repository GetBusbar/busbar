// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH (SW-CORR): an admin usage correction sees the counts this node still holds in
//! memory (accrued, not yet committed), waits for this node's money writer to commit the counts a
//! debit leans on, and reaches this node's in-memory cell exactly once: at once when this call
//! applied it (`apply_to_memory`, an early copy), and otherwise by the next cold read, which
//! shifts the cell by the change of this node's own correction totals (SW-CORR round 3).
//!
//! THE ONE COPY of `a_correction_sees_the_counts_still_in_memory` (DEL-2 BLOCKER 1): the port of
//! ledger_correction_cases:268 with the source's assertions (the corrected row, the usage after a
//! restart and hydrate, the flush leaving it unchanged, the era fee row).
//!
//! Every correction of counts still in memory here runs inside a capture with this node's money
//! writer (the real MoneyWriter, node KERNEL_TEST_NODE) committing the tails while it waits: no
//! test passes through a branch that skips the wait.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::count::Count;
use busbar_contract::records::MeteringDelta;
use busbar_kernel_ledger::cost::RawRateEra;

use super::NodeCorrectionCells;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
use crate::governance::batch::{seam, ColdReadPolicy, ColdReads, MoneyTail};
use crate::governance::state::ledger_adjust::{AdjustRefused, Adjustment, KERNEL_TEST_NODE};
use crate::governance::{
    cohort_tag, metering_bucket, BudgetEra, GovState, VirtualKey, ERA_FEE_UNIT,
};
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, correction_op_id, correction_targets, CorrectionOutcome,
};
use crate::off_path::governance::correction_rows::{read_ledger_cell, repair_below_zero};
use crate::persistence::facade::CoreStore;

const LANE: &str = "widget-lane";
const GROUP: &str = "widgets";
const POOL: &str = "widget-pool";
const KEY: &str = "vk_widgets";

fn per_day(amount: u64) -> Vec<LimitCfg> {
    vec![LimitCfg {
        of: None,
        metric: LimitMetric::Requests,
        amount,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }]
}

/// A key in a group pooled under a parent group: three buckets on the chain, each daily.
fn cost() -> Arc<CostBasis> {
    cost_with(Vec::new())
}

/// [`cost`] with `extra` limits on the key's group.
fn cost_with(extra: Vec<LimitCfg>) -> Arc<CostBasis> {
    let mut group_limits = per_day(1_000_000);
    group_limits.extend(extra);
    let groups = BTreeMap::from([
        (
            POOL.to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
        (
            GROUP.to_string(),
            GroupCfg {
                parent: Some(POOL.into()),
                enabled: true,
                limits: group_limits,
                ..Default::default()
            },
        ),
    ]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

fn key(id: &str) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        generation_hash: format!("h:{id}"),
        name: id.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    })
}

struct Rig {
    g: Arc<GovState>,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
    store: Arc<CoreStore>,
}

async fn rig() -> Rig {
    rig_with(cost()).await
}

async fn rig_with(cost: Arc<CostBasis>) -> Rig {
    let store = crate::real_store::core().await;
    let g = Arc::new(
        GovState::new_with_core(Arc::clone(&store), None, None)
            .await
            .expect("native Store constructs"),
    );
    Rig {
        g,
        cost,
        key: key(KEY),
        store,
    }
}

/// The era of a unit served now (`entry_era` of its correction).
fn era_now() -> u64 {
    crate::rate_apply::effective_from_at(crate::store::now_ms())
}

/// Account `widgets` whole widgets served now on [`LANE`] to `g`'s cells (memory only).
fn accrue_on(g: &GovState, r: &Rig, widgets: u64, now: u64, era: u64) {
    g.record_counts_served_in_era(
        &r.cost,
        &r.key,
        "",
        LANE,
        None,
        &BTreeMap::from([("widgets".to_string(), Count::from(widgets))]),
        now,
        RawRateEra::legacy(era),
    )
    .expect("accrued, in memory only");
}

/// Account `widgets` whole widgets served now on [`LANE`] to this node's cells (memory only).
fn accrue(r: &Rig, widgets: u64, now: u64, era: u64) {
    accrue_on(&r.g, r, widgets, now, era);
}

/// The day's metering of `widgets` whole widgets, in the Store.
async fn meter(r: &Rig, widgets: i128, now: u64, era: u64) {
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
            usage_units: BTreeMap::from([("widgets".to_string(), widgets)]),
        })
        .await
        .expect("the day's metering");
}

/// A correction of `widgets` whole widgets (signed) on [`LANE`] of the unit served at `now`.
fn widgets_by(widgets: i64) -> BTreeMap<String, Count> {
    BTreeMap::from([(
        "widgets".to_string(),
        Count::from_micros(i128::from(widgets) * 1_000_000),
    )])
}

fn adjustment(delta: &BTreeMap<String, Count>, now: u64, era: u64) -> Adjustment<'_, Count> {
    Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: era,
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta,
        now,
    }
}

/// Another node of the fleet.
const OTHER_NODE: u64 = 7;

/// A node that boots after the others (a restart is a fresh journal node).
const RESTARTED_NODE: u64 = 9;

/// The whole widgets the Store's rows hold on [`LANE`] of one bucket-window (the one reader).
async fn widgets_stored(store: &CoreStore, bucket: &str, window: u64) -> i128 {
    let reading = read_ledger_cell(store, bucket, window)
        .await
        .expect("the bucket-window reads")
        .reading()
        .expect("a reading");
    reading
        .plain
        .lanes
        .iter()
        .filter(|lane| lane.lane == LANE)
        .map(|lane| {
            Count::from_stored(
                lane.usage_units.get("widgets").copied().unwrap_or(0),
                lane.scale,
            )
            .expect("a stored count")
            .micros()
                / 1_000_000
        })
        .sum()
}

/// The whole widgets `g`'s in-memory cell of `bucket` counts on [`LANE`] (every era; `None`: no
/// cell, or a cell of another window).
fn widgets_in_memory(g: &GovState, bucket: &str, window: u64) -> Option<i128> {
    let cells = g.budget.shard_at(g.budget.shard_index(bucket)).read();
    let cell = cells
        .get(bucket)
        .filter(|cell| cell.window_start == window)?;
    Some(
        cell.lanes
            .iter()
            .filter(|lane| &*lane.lane == LANE)
            .map(|lane| lane.cur.get("widgets").map_or(0, |count| count.micros()))
            .sum::<i128>()
            / 1_000_000,
    )
}

/// Whether any node's correction row of the bucket-window is stored.
async fn corrections_stored(store: &CoreStore, bucket: &str, window: u64) -> bool {
    !read_ledger_cell(store, bucket, window)
        .await
        .expect("the bucket-window reads")
        .corrections
        .is_empty()
}

/// The money tails the seam built on this thread since the capture began, as the writer takes them.
fn tails(capture: &seam::Capture) -> Vec<(TailId, MoneyTail)> {
    capture
        .take()
        .into_iter()
        .enumerate()
        .map(|(at, built)| {
            (
                TailId(u64::try_from(at).expect("a few tails")),
                built.tail.expect("the tail was built"),
            )
        })
        .collect()
}

/// `node`'s money writer over the rig's store (a fresh node).
async fn writer(r: &Rig, node: u64) -> MoneyWriter {
    MoneyWriter::open(
        Arc::clone(&r.store),
        node,
        MoneyLatch::new(
            Duration::from_millis(100),
            1_000_000,
            tokio::time::Instant::now(),
        ),
    )
    .await
    .expect("a fresh node opens")
}

/// ONE MONEY TICK as the node's money flusher runs it (root `money_tails`): a new generation
/// begins, the tails built so far are committed, and every change stamped before the tick began
/// is marked committed.
async fn flush(writer: &mut MoneyWriter, built: Vec<(TailId, MoneyTail)>) {
    let closed = seam::advance_generation();
    writer.tick(built).await;
    seam::mark_committed(closed.saturating_add(1));
}

/// `correct` while this node's money flusher ticks the tails captured so far 30 ms in.
async fn while_flushing<F: std::future::Future>(
    correct: F,
    writer: &mut MoneyWriter,
    capture: &seam::Capture,
) -> F::Output {
    let tick = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        flush(writer, tails(capture)).await;
    };
    let (outcome, ()) = tokio::join!(correct, tick);
    outcome
}

/// ledger_correction_cases:268, the REAL cold-path risk the designer names: a correction accepted
/// while the counts it corrects are still IN MEMORY (accrued, not yet in any committed batch;
/// the day's metering is in the Store). The correction must see them: it is applied, never
/// refused for counts it cannot see, once this node's money writer committed them. Driven through
/// `GovState::adjust_usage_exact_async`, the shipped entry point (the cold path). The source's
/// assertions: the corrected row (requests, billable requests, the corrected count), the usage
/// after a restart and hydrate, a flush leaving the row unchanged, and the era fee row.
#[tokio::test]
async fn a_correction_sees_the_counts_still_in_memory() {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let now = crate::store::now();
    let era = era_now();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let mut writer = writer(&r, KERNEL_TEST_NODE).await;
    let delta = widgets_by(-60);
    let correction = adjustment(&delta, now, era);
    let outcome = while_flushing(
        r.g.adjust_usage_exact_async(&r.cost, &correction),
        &mut writer,
        &capture,
    )
    .await
    .expect("the correction reads");
    assert_eq!(
        outcome,
        Ok(()),
        "a correction of counts still in memory is applied, never refused"
    );
    let targets = correction_targets(&r.cost, &r.key, "", now);
    assert!(!targets.is_empty(), "the key's chain");
    let mut rows = Vec::new();
    for (bucket, window) in &targets {
        let reading = read_ledger_cell(&r.store, bucket, *window)
            .await
            .expect("the bucket-window reads")
            .reading()
            .expect("a reading");
        assert_eq!(
            (
                reading.plain.requests,
                reading.plain.billable_requests,
                widgets_stored(&r.store, bucket, *window).await
            ),
            (1, 1, 40),
            "{bucket}: the corrected row"
        );
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(40),
            "{bucket}: this node's cell holds the corrected count"
        );
        rows.push(reading);
    }
    // A restart: a fresh node hydrates the corrected count.
    let restarted = GovState::new_with_core(Arc::clone(&r.store), None, None)
        .await
        .expect("native Store constructs");
    restarted
        .hydrate_node_budgets(&r.cost, RESTARTED_NODE, now)
        .await
        .expect("hydrated");
    for (bucket, window) in &targets {
        assert_eq!(
            widgets_in_memory(&restarted, bucket, *window),
            Some(40),
            "{bucket}: the usage after restart and hydrate"
        );
    }
    // The flush: nothing is left to commit, and the rows are unchanged.
    r.g.flush_budgets().await;
    flush(&mut writer, tails(&capture)).await;
    r.g.release_tailed_budgets();
    for ((bucket, window), before) in targets.iter().zip(&rows) {
        let after = read_ledger_cell(&r.store, bucket, *window)
            .await
            .expect("the bucket-window reads")
            .reading()
            .expect("a reading");
        assert_eq!(
            &after, before,
            "{bucket}: captured facts are already committed"
        );
    }
    if era != 0 {
        let fee_lane = cohort_tag(BudgetEra::at(RawRateEra::legacy(era), now));
        for ((bucket, _), reading) in targets.iter().zip(&rows) {
            assert!(
                reading.dated.lanes.iter().any(|lane| lane.lane == fee_lane
                    && lane.usage_units.get(ERA_FEE_UNIT).is_some_and(|n| {
                        Count::from_stored(*n, lane.scale).expect("a stored count") == Count::ONE
                    })),
                "{bucket}: the era fee row holds the one request's fee"
            );
        }
    }
    drop(capture);
}

// ---- SW-CORR round 2 (money doctor): the correction reaches this node's cell; the wait. ----

/// The group's daily cap of widgets.
const CAP: u64 = 100;

/// The rig with a daily cap of [`CAP`] widgets on the key's group.
async fn capped_rig() -> Rig {
    rig_with(cost_with(vec![LimitCfg {
        metric: LimitMetric::Unit("widgets"),
        amount: CAP,
        ..per_day(CAP).remove(0)
    }]))
    .await
}

/// SW-CORR round 2 (1): a downward correction of counts still in memory reaches THIS node's
/// in-memory cell at once, so admission is judged on the corrected count: 100 of a cap of 100
/// refuses; -60 (applied once this node's writer committed the 100) frees exactly 60 (the next
/// admits, and after 60 more the cap refuses again). The reader's total is 40.
#[tokio::test]
async fn a_correction_of_counts_in_memory_frees_this_nodes_cell_at_once() {
    let r = capped_rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let now = crate::store::now();
    let era = era_now();
    r.g.try_admit(&r.cost, &r.key, "", now)
        .expect("admitted under the cap");
    accrue(&r, CAP, now, era);
    assert!(
        r.g.try_admit(&r.cost, &r.key, "", now).is_err(),
        "100 of a cap of 100: refused"
    );
    meter(&r, 100, now, era).await;
    let mut writer = writer(&r, KERNEL_TEST_NODE).await;
    let delta = widgets_by(-60);
    let outcome = while_flushing(
        r.g.adjust_usage_exact_async(&r.cost, &adjustment(&delta, now, era)),
        &mut writer,
        &capture,
    )
    .await
    .expect("the correction reads");
    assert_eq!(outcome, Ok(()), "the correction is applied");
    for (bucket, window) in correction_targets(&r.cost, &r.key, "", now) {
        assert_eq!(
            widgets_stored(&r.store, &bucket, window).await,
            40,
            "{bucket}: the reader's total"
        );
        assert_eq!(widgets_in_memory(&r.g, &bucket, window), Some(40));
    }
    r.g.try_admit(&r.cost, &r.key, "", now)
        .expect("the correction freed 60 widgets on this node's cell");
    accrue(&r, 60, now, era);
    assert!(
        r.g.try_admit(&r.cost, &r.key, "", now).is_err(),
        "40 + 60 is the cap again: exactly 60 were freed"
    );
    drop(capture);
}

/// Round 2 (2) and (3): 100 widgets in memory, their tails built and not yet committed (SW-NET:
/// the admission builds no tail; its charge rides the tail its grant's end builds), a -60
/// correction: the committed rows alone cannot hold it, so it is not sent; it waits for this
/// node's money writer to commit the tails, then applies once: 40 stored on every target and 40
/// in this node's cell. With `repair`, another node's below-zero repair runs while it waits and
/// after it applied, and never erases it.
async fn the_correction_waits_for_the_money_commit(repair: bool) {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let now = crate::store::now();
    let era = era_now();
    let grant = r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    assert!(
        tails(&capture).is_empty(),
        "SW-NET: an admission builds no tail"
    );
    drop(grant);
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let built = tails(&capture);
    assert!(
        !built.is_empty(),
        "the admission's end and the accrual left in money tails"
    );
    let mut writer = writer(&r, KERNEL_TEST_NODE).await;
    let targets = correction_targets(&r.cost, &r.key, "", now);
    assert!(!targets.is_empty(), "the key's chain");
    let delta = widgets_by(-60);
    let correction = adjustment(&delta, now, era);
    let correct = r.g.adjust_usage_exact_async(&r.cost, &correction);
    let commit = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        for (bucket, window) in &targets {
            assert!(
                !corrections_stored(&r.store, bucket, *window).await,
                "while the counts are uncommitted nothing of the correction is written"
            );
            if repair {
                let repaired = repair_below_zero(&r.store, OTHER_NODE, bucket, *window)
                    .await
                    .expect("the repair reads");
                assert!(repaired.is_empty(), "nothing below zero: nothing repaired");
            }
        }
        flush(&mut writer, built).await;
    };
    let (outcome, ()) = tokio::join!(correct, commit);
    assert_eq!(
        outcome.expect("the correction reads"),
        Ok(()),
        "applied once the counts it corrects committed"
    );
    for (bucket, window) in &targets {
        if repair {
            let repaired = repair_below_zero(&r.store, OTHER_NODE, bucket, *window)
                .await
                .expect("the repair reads");
            assert!(
                repaired.is_empty(),
                "40 stored: nothing below zero to repair"
            );
        }
        assert!(corrections_stored(&r.store, bucket, *window).await);
        assert_eq!(
            widgets_stored(&r.store, bucket, *window).await,
            40,
            "{bucket}: 100 committed, -60 corrected, never undone"
        );
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(40),
            "{bucket}: this node's cell after the wait"
        );
    }
    drop(capture);
}

/// Round 2 (2): a debit the committed rows cannot hold waits for the money commit, then applies.
#[tokio::test]
async fn a_debit_the_committed_rows_cannot_hold_waits_for_the_money_commit_then_applies() {
    the_correction_waits_for_the_money_commit(false).await;
}

/// Round 2 (3): the over-bill window is closed: a below-zero repair tick (another node's) during
/// the wait, and after the correction applied, never erases it.
#[tokio::test]
async fn a_repair_tick_during_the_wait_never_erases_the_correction() {
    the_correction_waits_for_the_money_commit(true).await;
}

/// Round 2 (2): with no money commit, the correction that leans on counts in memory is refused
/// once the money stall limit (max(2 s, 3 x the flush interval)) passes, and nothing is applied.
/// The clock is paused (tokio advances it while every task waits): no real 2 s sleep.
#[tokio::test(start_paused = true)]
async fn a_debit_leaning_on_uncommitted_counts_is_refused_past_the_stall_limit_and_applies_nothing()
{
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let now = crate::store::now();
    let era = era_now();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let targets = correction_targets(&r.cost, &r.key, "", now);
    let delta = widgets_by(-60);
    let started = tokio::time::Instant::now();
    let outcome =
        r.g.adjust_usage_exact_async(&r.cost, &adjustment(&delta, now, era))
            .await
            .expect("the correction reads");
    match &outcome {
        Err(AdjustRefused::Preparation { reason }) => {
            assert!(
                reason.contains("stall limit"),
                "the stall refusal: {reason}"
            );
        }
        other => panic!("refused for the stall, got {other:?}"),
    }
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "it waited the stall limit before refusing"
    );
    for (bucket, window) in &targets {
        assert!(
            !corrections_stored(&r.store, bucket, *window).await,
            "{bucket}: nothing of the refused correction is written"
        );
        assert_eq!(widgets_stored(&r.store, bucket, *window).await, 0);
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(100),
            "{bucket}: the cell is untouched"
        );
    }
    drop(capture);
}

/// Round 1 CHANGE 5: a retry with the same operation id (the same admin action) DURING the wait
/// applies once: the first call applies after the commit, the retry answers AlreadyApplied; one
/// -60 is stored and this node's cell takes it once.
#[tokio::test]
async fn a_retry_with_the_same_op_id_during_the_wait_applies_once() {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let now = crate::store::now();
    let era = era_now();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let mut writer = writer(&r, KERNEL_TEST_NODE).await;
    let delta = widgets_by(-60);
    let correction = adjustment(&delta, now, era);
    let both = async {
        tokio::join!(
            r.g.adjust_usage_exact_action_async(&r.cost, &correction, Some("retry-in-wait")),
            r.g.adjust_usage_exact_action_async(&r.cost, &correction, Some("retry-in-wait")),
        )
    };
    let (first, retry) = while_flushing(both, &mut writer, &capture).await;
    assert_eq!(first.expect("the first reads"), Ok(()));
    assert_eq!(retry.expect("the retry reads"), Ok(()));
    for (bucket, window) in correction_targets(&r.cost, &r.key, "", now) {
        assert_eq!(
            widgets_stored(&r.store, &bucket, window).await,
            40,
            "{bucket}: one -60 stored"
        );
        assert_eq!(
            widgets_in_memory(&r.g, &bucket, window),
            Some(40),
            "{bucket}: the cell took it once"
        );
    }
    drop(capture);
}

/// SW-ADMIN NEEDS-1 (money doctor, round 2): the admin adjustments list
/// (`usage_adjustments_exact_async`) answers the cold correction's audit rows. They are this
/// node's NODE_ADJUSTMENT rows (`adjust:usage-`), never the frozen shared rows, so a list that
/// reads the shared rows alone is empty after the flip.
#[tokio::test]
async fn the_admin_adjustments_list_answers_a_cold_correction() {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let now = crate::store::now();
    let era = era_now();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let mut writer = writer(&r, KERNEL_TEST_NODE).await;
    let delta = widgets_by(-60);
    let outcome = while_flushing(
        r.g.adjust_usage_exact_async(&r.cost, &adjustment(&delta, now, era)),
        &mut writer,
        &capture,
    )
    .await
    .expect("the correction reads");
    assert_eq!(outcome, Ok(()), "the correction is applied");
    let listed =
        r.g.usage_adjustments_exact_async(metering_bucket(now))
            .await
            .expect("the adjustments read");
    assert!(
        listed.iter().any(|adjustment| adjustment.key_id == KEY
            && adjustment.lane == LANE
            && adjustment.delta.get("widgets") == Some(&Count::from_micros(-60_000_000))),
        "the day's adjustments list the -60 widgets correction: {listed:?}"
    );
    drop(capture);
}

// ---- SW-CORR round 3 (designer 1A-switch 16:22 BLOCKER): a correction that missed the cell. ----

/// The admin action whose reply is lost.
const ACTION: &str = "lost-reply";

/// This node's cold reads (node KERNEL_TEST_NODE, the node its corrections write as), hydrated
/// before any row exists.
async fn cold_reads(r: &Rig, now: u64) -> ColdReads {
    r.g.hydrate_node_budgets(&r.cost, KERNEL_TEST_NODE, now)
        .await
        .expect("a fresh node hydrates")
}

/// One cold-read tick reading every tracked bucket; nothing fails.
async fn cold_tick(r: &Rig, reads: &mut ColdReads, now: u64) {
    let tick =
        r.g.cold_read_tick(reads, ColdReadPolicy::default(), |_, _| true, now)
            .await;
    assert!(tick.failed.is_empty(), "the cold read merged: {tick:?}");
}

/// The correction lands (THIS node's rows, the same op id as [`ACTION`]) but its reply is lost:
/// it is committed by cells that hold no memory, as the lost call's commit was. The admin retry
/// then answers AlreadyApplied, which moves no cell.
async fn land_with_lost_reply(r: &Rig, delta: &BTreeMap<String, Count>, now: u64, era: u64) {
    let cells = NodeCorrectionCells::new(Arc::clone(&r.store), KERNEL_TEST_NODE);
    let history = crate::rate_apply::dated_history();
    let landed = apply_correction_candidate(
        &cells,
        correction_op_id(Some(ACTION)),
        &adjustment(delta, now, era),
        &correction_targets(&r.cost, &r.key, "", now),
        history.as_deref(),
        crate::store::now_ms(),
    )
    .await
    .expect("the correction reads");
    assert!(
        matches!(landed, Ok(CorrectionOutcome::Applied(_))),
        "the lost call's commit landed"
    );
    let retry =
        r.g.adjust_usage_exact_action_async(&r.cost, &adjustment(delta, now, era), Some(ACTION))
            .await
            .expect("the retry reads");
    assert_eq!(retry, Ok(()), "the retry answers AlreadyApplied");
}

/// 100 widgets of this node, committed by its money writer, in its cells; a correction of
/// `widgets` whose reply was lost reaches the cell by the next cold read, and only once.
async fn a_correction_whose_reply_was_lost_reaches_the_cell(widgets: i64) {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let now = crate::store::now();
    let era = era_now();
    let mut reads = cold_reads(&r, now).await;
    let capture = seam::capture();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let mut writer = writer(&r, KERNEL_TEST_NODE).await;
    flush(&mut writer, tails(&capture)).await;
    let delta = widgets_by(widgets);
    land_with_lost_reply(&r, &delta, now, era).await;
    let targets = correction_targets(&r.cost, &r.key, "", now);
    let corrected = 100 + i128::from(widgets);
    for (bucket, window) in &targets {
        assert_eq!(widgets_stored(&r.store, bucket, *window).await, corrected);
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(100),
            "{bucket}: the lost reply moved no cell"
        );
    }
    cold_tick(&r, &mut reads, now).await;
    for (bucket, window) in &targets {
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(corrected),
            "{bucket}: the next cold read shifts the cell by this node's own correction"
        );
    }
    cold_tick(&r, &mut reads, now).await;
    for (bucket, window) in &targets {
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(corrected),
            "{bucket}: never twice"
        );
    }
    drop(capture);
}

/// A DEBIT (a positive correction) whose reply was lost: the cell must count it, or the key
/// admits past its cap until a restart.
#[tokio::test]
async fn a_debit_whose_reply_was_lost_reaches_the_cell_by_the_next_cold_read() {
    a_correction_whose_reply_was_lost_reaches_the_cell(60).await;
}

/// A REFUND (a negative correction) whose reply was lost: the cell frees it.
#[tokio::test]
async fn a_refund_whose_reply_was_lost_reaches_the_cell_by_the_next_cold_read() {
    a_correction_whose_reply_was_lost_reaches_the_cell(-60).await;
}

/// TWO NODES: another node (OTHER_NODE, its own GovState and money writer) committed 100 widgets;
/// this node has no cell of the window when it corrects them by `widgets`. The cell admission
/// makes later reaches the correction by the next cold read (the others' 100 plus this node's own
/// correction), and only once.
async fn a_correction_for_a_window_with_no_cell_reaches_the_cell_made_later(widgets: i64) {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let now = crate::store::now();
    let era = era_now();
    let mut reads = cold_reads(&r, now).await;
    let capture = seam::capture();
    let other = GovState::new_with_core(Arc::clone(&r.store), None, None)
        .await
        .expect("native Store constructs");
    other.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue_on(&other, &r, 100, now, era);
    meter(&r, 100, now, era).await;
    let mut other_writer = writer(&r, OTHER_NODE).await;
    flush(&mut other_writer, tails(&capture)).await;
    let targets = correction_targets(&r.cost, &r.key, "", now);
    for (bucket, window) in &targets {
        assert_eq!(widgets_in_memory(&r.g, bucket, *window), None, "no cell");
    }
    let delta = widgets_by(widgets);
    let outcome =
        r.g.adjust_usage_exact_async(&r.cost, &adjustment(&delta, now, era))
            .await
            .expect("the correction reads");
    assert_eq!(outcome, Ok(()), "applied on the Store's 100");
    let corrected = 100 + i128::from(widgets);
    // The cell is made later, by an admission (it holds none of the others' spend yet).
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    cold_tick(&r, &mut reads, now).await;
    for (bucket, window) in &targets {
        assert_eq!(widgets_stored(&r.store, bucket, *window).await, corrected);
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(corrected),
            "{bucket}: the others' 100 and this node's own correction"
        );
    }
    cold_tick(&r, &mut reads, now).await;
    for (bucket, window) in &targets {
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(corrected),
            "{bucket}: never twice"
        );
    }
    drop(capture);
}

#[tokio::test]
async fn a_debit_for_a_window_with_no_cell_reaches_the_cell_made_later() {
    a_correction_for_a_window_with_no_cell_reaches_the_cell_made_later(60).await;
}

#[tokio::test]
async fn a_refund_for_a_window_with_no_cell_reaches_the_cell_made_later() {
    a_correction_for_a_window_with_no_cell_reaches_the_cell_made_later(-60).await;
}

/// A correction THIS call applied reaches the cell at once (the early copy) and the cold reads
/// after it never count it again: a debit of +60 on 50 in memory (nothing to wait for), and a
/// refund of -60 on 100 committed.
async fn an_applied_correction_reaches_the_cell_once(widgets: i64) {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let now = crate::store::now();
    let era = era_now();
    let mut reads = cold_reads(&r, now).await;
    let capture = seam::capture();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let mut writer = writer(&r, KERNEL_TEST_NODE).await;
    flush(&mut writer, tails(&capture)).await;
    let delta = widgets_by(widgets);
    let outcome =
        r.g.adjust_usage_exact_async(&r.cost, &adjustment(&delta, now, era))
            .await
            .expect("the correction reads");
    assert_eq!(outcome, Ok(()), "applied");
    let corrected = 100 + i128::from(widgets);
    let targets = correction_targets(&r.cost, &r.key, "", now);
    for (bucket, window) in &targets {
        assert_eq!(widgets_stored(&r.store, bucket, *window).await, corrected);
        assert_eq!(
            widgets_in_memory(&r.g, bucket, *window),
            Some(corrected),
            "{bucket}: at once"
        );
    }
    for _ in 0..2 {
        cold_tick(&r, &mut reads, now).await;
        for (bucket, window) in &targets {
            assert_eq!(
                widgets_in_memory(&r.g, bucket, *window),
                Some(corrected),
                "{bucket}: the cold read never counts it twice"
            );
        }
    }
    drop(capture);
}

#[tokio::test]
async fn an_applied_debit_reaches_the_cell_at_once_and_never_twice() {
    an_applied_correction_reaches_the_cell_once(60).await;
}

#[tokio::test]
async fn an_applied_refund_reaches_the_cell_at_once_and_never_twice() {
    an_applied_correction_reaches_the_cell_once(-60).await;
}
