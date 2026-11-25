// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH (SW-CORR): an admin usage correction sees the counts this node still holds in
//! memory (accrued, not yet committed). The port of ledger_correction_cases:268 that DEL3 wrote
//! (money/DEL-2 179f56da3a, `ported_book::a_correction_sees_the_counts_still_in_memory`), brought
//! verbatim with the ported rig's chain (a key in a group pooled under a parent group, each
//! daily). When money/DEL-2 lands beside this branch, keep ONE copy of the test.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::count::Count;
use busbar_contract::records::MeteringDelta;
use busbar_kernel_ledger::cost::RawRateEra;

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
use crate::governance::batch::{seam, MoneyTail};
use crate::governance::state::ledger_adjust::{AdjustRefused, Adjustment, KERNEL_TEST_NODE};
use crate::governance::{metering_bucket, GovState, VirtualKey};
use crate::off_path::governance::correction_candidate::correction_targets;
use crate::off_path::governance::correction_rows::{read_ledger_cell, repair_below_zero};
use crate::persistence::facade::CoreStore;

const LANE: &str = "widget-lane";
const GROUP: &str = "widgets";
const POOL: &str = "widget-pool";
const KEY: &str = "vk_widgets";

fn per_day(amount: u64) -> Vec<LimitCfg> {
    vec![LimitCfg {
        selected: None,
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

/// ledger_correction_cases:268, the REAL cold-path risk the designer names: a correction accepted
/// while the counts it corrects are still IN MEMORY (accrued, not yet in any committed batch;
/// the day's metering is in the Store). The correction must see them: it is applied, never
/// refused for counts it cannot see. Driven through `GovState::adjust_usage_exact_async`, the
/// shipped entry point (the cold path: `correct_usage_cold`). If the cold path reads the Store
/// alone, this test is RED: a finding against the switch, not a fixture fault.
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

/// The era of a unit served now (`entry_era` of its correction).
fn era_now() -> u64 {
    crate::rate_apply::effective_from_at(crate::store::now_ms())
}

/// Account `widgets` whole widgets served now on [`LANE`] to this node's cells (memory only).
fn accrue(r: &Rig, widgets: u64, now: u64, era: u64) {
    r.g.record_counts_served_in_era(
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

/// SW-CORR round 2 (1): a downward correction of counts still in memory reaches THIS node's
/// in-memory cell at once, so admission is judged on the corrected count: 100 of a cap of 100
/// refuses; -60 frees exactly 60 (the next admits, and after 60 more the cap refuses again).
#[tokio::test]
async fn a_correction_of_counts_in_memory_frees_this_nodes_cell_at_once() {
    let r = capped_rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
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
    let delta = widgets_by(-60);
    let outcome =
        r.g.adjust_usage_exact_async(&r.cost, &adjustment(&delta, now, era))
            .await
            .expect("the correction reads");
    assert_eq!(outcome, Ok(()), "the correction is applied");
    r.g.try_admit(&r.cost, &r.key, "", now)
        .expect("the correction freed 60 widgets on this node's cell");
    accrue(&r, 60, now, era);
    assert!(
        r.g.try_admit(&r.cost, &r.key, "", now).is_err(),
        "40 + 60 is the cap again: exactly 60 were freed"
    );
}

/// Another node of the fleet, running its cold tick's below-zero repair.
const OTHER_NODE: u64 = 7;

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

/// Round 2 (2) and (3): 100 widgets in memory, their tails built (THE SWITCH: building on) and not
/// yet committed, a -60 correction: the committed rows alone cannot hold it, so it is not sent;
/// it waits for this node's money writer (the real MoneyWriter, node KERNEL_TEST_NODE) to commit
/// the tails, then applies once: 40 stored on every target. With `repair`, another node's
/// below-zero repair runs while it waits and after it applied, and never erases it.
async fn the_correction_waits_for_the_money_commit(repair: bool) {
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let now = crate::store::now();
    let era = era_now();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let built = tails(&capture);
    assert!(!built.is_empty(), "the counts left in money tails");
    let mut writer = MoneyWriter::open(
        Arc::clone(&r.store),
        KERNEL_TEST_NODE,
        MoneyLatch::new(
            Duration::from_millis(100),
            1_000_000,
            tokio::time::Instant::now(),
        ),
    )
    .await
    .expect("a fresh node opens");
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
        writer.tick(built).await;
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
#[tokio::test]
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
    let now = crate::store::now();
    let era = era_now();
    r.g.try_admit(&r.cost, &r.key, "", now).expect("admitted");
    accrue(&r, 100, now, era);
    meter(&r, 100, now, era).await;
    let delta = widgets_by(-60);
    let outcome =
        r.g.adjust_usage_exact_async(&r.cost, &adjustment(&delta, now, era))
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
}
