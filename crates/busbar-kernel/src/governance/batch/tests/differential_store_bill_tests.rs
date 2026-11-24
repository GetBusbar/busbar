// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DIFFERENTIAL BILL THROUGH A REAL STORE (designer 1A, 24 Nov 14:50, point 6; THE SWITCH piece
//! P-DIFF). The same traffic runs through the OLD path and through the COLD path, each against its
//! own real Store (the in-tree memory backend, the contract busbar-store-memory serves, admitted
//! through the native startup exactly as root and kernel tests admit it), and each Store is read
//! back through THE ONE READER (`hydrate::bucket_totals` per bucket-window, `hydrate::metering_totals`
//! per UTC day: frozen shared base + every node's usage rows + every correction row). The two bills
//! must be equal per cell (bucket, window, plain or dated row, lane, counter) and per metering row
//! (identity, counter).
//!
//! THE TRAFFIC (made-up units: widgets, gadgets), at one instant:
//! - process 1: unit 1 delivered (settled, its request metered); unit 2 refused before it was
//!   served (fee refunded, request released); unit 3 served then answered non-2xx (settled, fee
//!   refunded); unit 4 a SESSION (admitted at its open, its end bill settled at its end inside its
//!   unit end; session publishing is off, so no running report is published); unit 5 counts served
//!   in another DATED rate era (an exact rate entry, so a dated cohort beside the admission's);
//! - the process's money is persisted (old: the budget and metering flushes; cold: every tail the
//!   seam built, committed by MW's `MoneyWriter` as node 1's own rows);
//! - a CORRECTION (+2 widgets in the dated era; C1's one candidate over C2's correction rows, the
//!   corrector being node 1);
//! - a RESTART: the process dies, a new one takes the writer over (a FRESH node, 2), hydrates (old:
//!   `hydrate_budgets_async`; cold: `hydrate_node_budgets`) and delivers units until the group's
//!   requests limit REFUSES one; then its money is persisted as before.
//!
//! The PINNED bill (`assert_pinned`) is the bill both paths must produce, derived by hand from the
//! traffic. It carries the old path's verdict across THE SWITCH: before the flip the old-path test
//! proves old == cold == pinned; after the flip the old writer is gone (the shared-cell flushes
//! are no-ops, one-way) and the cold-path test still proves cold == pinned.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::count::Count;
use busbar_contract::persistence::PersistenceBackend;
use busbar_contract::records::{OpId, UsageLedger};
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};
use tokio::time::Instant;

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId, TickEnd};
use crate::governance::batch::{bucket_totals, metering_totals, seam, Built, MoneyTail};
use crate::governance::state::ledger_adjust::Adjustment;
use crate::governance::{
    cohort_lane, metering_bucket, AdmitGrant, BudgetEra, GovState, VirtualKey,
};
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, correction_targets, CorrectionOutcome,
};
use crate::off_path::governance::correction_cells::NodeCorrectionCells;
use crate::persistence::facade::CoreStore;

const NOW: u64 = 1_700_000_000;
const LANE: &str = "widget-lane";
const PROVIDER: &str = "widget-works";
const GROUP: &str = "widgets";
const KEY: &str = "vk_widgets_diff";
const WIDGETS: &str = "widgets";
const GADGETS: &str = "gadgets";
/// The group's requests limit per day.
const LIMIT: u64 = 6;
/// Requests process 1 leaves on the group's window (units 1, 3 and 4; unit 2 was released).
const FIRST_REQUESTS: u64 = 3;
/// The session's unit id (its unit end).
const SESSION_UNIT: u64 = 4;
/// Process 1's node (its money writer and the corrector), and the restarted process's.
const FIRST_NODE: u64 = 1;
const SECOND_NODE: u64 = 2;
/// The dated rate era of unit 5 and of the correction: an exact rate entry in force from one
/// second before the corrected arrival, so no other era of the day is in force after it.
const DATED_FROM_MS: u64 = NOW * 1_000 - 1_000;

fn dated_era() -> RawRateEra {
    RawRateEra::entry(DATED_FROM_MS, EntryId([7; 12]))
}

fn cost() -> CostBasis {
    let limits = vec![LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Requests,
        amount: LIMIT,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }];
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits,
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(None, 0, &groups)
}

fn key() -> VirtualKey {
    VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    }
}

fn count(n: &str) -> Count {
    Count::parse(n).expect("an exact count")
}

fn micros(n: &str) -> i128 {
    count(n).micros()
}

fn units(pairs: &[(&str, &str)]) -> BTreeMap<String, Count> {
    pairs
        .iter()
        .map(|(unit, n)| ((*unit).to_owned(), count(n)))
        .collect()
}

/// A delivered unit, as the plane driver ends a 2xx: its counts settled on its grant, its request
/// metered on the lane in its admission's era.
fn deliver(
    gov: &GovState,
    cost: &CostBasis,
    key: &VirtualKey,
    grant: &AdmitGrant,
    counts: &BTreeMap<String, Count>,
) {
    gov.record_counts_settled(cost, key, grant, "", LANE, Some(PROVIDER), counts, NOW)
        .expect("settled");
    gov.record_lane_counts_in_era(
        key,
        LANE,
        Some(PROVIDER),
        counts,
        NOW,
        grant.charge().raw_era(),
    )
    .expect("metered");
}

/// What process 1's admissions charged: every (bucket, window), the group's, and the era.
struct Charged {
    buckets: BTreeSet<(String, u64)>,
    group: (String, u64),
    era: RawRateEra,
}

/// Process 1's traffic (module doc): units 1 to 5.
fn first_process(gov: &GovState, cost: &CostBasis, key: &VirtualKey) -> Charged {
    // Unit 1: delivered.
    let one = gov.try_admit(cost, key, "", NOW).expect("unit 1 admits");
    let charge = one.charge().clone();
    deliver(gov, cost, key, &one, &units(&[(WIDGETS, "1.5")]));
    drop(one);

    // Unit 2: refused before it was served: the fee comes back and the request is released.
    let two = gov.try_admit(cost, key, "", NOW).expect("unit 2 admits");
    gov.refund_charge(two.charge());
    gov.release_request(two.charge());
    drop(two);

    // Unit 3: served, then answered non-2xx: its counts stay, its fee comes back.
    let three = gov.try_admit(cost, key, "", NOW).expect("unit 3 admits");
    gov.record_counts_settled(
        cost,
        key,
        &three,
        "",
        LANE,
        Some(PROVIDER),
        &units(&[(WIDGETS, "0.5")]),
        NOW,
    )
    .expect("settled");
    gov.refund_charge(three.charge());
    drop(three);

    // Unit 4: a session. Admitted at its open; its end bill is settled at its end, inside the
    // unit's end (its tail rides that end on the cold path).
    let four = gov
        .try_admit(cost, key, "", NOW)
        .expect("the session admits");
    {
        let _end = seam::unit_end(SESSION_UNIT);
        deliver(gov, cost, key, &four, &units(&[(GADGETS, "3")]));
    }
    drop(four);

    // Unit 5: counts served in another dated rate era.
    gov.record_counts_served_in_era(
        cost,
        key,
        "",
        LANE,
        Some(PROVIDER),
        &units(&[(WIDGETS, "0.25")]),
        NOW,
        dated_era(),
    )
    .expect("served in the dated era");

    let buckets: BTreeSet<(String, u64)> = charge
        .cells
        .iter()
        .map(|(bucket, window)| (bucket.as_str().to_owned(), *window))
        .collect();
    let group = buckets
        .iter()
        .find(|(bucket, _)| bucket.starts_with("group:"))
        .cloned()
        .expect("the group's bucket was charged");
    Charged {
        buckets,
        group,
        era: charge.raw_era(),
    }
}

/// The restarted process's traffic: delivered units until the group's requests limit refuses one.
/// Answers how many were admitted.
fn second_process(gov: &GovState, cost: &CostBasis, key: &VirtualKey) -> u64 {
    let mut admitted = 0u64;
    while let Ok(grant) = gov.try_admit(cost, key, "", NOW) {
        deliver(gov, cost, key, &grant, &units(&[(WIDGETS, "1")]));
        admitted += 1;
        assert!(admitted <= LIMIT, "the requests limit never refused");
    }
    admitted
}

/// The key the correction and both hydrates read from the Store.
async fn admin(store: &CoreStore, key: &VirtualKey) {
    store
        .identity()
        .put_key(key)
        .await
        .expect("the key persists");
}

/// The correction (module doc): +2 widgets in the dated era, on every bucket the key's chain
/// reaches, as C1's one candidate over node 1's correction rows. Answers the buckets it landed on.
async fn correct(
    store: &Arc<CoreStore>,
    cost: &CostBasis,
    key: &VirtualKey,
) -> BTreeSet<(String, u64)> {
    let delta = units(&[(WIDGETS, "2")]);
    let era = dated_era();
    let adjustment = Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: era.effective_from,
        entry_id: era.entry_id,
        rate_card_epoch_ms: NOW * 1_000,
        delta: &delta,
        now: NOW,
    };
    let targets = correction_targets(cost, key, "", NOW);
    let cells = NodeCorrectionCells::new(Arc::clone(store), FIRST_NODE);
    let outcome = apply_correction_candidate(
        &cells,
        OpId::from_parts(61, 1),
        &adjustment,
        &targets,
        None,
        crate::store::now_ms(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "the correction applies: {outcome:?}"
    );
    targets.into_iter().collect()
}

/// A process restart: the dead process's Store handle is fenced and a new one takes the writer.
async fn restart(backend: &Arc<dyn PersistenceBackend>, dead: &Arc<CoreStore>) -> Arc<CoreStore> {
    let live = crate::real_store::started_over(Arc::clone(backend)).await;
    crate::writer_takeover::take_over(&live, dead.authority().expect("the dead writer"))
        .await
        .expect("the restarted process takes the writer over");
    live
}

async fn gov_over(store: &Arc<CoreStore>) -> GovState {
    GovState::new_with_core(Arc::clone(store), None, None)
        .await
        .expect("native Store constructs")
}

/// The cold path's persistence of one process: every tail the seam built, committed by MW's money
/// writer as `node`'s own rows in one tick.
async fn commit(store: &Arc<CoreStore>, node: u64, built: Vec<Built>) {
    let latch = MoneyLatch::new(Duration::from_millis(100), 1 << 20, Instant::now());
    let mut writer = MoneyWriter::open(Arc::clone(store), node, latch)
        .await
        .expect("a fresh node opens its money writer");
    let tails: Vec<(TailId, MoneyTail)> = built
        .into_iter()
        .enumerate()
        .map(|(at, built)| {
            (
                TailId(u64::try_from(at).expect("few tails")),
                built.tail.expect("every tail builds"),
            )
        })
        .collect();
    assert!(!tails.is_empty(), "the process built money tails");
    let outcome = writer.tick(tails).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(outcome.refused.is_empty(), "no tail refused: {outcome:?}");
}

/// (bucket, window, "plain" | "dated", lane, counter): requests and the fee base are whole counts
/// on lane ""; a unit's count is exact micro-units. Zeros are left out.
type CellAt = (String, u64, &'static str, String, String);
/// (key, lane, provider, priced from, group at use, pricing version, counter). Zeros left out.
type MeterAt = (String, String, String, u64, String, String, String);

/// One Store's bill as THE ONE READER reads it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Bill {
    cells: BTreeMap<CellAt, i128>,
    meters: BTreeMap<MeterAt, i128>,
}

fn exact(raw: i128, scale: u32) -> i128 {
    Count::from_stored(raw, scale)
        .expect("a stored count decodes")
        .micros()
}

impl Bill {
    fn row(&mut self, bucket: &str, window: u64, row: &'static str, ledger: &UsageLedger) {
        let mut put = |lane: &str, counter: &str, n: i128| {
            if n != 0 {
                *self
                    .cells
                    .entry((
                        bucket.to_owned(),
                        window,
                        row,
                        lane.to_owned(),
                        counter.to_owned(),
                    ))
                    .or_default() += n;
            }
        };
        put("", "requests", i128::from(ledger.requests));
        put(
            "",
            "billable_requests",
            i128::from(ledger.billable_requests),
        );
        for lane in &ledger.lanes {
            for (unit, raw) in &lane.usage_units {
                put(&lane.lane, unit, exact(*raw, lane.scale));
            }
        }
    }

    fn cell(&self, at: &(String, u64), row: &'static str, lane: &str, counter: &str) -> i128 {
        self.cells
            .get(&(at.0.clone(), at.1, row, lane.to_owned(), counter.to_owned()))
            .copied()
            .unwrap_or(0)
    }

    fn meter(&self, era: RawRateEra, counter: &str) -> i128 {
        self.meters
            .get(&(
                KEY.to_owned(),
                LANE.to_owned(),
                PROVIDER.to_owned(),
                era.effective_from,
                GROUP.to_owned(),
                era.entry_id
                    .map(|id| id.metering_version())
                    .unwrap_or_default(),
                counter.to_owned(),
            ))
            .copied()
            .unwrap_or(0)
    }
}

/// Read `store` back through the one reader: every bucket-window the traffic charged or corrected,
/// and the day's metering.
async fn bill(store: &Arc<CoreStore>, buckets: &BTreeSet<(String, u64)>) -> Bill {
    let mut bill = Bill::default();
    for (bucket, window) in buckets {
        let totals = bucket_totals(store, bucket, *window)
            .await
            .expect("the bucket-window reads");
        assert!(
            totals.deficits.is_empty(),
            "{bucket}@{window} reads no total below zero: {:?}",
            totals.deficits
        );
        bill.row(bucket, *window, "plain", &totals.plain);
        bill.row(bucket, *window, "dated", &totals.dated);
    }
    let rows = metering_totals(store, metering_bucket(NOW))
        .await
        .expect("the day's metering reads");
    for row in rows {
        assert!(
            row.pricing.is_none(),
            "no selected money is metered (decision a): {row:?}"
        );
        let mut put = |counter: &str, n: i128| {
            if n != 0 {
                *bill
                    .meters
                    .entry((
                        row.key_id.clone(),
                        row.lane.clone(),
                        row.provider.clone(),
                        row.priced_from_ms,
                        row.key_group_at_use.clone(),
                        row.pricing_version.clone(),
                        counter.to_owned(),
                    ))
                    .or_default() += n;
            }
        };
        put("requests", i128::from(row.requests));
        put("billable_requests", i128::from(row.billable_requests));
        for (unit, raw) in &row.usage_units {
            put(unit, exact(*raw, row.scale));
        }
    }
    bill
}

/// One path's run of the traffic.
struct Run {
    bill: Bill,
    /// Units the restarted process admitted before the limit refused one.
    admitted: u64,
    group: (String, u64),
    era: RawRateEra,
    buckets: BTreeSet<(String, u64)>,
}

/// THE OLD PATH (before THE SWITCH only): the shared budget cells and metering rows written by the
/// budget and metering flushes, the restart hydrated by `hydrate_budgets_async`. No capture is
/// open: the seam builds nothing.
async fn old_run(cost: &CostBasis, key: &VirtualKey) -> Run {
    let backend = crate::real_store::native_backend().await;
    let first = crate::real_store::started_over(Arc::clone(&backend)).await;
    admin(&first, key).await;
    let gov = gov_over(&first).await;
    let charged = first_process(&gov, cost, key);
    gov.flush_budgets().await;
    gov.flush_metering().await;
    drop(gov);
    let mut buckets = charged.buckets.clone();
    buckets.extend(correct(&first, cost, key).await);
    let second = restart(&backend, &first).await;
    let gov = gov_over(&second).await;
    gov.hydrate_budgets_async(cost, NOW)
        .await
        .expect("the restarted process hydrates");
    let admitted = second_process(&gov, cost, key);
    gov.flush_budgets().await;
    gov.flush_metering().await;
    drop(gov);
    Run {
        bill: bill(&second, &buckets).await,
        admitted,
        group: charged.group,
        era: charged.era,
        buckets,
    }
}

/// THE COLD PATH: every applier's tail (the seam's capture, the kernel test's stand-in for the
/// node's tail sink) committed by MW's money writer as the process's own node rows; the restart is
/// a fresh node hydrated by `hydrate_node_budgets`. The shared-cell flushes are never called.
async fn cold_run(cost: &CostBasis, key: &VirtualKey) -> Run {
    let cold = seam::capture();
    let backend = crate::real_store::native_backend().await;
    let first = crate::real_store::started_over(Arc::clone(&backend)).await;
    admin(&first, key).await;
    let gov = gov_over(&first).await;
    let charged = first_process(&gov, cost, key);
    commit(&first, FIRST_NODE, cold.take()).await;
    drop(gov);
    let mut buckets = charged.buckets.clone();
    buckets.extend(correct(&first, cost, key).await);
    let second = restart(&backend, &first).await;
    let gov = gov_over(&second).await;
    gov.hydrate_node_budgets(cost, SECOND_NODE, NOW)
        .await
        .expect("the restarted process hydrates as a fresh node");
    let admitted = second_process(&gov, cost, key);
    commit(&second, SECOND_NODE, cold.take()).await;
    drop(gov);
    drop(cold);
    Run {
        bill: bill(&second, &buckets).await,
        admitted,
        group: charged.group,
        era: charged.era,
        buckets,
    }
}

/// THE PINNED BILL, derived by hand from the traffic (module doc), on the group's bucket-window and
/// the day's metering.
fn assert_pinned(run: &Run) {
    let bill = &run.bill;
    let group = &run.group;
    assert_eq!(
        run.admitted,
        LIMIT - FIRST_REQUESTS,
        "after the restart the limit admits only what process 1 left of it, then refuses"
    );
    // Requests: units 1, 3, 4, then the restarted process's three (unit 2 released).
    assert_eq!(bill.cell(group, "plain", "", "requests"), i128::from(LIMIT));
    // The fee base: units 1 and 4, then three (units 2 and 3 refunded).
    assert_eq!(bill.cell(group, "plain", "", "billable_requests"), 5);
    // Widgets on the lane, every era: 1.5 + 0.5 + 0.25 (dated) + 2 (correction) + 3 x 1.
    assert_eq!(
        bill.cell(group, "plain", LANE, WIDGETS),
        micros("7.25"),
        "{bill:?}"
    );
    assert_eq!(bill.cell(group, "plain", LANE, GADGETS), micros("3"));
    // The admission era's dated cohort: 1.5 + 0.5 + 3 widgets, 3 gadgets.
    let admitted_cohort = cohort_lane(BudgetEra::at(run.era, NOW), LANE);
    assert_eq!(
        bill.cell(group, "dated", &admitted_cohort, WIDGETS),
        micros("5"),
        "{bill:?}"
    );
    assert_eq!(
        bill.cell(group, "dated", &admitted_cohort, GADGETS),
        micros("3")
    );
    // The other dated era: 0.25 served plus the +2 correction.
    let dated_cohort = cohort_lane(BudgetEra::at(dated_era(), NOW), LANE);
    assert_eq!(
        bill.cell(group, "dated", &dated_cohort, WIDGETS),
        micros("2.25"),
        "{bill:?}"
    );
    // Metering, per identity: the admission era's row (requests of units 1, 4 and the three;
    // every class settled in it) and the dated era's row (unit 5's classes, no request). A
    // correction is never a metering row.
    assert_eq!(bill.meter(run.era, "requests"), 5, "{bill:?}");
    assert_eq!(bill.meter(run.era, WIDGETS), micros("5"));
    assert_eq!(bill.meter(run.era, GADGETS), micros("3"));
    assert_eq!(bill.meter(dated_era(), "requests"), 0);
    assert_eq!(bill.meter(dated_era(), WIDGETS), micros("0.25"));
    let identities: BTreeSet<_> = bill
        .meters
        .keys()
        .map(|(key, lane, provider, from, group, version, _)| {
            (key, lane, provider, from, group, version)
        })
        .collect();
    assert_eq!(
        identities.len(),
        2,
        "two metering rows, one per era: {bill:?}"
    );
}

/// THE CONDITION OF THE SWITCH (designer 1A point 6), BEFORE THE FLIP: the old pipeline and the
/// cold path bill the same, per cell and per metering row, each through a real Store and read back
/// through the one reader; and both bill the pinned bill. Needs both paths: it runs only while the
/// old shared-cell writer exists (the flip makes `flush_budgets` / `flush_metering` no-ops, one-way,
/// and removes this test with `old_run`; the cold-path test below carries the pinned bill across).
#[tokio::test]
async fn differential_the_old_flush_and_the_cold_path_bill_the_same_through_a_real_store() {
    let (cost, key) = (cost(), key());
    let old = old_run(&cost, &key).await;
    let cold = cold_run(&cost, &key).await;
    assert_eq!(cold.group, old.group, "the same group bucket-window");
    assert_eq!(cold.era, old.era, "the same admission era");
    assert_eq!(cold.buckets, old.buckets, "the same bucket-windows billed");
    assert_eq!(
        cold.admitted, old.admitted,
        "the limit refuses at the same admission on both paths"
    );
    let cells: BTreeSet<&CellAt> = old
        .bill
        .cells
        .keys()
        .chain(cold.bill.cells.keys())
        .collect();
    let cell_diff: Vec<_> = cells
        .into_iter()
        .filter_map(|at| {
            let (o, c) = (
                old.bill.cells.get(at).copied().unwrap_or(0),
                cold.bill.cells.get(at).copied().unwrap_or(0),
            );
            (o != c).then(|| (at.clone(), o, c))
        })
        .collect();
    assert!(
        cell_diff.is_empty(),
        "cells the two paths bill differently (cell, old, cold): {cell_diff:?}"
    );
    let meters: BTreeSet<&MeterAt> = old
        .bill
        .meters
        .keys()
        .chain(cold.bill.meters.keys())
        .collect();
    let meter_diff: Vec<_> = meters
        .into_iter()
        .filter_map(|at| {
            let (o, c) = (
                old.bill.meters.get(at).copied().unwrap_or(0),
                cold.bill.meters.get(at).copied().unwrap_or(0),
            );
            (o != c).then(|| (at.clone(), o, c))
        })
        .collect();
    assert!(
        meter_diff.is_empty(),
        "metering rows the two paths bill differently (row, old, cold): {meter_diff:?}"
    );
    assert_eq!(cold.bill, old.bill);
    assert_pinned(&old);
}

/// THE SAME CONDITION, BEFORE AND AFTER THE FLIP: the cold path, through a real Store and the one
/// reader, bills the pinned bill the old pipeline was proven to bill (the test above). Rerun as the
/// last red-to-green of the flip.
#[tokio::test]
async fn differential_the_cold_path_bills_the_pinned_bill_through_a_real_store() {
    let run = cold_run(&cost(), &key()).await;
    assert_pinned(&run);
}
