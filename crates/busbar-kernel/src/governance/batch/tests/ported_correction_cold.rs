// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED THROUGH THE COLD CORRECTION (designer 1A-switch, freeze bar 8 parity): four tests the
//! deletion script removes whole (D3/D4), each under its SOURCE name, each run end to end on what
//! survives: today's appliers (`try_admit`, `record_counts_served_in_era`, `refund_charge`) with
//! the seam's capture, THE REAL MONEY WRITER ([`Node`]) committing their tails to a real Store,
//! and the operator's correction through `GovState::adjust_usage_exact_async` /
//! `adjust_usage_exact_action_async` (`correct_usage_cold` -> `apply_correction_candidate` over
//! `NodeCorrectionCells::with_memory`). The correcting process is a GovState whose memory holds
//! none of the served counts (they are all committed), so every capacity is judged on the Store.
//! Every money assertion reads the Store through THE ONE READER (`read_ledger_cell`) or the admin
//! adjustment view; every expected amount is a literal.
//!
//! Sources (line = the fn at d999427e45):
//! - governance/tests/ledger_correction_cases.rs :82, :751, :1648;
//! - governance/tests/ledger_correction_fee_split_tests.rs :170.
//!
//! Where a source asserted a deleted MECHANISM (the correction custody branch, its raw branches,
//! `take_correction_positives`, `positive_current`, `RawCell` restore), the port asserts the money
//! property that mechanism protected on the cold path, named in each doc.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::ported_support::*;
use crate::config::groups::GroupCfg;
use crate::cost::CostBasis;
use crate::governance::batch::{seam, MoneyTail};
use crate::governance::state::ledger_adjust::{AdjustRefused, Adjustment};
use crate::governance::{
    cohort_lane, cohort_tag, era_bucket, metering_bucket, BudgetEra, FeeCharge, GovState,
    VirtualKey, ERA_FEE_UNIT,
};
use crate::off_path::governance::correction_candidate::correction_targets;
use crate::off_path::governance::correction_rows::read_ledger_cell;
use crate::persistence::facade::CoreStore;
use busbar_contract::count::Count;
use busbar_contract::records::{LaneTokensDelta, MeteringDelta, UsageDelta, UsageLedger};
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

const INPUT: &str = "input";
const OUTPUT: &str = "output";
const WIDGETS: &str = "widgets";
const MICROS: i128 = 1_000_000;

// ---- the harness: today's appliers, the seam's capture, the real writer, the one reader ----

/// A process's GovState over `store` (nothing in its memory).
async fn gov(store: &Arc<CoreStore>) -> Arc<GovState> {
    Arc::new(
        GovState::new_with_core(Arc::clone(store), None, None)
            .await
            .expect("native Store constructs"),
    )
}

/// A key in no group: its chain is its own bucket, all-time window (the sources' `model(&[])`).
fn lone_key(id: &str) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        generation_hash: format!("h:{id}"),
        name: id.into(),
        enabled: true,
        group: None,
        revision: 1,
        ..Default::default()
    })
}

/// No groups, no rate card (the sources' `model(&[])`).
fn lone_cost() -> Arc<CostBasis> {
    Arc::new(CostBasis::resolve_parts(
        None,
        0,
        &BTreeMap::<String, GroupCfg>::new(),
    ))
}

/// One admission through today's admission at `now`; its grant ends at once (its charge rides
/// the tail its drop builds). The charge it made.
fn admitted(g: &GovState, cost: &CostBasis, key: &VirtualKey, now: u64) -> FeeCharge {
    g.try_admit(cost, key, "", now)
        .expect("admitted")
        .charge()
        .clone()
}

/// `units` (whole) served on [`LANE`] at `now` in `era`, through today's settlement applier.
fn accrue(
    g: &GovState,
    cost: &CostBasis,
    key: &VirtualKey,
    units: &[(&str, u64)],
    now: u64,
    era: RawRateEra,
) {
    let units: BTreeMap<String, Count> = units
        .iter()
        .map(|(class, n)| ((*class).to_owned(), Count::from(*n)))
        .collect();
    g.record_counts_served_in_era(cost, key, "", LANE, None, &units, now, era)
        .expect("accrued");
}

/// The tails the seam built on this thread since the last take.
fn taken(capture: &seam::Capture) -> Vec<MoneyTail> {
    let tails: Vec<MoneyTail> = capture
        .take()
        .into_iter()
        .map(|built| built.tail.expect("the tail was built"))
        .collect();
    assert!(!tails.is_empty(), "the work left in money tails");
    tails
}

/// One admitted unit of `units` served at `now` in `era`, committed by the fresh node `node`.
#[allow(clippy::too_many_arguments)]
async fn served(
    g: &GovState,
    store: &Arc<CoreStore>,
    cost: &CostBasis,
    key: &VirtualKey,
    units: &[(&str, u64)],
    now: u64,
    era: RawRateEra,
    node: u64,
) -> FeeCharge {
    let capture = seam::capture();
    let charge = admitted(g, cost, key, now);
    accrue(g, cost, key, units, now, era);
    let tails = taken(&capture);
    drop(capture);
    let mut writer = Node::fresh(store, node).await;
    assert_eq!(writer.flush(&tails).await.unwrap(), Flushed::Applied);
    charge
}

/// The day's frozen shared metering of `key_id` on [`LANE`]: `units` (whole) priced under
/// `version` at timestamp 0.
async fn metered(store: &CoreStore, key_id: &str, day: u64, version: &str, units: &[(&str, i128)]) {
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: key_id.into(),
            bucket: day,
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: version.into(),
            priced_from_ms: 0,
            usage_units: units
                .iter()
                .map(|(class, n)| ((*class).to_owned(), *n))
                .collect(),
        })
        .await
        .expect("the day's metering");
}

/// What every reader reads of one bucket-window (frozen base + every node's usage and correction
/// rows, one observation): the aggregate row and the dated row. No total reads below zero.
async fn read(store: &CoreStore, bucket: &str, window: u64) -> (UsageLedger, UsageLedger) {
    let reading = read_ledger_cell(store, bucket, window)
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

/// The exact micro-units of `unit` a reader row holds on `lane` (0 when absent).
fn units_on(row: &UsageLedger, lane: &str, unit: &str) -> i128 {
    row.lanes
        .iter()
        .filter(|tokens| tokens.lane == lane)
        .filter_map(|tokens| {
            tokens.usage_units.get(unit).map(|n| {
                Count::from_stored(*n, tokens.scale)
                    .expect("a stored count")
                    .micros()
            })
        })
        .sum()
}

/// A signed whole-unit correction per class.
fn whole(changes: &[(&str, i64)]) -> BTreeMap<String, Count> {
    changes
        .iter()
        .map(|(class, n)| {
            (
                (*class).to_owned(),
                Count::from_micros(i128::from(*n) * MICROS),
            )
        })
        .collect()
}

/// The operator's correction of `delta` on [`LANE`] of `key_id`, priced under `raw`, for the
/// unit that arrived at `arrived` (seconds).
fn correction<'a>(
    key_id: &'a str,
    raw: RawRateEra,
    arrived: u64,
    delta: &'a BTreeMap<String, Count>,
) -> Adjustment<'a, Count> {
    Adjustment {
        key_id,
        set: "",
        lane: LANE,
        entry_era: raw.effective_from,
        entry_id: raw.entry_id,
        rate_card_epoch_ms: arrived * 1_000,
        delta,
        now: crate::store::now(),
    }
}

// ---- governance/tests/ledger_correction_cases.rs ----

/// ledger_correction_cases:82. The key's own bucket (all-time) holds a HISTORICAL undated cover
/// of 7 input under entry `raw` (the frozen shared base, as the source seeded it), yesterday's
/// served 11 input + 1 output and today's served 3 input + 1 output, both committed by the real
/// writer; today's metering also holds the source's 100 input. Interleaved corrections of today
/// (input, output): -3; -2 / -1; +3; -4; +5. A debit drains TODAY's dated share first, then the
/// historical cover; a credit refills today's day; yesterday's cohort (11) is never touched; the
/// step that empties today's day of both classes leaves no row of that day. Per step the plain
/// input is remaining + 11 + today's balance and each cohort holds its literal count. Finally
/// -10 is refused Exceeds reporting the exact capacity 9 (today's 5 + the cover's 4, never
/// yesterday's 11) and the plain input stays 20.
#[tokio::test]
async fn correcting_one_day_drains_its_share_before_using_historical_capacity_by_class() {
    let store = crate::real_store::core().await;
    let g = gov(&store).await;
    let key = lone_key("vk_correction_day_refill");
    store.identity().put_key(&key).await.expect("the key");
    let cost = lone_cost();
    let now = crate::store::now();
    let yesterday = now - 86_400;
    let raw = RawRateEra::entry(0, EntryId([91; 12]));
    assert_eq!(
        correction_targets(&cost, &key, "", now),
        vec![(key.id.clone(), 0)],
        "the correction lands on the key's own all-time bucket"
    );
    let historical = |lane: String| UsageDelta {
        lanes: vec![LaneTokensDelta {
            scale: 0,
            lane,
            usage_units: BTreeMap::from([(INPUT.to_owned(), 7)]),
        }],
        ..Default::default()
    };
    store
        .ledger()
        .add_usage(&key.id, 0, &historical(LANE.to_owned()))
        .await
        .expect("the historical plain cover");
    store
        .ledger()
        .add_usage(
            &era_bucket(&key.id),
            0,
            &historical(cohort_lane(BudgetEra::from(raw), LANE)),
        )
        .await
        .expect("the historical dated cover");
    let mut node = 201;
    for (at, n) in [(yesterday, 11), (now, 3)] {
        served(
            &g,
            &store,
            &cost,
            &key,
            &[(INPUT, n), (OUTPUT, 1)],
            at,
            raw,
            node,
        )
        .await;
        node += 1;
    }
    metered(
        &store,
        &key.id,
        metering_bucket(now),
        &raw.entry_id.expect("an entry").metering_version(),
        &[(INPUT, 100)],
    )
    .await;

    let corrector = gov(&store).await;
    for (delta, output, balance, remaining) in [
        (-3, 0, 0, 7),
        (-2, -1, 0, 5),
        (3, 0, 3, 5),
        (-4, 0, 0, 4),
        (5, 0, 5, 4),
    ] {
        let changes = whole(&[(INPUT, delta), (OUTPUT, output)]);
        assert_eq!(
            corrector
                .adjust_usage_exact_async(&cost, &correction(&key.id, raw, now, &changes))
                .await
                .expect("the correction reads"),
            Ok(()),
            "step {delta}/{output}: applied"
        );
        let (plain, dated) = read(&store, &key.id, 0).await;
        assert_eq!(
            units_on(&plain, LANE, INPUT),
            (remaining + 11 + balance) * MICROS,
            "step {delta}/{output}: the plain input"
        );
        if delta == -2 {
            let name = cohort_lane(BudgetEra::at(raw, now), LANE);
            assert!(
                !dated.lanes.iter().any(|lane| lane.lane == name),
                "today's emptied day leaves no row: {dated:?}"
            );
        }
        for (cohort, expected) in [
            (BudgetEra::from(raw), remaining),
            (BudgetEra::at(raw, yesterday), 11),
            (BudgetEra::at(raw, now), balance),
        ] {
            assert_eq!(
                units_on(&dated, &cohort_lane(cohort, LANE), INPUT),
                expected * MICROS,
                "step {delta}/{output}: {cohort:?}"
            );
        }
    }
    let changes = whole(&[(INPUT, -10)]);
    let refused = corrector
        .adjust_usage_exact_async(&cost, &correction(&key.id, raw, now, &changes))
        .await
        .expect("the correction reads");
    assert!(
        matches!(
            &refused,
            Err(AdjustRefused::Exceeds { count, .. }) if count.micros() == 9 * MICROS
        ),
        "refused at the exact capacity 9: {refused:?}"
    );
    let (plain, _) = read(&store, &key.id, 0).await;
    assert_eq!(units_on(&plain, LANE, INPUT), 20 * MICROS);
}

/// ledger_correction_cases:1648. 100 input served under entry 61 and committed by the real
/// writer; a correction of -0.000001 input (one micro-unit) applies; the key's row reads back at
/// scale 6 holding exactly 100 * 10^6 - 1 micros. After a RESTART (a new Store over the same
/// backend, a new GovState), the admin adjustment view (`usage_adjustments_exact_async`) reads
/// the day's adjustment back as exactly -0.000001, and the row is still 100 * 10^6 - 1.
#[tokio::test]
async fn exact_scale_six_adjustment_survives_store_readback() {
    let (store, faults) = fault_store().await;
    let g = gov(&store).await;
    let key = lone_key("vk_correction_micro");
    store.identity().put_key(&key).await.expect("the key");
    let cost = lone_cost();
    let now = crate::store::now();
    let era = RawRateEra::entry(0, EntryId([61; 12]));
    served(&g, &store, &cost, &key, &[(INPUT, 100)], now, era, 301).await;
    metered(
        &store,
        &key.id,
        metering_bucket(now),
        &era.entry_id.expect("an entry").metering_version(),
        &[(INPUT, 100)],
    )
    .await;
    let delta = BTreeMap::from([(INPUT.to_owned(), Count::parse("-0.000001").unwrap())]);
    let corrector = gov(&store).await;
    assert_eq!(
        corrector
            .adjust_usage_exact_async(&cost, &correction(&key.id, era, now, &delta))
            .await
            .expect("the correction reads"),
        Ok(())
    );
    let exact = 100 * MICROS - 1;
    let (plain, _) = read(&store, &key.id, 0).await;
    let row = plain
        .lanes
        .iter()
        .find(|lane| lane.lane == LANE)
        .expect("the lane's row");
    assert_eq!(row.scale, 6);
    assert_eq!(row.usage_units[INPUT], exact);
    drop((g, corrector, store));

    let store = restart(&faults).await;
    let restarted = gov(&store).await;
    let adjustments = restarted
        .usage_adjustments_exact_async(metering_bucket(now))
        .await
        .expect("the adjustment view reads");
    assert_eq!(adjustments.len(), 1, "{adjustments:?}");
    assert_eq!(
        adjustments[0].delta[INPUT],
        Count::parse("-0.000001").unwrap()
    );
    let (plain, _) = read(&store, &key.id, 0).await;
    assert_eq!(units_on(&plain, LANE, INPUT), exact);
}

/// ledger_correction_cases:751, in both branches (the same window; the concurrent work in the
/// NEXT window of every daily bucket). Two rate-card entries with the SAME timestamp (0): the
/// first unit (one request, its fee, 100 widgets of entry `old`) is committed by the real writer.
/// Beside it, still in this node's memory, the concurrent work: one more admission, the first
/// unit's fee REFUNDED, 7 widgets of entry `new`. The operator's correction of `old` from 100 to
/// 40 applies (another process, judging the Store), and only then the concurrent work commits.
/// Every bucket of the chain keeps all of it: the old entry's widgets 40, the new entry's 7,
/// every request counted, the refunded fee gone and the new one kept, never netted across
/// entries or windows.
///
/// CHANGED MECHANISM: the source took a pending correction branch's positives
/// (`take_correction_positives`, its two raw branches, deleted at D4) and kept the old refund
/// dependent on the unknown correction. The cold correction is one candidate on its own rows,
/// decided before the concurrent work commits; what is kept is the money: the positives and the
/// same-timestamp fee refund survive the correction, in both branches. The admission's fee is
/// dated by the admission's own era (today's appliers), not by the units' entries.
#[tokio::test]
async fn correction_common_positives_keep_same_timestamp_fee_refunds_in_both_raw_branches() {
    let old = RawRateEra::entry(0, EntryId([1; 12]));
    let new = RawRateEra::entry(0, EntryId([2; 12]));
    for roll in [false, true] {
        let later = if roll { NOW + 86_400 } else { NOW };
        let r = rig().await;
        r.store.identity().put_key(&r.key).await.expect("the key");
        let capture = seam::capture();
        let first = admitted(&r.g, &r.cost, &r.key, NOW);
        accrue(&r.g, &r.cost, &r.key, &[(WIDGETS, 100)], NOW, old);
        let mut node = Node::fresh(&r.store, 401).await;
        assert_eq!(
            node.flush(&taken(&capture)).await.unwrap(),
            Flushed::Applied,
            "roll {roll}: the first unit"
        );

        // The concurrent work, in this node's memory only.
        let second = admitted(&r.g, &r.cost, &r.key, later);
        r.g.refund_charge(&first);
        accrue(&r.g, &r.cost, &r.key, &[(WIDGETS, 7)], later, new);
        let concurrent = taken(&capture);
        drop(capture);

        let delta = whole(&[(WIDGETS, -60)]);
        let corrector = gov(&r.store).await;
        assert_eq!(
            corrector
                .adjust_usage_exact_action_async(
                    &r.cost,
                    &correction(KEY, old, NOW, &delta),
                    Some("del-port-751"),
                )
                .await
                .expect("the correction reads"),
            Ok(()),
            "roll {roll}: the old entry corrected from 100 to 40"
        );
        assert_eq!(
            node.flush(&concurrent).await.unwrap(),
            Flushed::Applied,
            "roll {roll}: the concurrent work"
        );

        assert_ne!(first.era, BudgetEra::from(0), "a dated admission");
        let (fee_first, fee_second) = (cohort_tag(first.era), cohort_tag(second.era));
        let (old_lane, new_lane) = (
            cohort_lane(BudgetEra::at(old, NOW), LANE),
            cohort_lane(BudgetEra::at(new, later), LANE),
        );
        let windows: BTreeMap<String, u64> = buckets_of(&second).into_iter().collect();
        let buckets: BTreeSet<(String, u64)> = buckets_of(&first);
        assert_eq!(buckets.len(), 3, "the key's, the group's and the pool's");
        let mut rolled = 0;
        for (bucket, at) in &buckets {
            let next = windows[bucket];
            let (plain, dated) = read(&r.store, bucket, *at).await;
            if next == *at {
                assert_eq!(
                    (plain.requests, plain.billable_requests),
                    (2, 1),
                    "roll {roll}: {bucket}: both requests, one fee left"
                );
                assert_eq!(
                    (
                        units_on(&plain, LANE, WIDGETS),
                        units_on(&dated, &old_lane, WIDGETS),
                        units_on(&dated, &new_lane, WIDGETS),
                    ),
                    (47 * MICROS, 40 * MICROS, 7 * MICROS),
                    "roll {roll}: {bucket}: each entry its own widgets"
                );
                let fees = if fee_first == fee_second {
                    vec![(fee_first.clone(), MICROS)]
                } else {
                    vec![(fee_first.clone(), 0), (fee_second.clone(), MICROS)]
                };
                for (tag, expected) in fees {
                    assert_eq!(
                        units_on(&dated, &tag, ERA_FEE_UNIT),
                        expected,
                        "roll {roll}: {bucket}: fee {tag}"
                    );
                }
            } else {
                rolled += 1;
                assert_eq!(
                    (plain.requests, plain.billable_requests),
                    (1, 0),
                    "roll {roll}: {bucket}: the old window keeps its request, its fee refunded"
                );
                assert_eq!(
                    (
                        units_on(&plain, LANE, WIDGETS),
                        units_on(&dated, &old_lane, WIDGETS),
                        units_on(&dated, &fee_first, ERA_FEE_UNIT),
                    ),
                    (40 * MICROS, 40 * MICROS, 0),
                    "roll {roll}: {bucket}: the old window: the corrected widgets, no fee"
                );
                let (plain, dated) = read(&r.store, bucket, next).await;
                assert_eq!(
                    (plain.requests, plain.billable_requests),
                    (1, 1),
                    "roll {roll}: {bucket}: the later window"
                );
                assert_eq!(
                    (
                        units_on(&plain, LANE, WIDGETS),
                        units_on(&dated, &new_lane, WIDGETS),
                        units_on(&dated, &fee_second, ERA_FEE_UNIT),
                    ),
                    (7 * MICROS, 7 * MICROS, MICROS),
                    "roll {roll}: {bucket}: the new entry's widgets and its one fee"
                );
            }
        }
        assert_eq!(
            rolled,
            if roll { 2 } else { 0 },
            "roll {roll}: the daily buckets roll, the key's all-time bucket never"
        );
    }
}

// ---- governance/tests/ledger_correction_fee_split_tests.rs ----

/// ledger_correction_fee_split_tests:170. Day a (yesterday) serves three units (3 widgets, 3
/// fees), day b (today) one (1 widget, 1 fee), committed by the real writer (the source's
/// `before`). The operator corrects day a down by 1 and day b up by 3 (the source's `accepted`:
/// a 2, b 4). On the key's own bucket, where both days share one row, each correction moves only
/// its own day's widgets; no correction moves a fee (a keeps 3, b 1, 4 in all); each day's daily
/// buckets move with it. A debit of 5 on day b is refused Exceeds at exactly b's 4: day a's 2 are
/// never borrowed, and nothing moves.
///
/// CHANGED MECHANISM: the source moved a pending correction's custody (`positive_current`
/// transferring day a 2 and day b 1 of model and fee debt, and the `RawCell` capture/restore of
/// both branches: deleted at D4). The cold correction keeps no custody; what is kept is the money
/// property that custody protected: model and fee counts move only within the same day.
#[tokio::test]
async fn correction_custody_transfers_model_and_fee_debt_only_within_the_same_day() {
    let raw = RawRateEra::legacy(0);
    let (day_a, day_b) = (NOW - 86_400, NOW);
    let (a, b) = (BudgetEra::at(raw, day_a), BudgetEra::at(raw, day_b));
    let r = rig().await;
    r.store.identity().put_key(&r.key).await.expect("the key");
    let capture = seam::capture();
    let mut charges_a = Vec::new();
    for _ in 0..3 {
        charges_a.push(admitted(&r.g, &r.cost, &r.key, day_a));
    }
    accrue(&r.g, &r.cost, &r.key, &[(WIDGETS, 3)], day_a, raw);
    let charge_b = admitted(&r.g, &r.cost, &r.key, day_b);
    accrue(&r.g, &r.cost, &r.key, &[(WIDGETS, 1)], day_b, raw);
    let mut node = Node::fresh(&r.store, 501).await;
    assert_eq!(
        node.flush(&taken(&capture)).await.unwrap(),
        Flushed::Applied
    );
    drop(capture);
    let (fee_a, fee_b) = (cohort_tag(charges_a[0].era), cohort_tag(charge_b.era));
    assert_ne!(fee_a, fee_b, "two days are two fee cohorts");
    let own = |charge: &FeeCharge| -> (Vec<(String, u64)>, u64) {
        let cells = buckets_of(charge);
        let key = cells
            .iter()
            .find(|(bucket, _)| bucket == KEY)
            .expect("the key's own bucket")
            .1;
        let daily = cells
            .into_iter()
            .filter(|(bucket, _)| bucket != KEY)
            .collect();
        (daily, key)
    };
    let (daily_a, key_window) = own(&charges_a[0]);
    let (daily_b, key_window_b) = own(&charge_b);
    assert_eq!(key_window, key_window_b, "the key's bucket holds both days");
    assert_eq!(daily_a.len(), 2, "the group's and the pool's daily buckets");

    let corrector = gov(&r.store).await;
    let down = whole(&[(WIDGETS, -1)]);
    assert_eq!(
        corrector
            .adjust_usage_exact_async(&r.cost, &correction(KEY, raw, day_a, &down))
            .await
            .expect("the correction reads"),
        Ok(()),
        "day a corrected down by 1"
    );
    let (plain, dated) = read(&r.store, KEY, key_window).await;
    assert_eq!(
        (
            units_on(&dated, &cohort_lane(a, LANE), WIDGETS),
            units_on(&dated, &cohort_lane(b, LANE), WIDGETS),
            units_on(&plain, LANE, WIDGETS),
        ),
        (2 * MICROS, MICROS, 3 * MICROS),
        "the debit moves day a's widgets only"
    );

    let up = whole(&[(WIDGETS, 3)]);
    assert_eq!(
        corrector
            .adjust_usage_exact_async(&r.cost, &correction(KEY, raw, day_b, &up))
            .await
            .expect("the correction reads"),
        Ok(()),
        "day b corrected up by 3"
    );
    let check = |plain: &UsageLedger, dated: &UsageLedger, what: &str| {
        assert_eq!(
            (
                units_on(dated, &cohort_lane(a, LANE), WIDGETS),
                units_on(dated, &cohort_lane(b, LANE), WIDGETS),
                units_on(plain, LANE, WIDGETS),
            ),
            (2 * MICROS, 4 * MICROS, 6 * MICROS),
            "{what}: each day keeps its own widgets: a 2, b 4"
        );
        assert_eq!(
            (
                units_on(dated, &fee_a, ERA_FEE_UNIT),
                units_on(dated, &fee_b, ERA_FEE_UNIT),
                plain.billable_requests,
                plain.requests,
            ),
            (3 * MICROS, MICROS, 4, 4),
            "{what}: no correction moves a fee across days (or at all): a 3, b 1"
        );
    };
    let (plain, dated) = read(&r.store, KEY, key_window).await;
    check(&plain, &dated, "after both corrections");
    for (daily, cohort, fee, widgets, fees) in [
        (&daily_a, a, &fee_a, 2 * MICROS, 3),
        (&daily_b, b, &fee_b, 4 * MICROS, 1),
    ] {
        for (bucket, window) in daily {
            let (plain, dated) = read(&r.store, bucket, *window).await;
            assert_eq!(
                (
                    units_on(&dated, &cohort_lane(cohort, LANE), WIDGETS),
                    units_on(&plain, LANE, WIDGETS),
                    units_on(&dated, fee, ERA_FEE_UNIT),
                    plain.billable_requests,
                ),
                (widgets, widgets, fees * MICROS, fees as u64),
                "{bucket}: its own day only"
            );
        }
    }

    // The day's metering is not what binds the debit below: the bucket is.
    metered(&r.store, KEY, metering_bucket(day_b), "", &[(WIDGETS, 100)]).await;
    let over = whole(&[(WIDGETS, -5)]);
    let refused = corrector
        .adjust_usage_exact_async(&r.cost, &correction(KEY, raw, day_b, &over))
        .await
        .expect("the correction reads");
    assert!(
        matches!(
            &refused,
            Err(AdjustRefused::Exceeds { bucket, count, .. })
                if count.micros() == 4 * MICROS && !bucket.starts_with("metering@")
        ),
        "refused at day b's own 4, never borrowing day a's: {refused:?}"
    );
    let (plain, dated) = read(&r.store, KEY, key_window).await;
    check(&plain, &dated, "after the refusal");
}
