// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SW-SEG (designer 1A-SWITCH FREEZE BLOCKER 5): EVERY NEGATIVE DELTA IS KEYED TO THE SPEND IT
//! REVERSES, so the below-zero repair (`correction_rows::repair_below_zero`, wired into the cold
//! tick) can never erase a reversal for good.
//!
//! The repair credits every SEGMENT (bucket, window, lane, counter, era) whose total reads below
//! zero. That is right only when a deficit is a real over-credit. A reversal written on another
//! key than its spend (another window, another era), or committed before its spend, reads below
//! zero on its own key, the repair credits it, and when the spend lands the total is high for good.
//!
//! The producers of a negative delta at this base, each driven through its real applier, its
//! tails committed by the real money writer ONE TICK PER TAIL (so every batch boundary the writer
//! could ever draw is drawn), and another node's repair run after EVERY tick:
//! - a fee refund and a released request into a ROLLED window (`build::refund_parked`,
//!   `build::released` parked): keyed to the window the fee landed on;
//! - a fee refund after the admission ERA changed (a new UTC day inside one window,
//!   `build::refunded`): keyed to the admission's own dated cohort;
//! - an operator correction (C1 over C2's correction rows) of spend made before a window and day
//!   change: keyed to the named day's cohort in the named day's window;
//! - a request a fee owner RELEASED while a child of its admission still lives
//!   (`PlaneMoney::settle_removed`): the release must ride the tail of the charge it reverses.
//!
//! A held session's signed remainder and a run refund have no producer at this base (session
//! publishing is off: the end tails the whole bill once; no run tail): nothing to key yet.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::count::Count;
use busbar_contract::records::{MeteringDelta, OpId, UsageLedger, VirtualKey};
use busbar_contract::UnitKey;
use busbar_kernel_ledger::cost::RawRateEra;
use tokio::time::Instant;

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::build::era_tag;
use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId, TickEnd};
use crate::governance::batch::{
    bucket_totals, seam, Built, CellKey, Deficits, MoneyTail, Segment, TailEvent,
};
use crate::governance::state::ledger_adjust::Adjustment;
use crate::governance::{
    cohort_lane, cohort_tag, metering_bucket, BudgetEra, FeeCharge, GovState, ERA_FEE_UNIT,
};
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, correction_targets, CorrectionOutcome,
};
use crate::off_path::governance::correction_cells::NodeCorrectionCells;
use crate::off_path::governance::correction_rows::repair_below_zero;
use crate::persistence::facade::CoreStore;
use crate::plane_driver::{EndPost, FeeRefund, PlaneMoney, UnitEnd, UnitMoney};

/// 2023-11-14 22:13:20 UTC: the next day (`NOW + DAY`) is in the same month.
const NOW: u64 = 1_700_000_000;
const DAY: u64 = 86_400;
const LANE: &str = "widget-lane";
const GROUP: &str = "widgets";
const KEY: &str = "vk_widgets_seg";
const WIDGETS: &str = "widgets";
/// This process's node: its money writer.
const NODE: u64 = 1;
/// The node an operator correction is written by.
const CORRECTOR: u64 = 2;
/// Another node of the fleet, running its cold tick's below-zero repair.
const REPAIRER: u64 = 7;

/// A group with a requests limit per `window` (large: nothing here is refused), flat fee 5.
fn cost(window: LimitWindow) -> Arc<CostBasis> {
    let limits = vec![LimitCfg {
        of: None,
        metric: LimitMetric::Requests,
        amount: 1_000_000,
        per: Some(window),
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
    Arc::new(CostBasis::resolve_parts(None, 5, &groups))
}

fn key() -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    })
}

async fn gov_over(store: &Arc<CoreStore>) -> Arc<GovState> {
    Arc::new(
        GovState::new_with_core(Arc::clone(store), None, None)
            .await
            .expect("native Store constructs"),
    )
}

/// Every (bucket, window) a charge landed on.
fn cells_of(charge: &FeeCharge) -> Vec<(String, u64)> {
    charge
        .cells
        .iter()
        .map(|(bucket, window)| (bucket.as_str().to_owned(), *window))
        .collect()
}

/// The money writer of [`NODE`], committing ONE TICK PER TAIL, with another node's below-zero
/// repair over `cells` after every tick. Answers every deficit any repair credited.
struct Writer {
    store: Arc<CoreStore>,
    writer: MoneyWriter,
    next: u64,
    repaired: Vec<(String, u64, Deficits)>,
}

impl Writer {
    async fn open(store: &Arc<CoreStore>) -> Self {
        let latch = MoneyLatch::new(Duration::from_millis(100), 1 << 20, Instant::now());
        let writer = MoneyWriter::open(Arc::clone(store), NODE, latch)
            .await
            .expect("a fresh node opens its money writer");
        Self {
            store: Arc::clone(store),
            writer,
            next: 0,
            repaired: Vec::new(),
        }
    }

    /// Commit each built tail in a tick of its own, in the order given, and run the repair over
    /// `cells` after each tick. Something was built: an end that must hand no tail is asserted
    /// empty by its test, never committed here.
    async fn commit_each(&mut self, built: Vec<Built>, cells: &BTreeSet<(String, u64)>) {
        assert!(!built.is_empty(), "the appliers built money tails");
        for one in built {
            let id = TailId(self.next);
            self.next += 1;
            let tail: MoneyTail = one.tail.expect("every tail builds");
            let outcome = self.writer.tick([(id, tail)]).await;
            assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
            assert!(outcome.refused.is_empty(), "no tail refused: {outcome:?}");
            self.repair(cells).await;
        }
    }

    /// Another node's cold-tick repair over every cell.
    async fn repair(&mut self, cells: &BTreeSet<(String, u64)>) {
        for (bucket, window) in cells {
            let repaired = repair_below_zero(&self.store, REPAIRER, bucket, *window)
                .await
                .expect("the repair reads");
            if !repaired.is_empty() {
                self.repaired.push((bucket.clone(), *window, repaired));
            }
        }
    }
}

/// The exact micro-units of `unit` on `lane` of one reader row (0 when absent).
fn micros(ledger: &UsageLedger, lane: &str, unit: &str) -> i128 {
    ledger
        .lanes
        .iter()
        .filter(|row| row.lane == lane)
        .map(|row| {
            Count::from_stored(row.usage_units.get(unit).copied().unwrap_or(0), row.scale)
                .expect("a stored count decodes")
                .micros()
        })
        .sum()
}

/// One bucket-window through THE ONE READER: (requests, billable requests, the dated fee base of
/// each era tag asked, in whole requests). Asserts nothing reads below zero.
async fn read_fees(
    store: &Arc<CoreStore>,
    bucket: &str,
    window: u64,
    tags: &[String],
) -> (i128, i128, Vec<i128>) {
    let totals = bucket_totals(store, bucket, window)
        .await
        .expect("the bucket-window reads");
    assert!(
        totals.deficits.is_empty(),
        "{bucket}@{window} reads no total below zero: {:?}",
        totals.deficits
    );
    let dated = tags
        .iter()
        .map(|tag| micros(&totals.dated, tag, ERA_FEE_UNIT) / 1_000_000)
        .collect();
    (
        i128::from(totals.plain.requests),
        i128::from(totals.plain.billable_requests),
        dated,
    )
}

fn add(map: &mut BTreeMap<(String, u64), i128>, cells: &[(String, u64)], by: i128) {
    for cell in cells {
        *map.entry(cell.clone()).or_default() += by;
    }
}

/// A FEE REFUND AND A RELEASED REQUEST INTO A ROLLED WINDOW: request A admitted on day 14, its
/// charge in its own tail (net at end: the admission ended); request B on day 15 rolls the
/// group's daily cell; then A's fee is refunded and its request released. Both reversals park
/// under A's window (`refund_parked`, `released` parked) in A's dated cohort, never on the cell's
/// current window: no total reads below zero after any batch, the repair credits nothing, and the
/// reader reads exactly B's charge on day 15 and nothing on day 14.
#[tokio::test]
async fn a_refund_and_a_release_into_a_rolled_window_are_keyed_to_the_charged_window() {
    let store = crate::real_store::core().await;
    let gov = gov_over(&store).await;
    let (cost, key) = (cost(LimitWindow::Day), key());
    let capture = seam::capture();

    let a = gov.try_admit(&cost, &key, "", NOW).expect("A admits");
    let charged = a.charge().clone();
    drop(a);
    let b = gov
        .try_admit(&cost, &key, "", NOW + DAY)
        .expect("B admits on the next day");
    let b_charge = b.charge().clone();
    drop(b);
    gov.refund_charge(&charged);
    gov.release_request(&charged);
    let built = capture.take();

    let (a_cells, b_cells) = (cells_of(&charged), cells_of(&b_charge));
    assert!(
        a_cells.iter().any(|cell| !b_cells.contains(cell)),
        "the day window rolled between A and B: {a_cells:?} {b_cells:?}"
    );
    let cells: BTreeSet<(String, u64)> = a_cells.iter().chain(&b_cells).cloned().collect();
    let mut writer = Writer::open(&store).await;
    writer.commit_each(built, &cells).await;

    let mut requests = BTreeMap::new();
    add(&mut requests, &a_cells, 1);
    add(&mut requests, &b_cells, 1);
    add(&mut requests, &a_cells, -1);
    let (a_tag, b_tag) = (cohort_tag(charged.era), cohort_tag(b_charge.era));
    assert_ne!(a_tag, b_tag, "A and B are dated by their own days");
    for (bucket, window) in &cells {
        let in_a = a_cells.contains(&(bucket.clone(), *window));
        let in_b = b_cells.contains(&(bucket.clone(), *window));
        let want = requests[&(bucket.clone(), *window)];
        let (req, billable, dated) =
            read_fees(&store, bucket, *window, &[a_tag.clone(), b_tag.clone()]).await;
        assert_eq!(
            req, want,
            "{bucket}@{window}: requests (A in {in_a}, B in {in_b})"
        );
        assert_eq!(billable, want, "{bucket}@{window}: the fee base");
        assert_eq!(
            dated[0], 0,
            "{bucket}@{window}: A's era refunded on A's own key"
        );
        assert_eq!(
            dated[1],
            i128::from(in_b),
            "{bucket}@{window}: B's era untouched"
        );
    }
    assert!(
        writer.repaired.is_empty(),
        "no reversal read below zero, so the repair credited nothing: {:?}",
        writer.repaired
    );
    drop(capture);
}

/// A FEE REFUND AFTER AN ERA CHANGE: A admitted on day 14, B on day 15, both inside one MONTHLY
/// window (one cell, two dated cohorts); A's fee is refunded in place. The refund leaves A's
/// cohort (`build::refunded`: the dated change is A's era, the undated remainder nothing), never
/// B's and never the undated fee base: B's era reads 1, A's 0, nothing is repaired.
#[tokio::test]
async fn a_refund_after_an_era_change_is_keyed_to_the_admission_s_own_era() {
    let store = crate::real_store::core().await;
    let gov = gov_over(&store).await;
    let (cost, key) = (cost(LimitWindow::Month), key());
    let capture = seam::capture();

    let a = gov.try_admit(&cost, &key, "", NOW).expect("A admits");
    let charged = a.charge().clone();
    drop(a);
    let b = gov
        .try_admit(&cost, &key, "", NOW + DAY)
        .expect("B admits on the next day");
    let b_charge = b.charge().clone();
    drop(b);
    gov.refund_charge(&charged);
    let built = capture.take();

    let (a_cells, b_cells) = (cells_of(&charged), cells_of(&b_charge));
    assert_eq!(a_cells, b_cells, "one monthly window: the same cells");
    let (a_tag, b_tag) = (cohort_tag(charged.era), cohort_tag(b_charge.era));
    assert_ne!(a_tag, b_tag, "the era changed with the day");
    let cells: BTreeSet<(String, u64)> = a_cells.iter().cloned().collect();
    let mut writer = Writer::open(&store).await;
    writer.commit_each(built, &cells).await;

    for (bucket, window) in &cells {
        let (req, billable, dated) =
            read_fees(&store, bucket, *window, &[a_tag.clone(), b_tag.clone()]).await;
        assert_eq!(req, 2, "{bucket}@{window}: both requests stand");
        assert_eq!(billable, 1, "{bucket}@{window}: one fee refunded");
        assert_eq!(
            dated,
            vec![0, 1],
            "{bucket}@{window}: A's era refunded, B's kept"
        );
    }
    assert!(
        writer.repaired.is_empty(),
        "nothing read below zero: {:?}",
        writer.repaired
    );
    drop(capture);
}

fn widgets(n: i64) -> BTreeMap<String, Count> {
    BTreeMap::from([(
        WIDGETS.to_string(),
        Count::from_micros(i128::from(n) * 1_000_000),
    )])
}

/// The day's metering of `n` widgets on [`LANE`], in the Store (the correction checks it).
async fn meter(store: &CoreStore, n: i128, at: u64) {
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: KEY.into(),
            bucket: metering_bucket(at),
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: 0,
            usage_units: BTreeMap::from([(WIDGETS.to_string(), n)]),
        })
        .await
        .expect("the day's metering");
}

/// AN OPERATOR CORRECTION AFTER A WINDOW AND DAY CHANGE: 4 widgets served on day 14 and 4 on day
/// 15 (daily windows: each day its own window and its own dated cohort), committed; then a -3
/// correction naming day 14. It lands on day 14's cohort in day 14's window (C1's dated-day-first
/// debit), never on day 15's: day 14 reads 1, day 15 reads 4, the repair (after the commit and
/// after the correction) credits nothing.
#[tokio::test]
async fn a_correction_after_a_window_and_day_change_is_keyed_to_the_named_day() {
    let store = crate::real_store::core().await;
    let gov = gov_over(&store).await;
    let (cost, key) = (cost(LimitWindow::Day), key());
    store.identity().put_key(&key).await.expect("the key");
    let era = RawRateEra::legacy(0);
    let capture = seam::capture();
    for at in [NOW, NOW + DAY] {
        gov.record_counts_served_in_era(&cost, &key, "", LANE, None, &widgets(4), at, era)
            .expect("served");
        meter(&store, 4, at).await;
    }
    let built = capture.take();

    let first = correction_targets(&cost, &key, "", NOW);
    let second = correction_targets(&cost, &key, "", NOW + DAY);
    assert!(!first.is_empty(), "the key's chain");
    let cells: BTreeSet<(String, u64)> = first.iter().chain(&second).cloned().collect();
    let mut writer = Writer::open(&store).await;
    writer.commit_each(built, &cells).await;

    let delta = widgets(-3);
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
    let outcome = apply_correction_candidate(
        &NodeCorrectionCells::new(Arc::clone(&store), CORRECTOR),
        OpId::from_parts(62, 1),
        &adjustment,
        &first,
        None,
        crate::store::now_ms(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "the correction applies: {outcome:?}"
    );
    writer.repair(&cells).await;

    let (day_one, day_two) = (
        cohort_lane(BudgetEra::at(era, NOW), LANE),
        cohort_lane(BudgetEra::at(era, NOW + DAY), LANE),
    );
    for (bucket, window) in &cells {
        let in_first = i128::from(first.contains(&(bucket.clone(), *window)));
        let in_second = i128::from(second.contains(&(bucket.clone(), *window)));
        let totals = bucket_totals(&store, bucket, *window)
            .await
            .expect("the bucket-window reads");
        assert!(totals.deficits.is_empty(), "{:?}", totals.deficits);
        let whole = |ledger: &UsageLedger, lane: &str| micros(ledger, lane, WIDGETS) / 1_000_000;
        assert_eq!(
            whole(&totals.plain, LANE),
            in_first + 4 * in_second,
            "{bucket}@{window}: 4 - 3 on day 14, 4 on day 15"
        );
        assert_eq!(
            whole(&totals.dated, &day_one),
            in_first,
            "{bucket}@{window}: the debit on day 14's own cohort"
        );
        assert_eq!(
            whole(&totals.dated, &day_two),
            4 * in_second,
            "{bucket}@{window}: day 15's cohort untouched"
        );
    }
    assert!(
        writer.repaired.is_empty(),
        "nothing read below zero: {:?}",
        writer.repaired
    );
    drop(capture);
}

struct Post;
impl EndPost for Post {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

/// A REQUEST RELEASED WHILE A CHILD OF ITS ADMISSION LIVES (`PlaneMoney::settle_removed`): the fee
/// owner is refused with nothing spent (its end releases the request admission took) while a
/// child sharing its admission still runs; the child ends later, and as the admission's last
/// participant its end reports the charge (net at end) and refunds the fee.
///
/// The release is a reversal of that charge. If it rides the owner's tail while the charge rides
/// the child's, the writer may commit the release in a batch before the charge: the request count
/// reads -1, a repair credits +1, the charge lands +1, and the request count is 1 for good where
/// the bill is 0. The release must ride the tail of the charge it reverses.
#[tokio::test]
async fn a_request_released_while_a_child_lives_is_never_erased_by_a_repair() {
    let store = crate::real_store::core().await;
    let gov = gov_over(&store).await;
    let (cost, key) = (cost(LimitWindow::Day), key());
    let money = PlaneMoney::new(Arc::clone(&gov), Arc::new(Post));
    let capture = seam::capture();

    let grant = Arc::new(gov.try_admit(&cost, &key, "", NOW).expect("admitted"));
    let cells: BTreeSet<(String, u64)> = cells_of(grant.charge()).into_iter().collect();
    let unit = UnitMoney {
        key: Arc::clone(&key),
        cost: Arc::clone(&cost),
        member_set: String::new(),
        lane: "m".into(),
        classes: Arc::from(vec![WIDGETS.to_string()]),
        arrived: NOW,
        fee: FeeRefund::CallerStatus,
        charge: Default::default(),
    };
    money.open_admitted(UnitKey::new(1), unit.clone(), Arc::clone(&grant));
    let parent = money
        .parent_money(UnitKey::new(1), &key)
        .expect("a live admitted parent");
    money
        .open_child(
            &parent,
            UnitKey::new(2),
            "m".into(),
            unit.classes.clone(),
            FeeRefund::CallerStatus,
        )
        .expect("the child rides the parent's admission");
    // The units hold the admission from here.
    drop(parent);
    drop(grant);

    money.settle_end_as(
        UnitKey::new(1),
        UnitEnd {
            caller_status: 403,
            cut: false,
            refused_unspent: true,
        },
    );
    let owner_end = capture.take();
    money.settle_end(UnitKey::new(2), 503);
    let child_end = capture.take();
    assert_eq!(money.open_units(), 0, "both units ended");

    // ONE TAIL (designer 1A-SWITCH 19:07): the owner's end hands NO tail (its release is owed to
    // the last participant); the child's carries the charge (+1 request, +1 fee), the release
    // (-1 request) and the refund (-1 fee), which net to nothing, so it hands none either. That
    // the charge and the release really ride the child's tail is shown, by value, by
    // `a_served_child_carries_the_charge_and_the_owed_release_in_its_own_tail` (same scenario,
    // the child served, so its tail keeps the fee): here, with the refund, nothing is left.
    assert!(
        owner_end.is_empty(),
        "the owner's end hands no tail: {owner_end:?}"
    );
    assert!(
        child_end.is_empty(),
        "the child's tail nets charge, release and refund to nothing: {child_end:?}"
    );

    let mut writer = Writer::open(&store).await;
    writer.repair(&cells).await;

    for (bucket, window) in &cells {
        let (req, billable, _) = read_fees(&store, bucket, *window, &[]).await;
        assert_eq!(
            req, 0,
            "{bucket}@{window}: the released request is never counted back by a repair"
        );
        assert_eq!(billable, 0, "{bucket}@{window}: the fee came back");
    }
    assert!(
        writer.repaired.is_empty(),
        "the release never read below zero on its own: {:?}",
        writer.repaired
    );
    drop(capture);
}

/// THE RACE OF A CHILD ON ANOTHER WORKER (money doctor RULING on SW-SEG R1): the fee owner ends
/// refused with nothing spent; its child, the admission's last participant, ends on ANOTHER worker
/// (its own thread, its own tail) in the instant between the owner's participation ending and the
/// owner's end closing, so the child's tail is handed FIRST and the writer may commit it a batch
/// before the owner's. The batches are committed in that order here. Whatever the owner's end
/// carries of the charge, the release and the refund, nothing may then read below zero on its
/// own: the fee refund before its charge would be repaired away, the fee base 1 for good where
/// the bill is 0. The charge, the release and the refund ride ONE tail: the last participant's.
#[tokio::test]
async fn a_child_ending_on_another_worker_before_the_owner_s_end_closes_is_never_erased() {
    let store = crate::real_store::core().await;
    let gov = gov_over(&store).await;
    let (cost, key) = (cost(LimitWindow::Day), key());
    let money = PlaneMoney::new(Arc::clone(&gov), Arc::new(Post));
    let capture = seam::capture();

    let grant = Arc::new(gov.try_admit(&cost, &key, "", NOW).expect("admitted"));
    let cells: BTreeSet<(String, u64)> = cells_of(grant.charge()).into_iter().collect();
    let unit = UnitMoney {
        key: Arc::clone(&key),
        cost: Arc::clone(&cost),
        member_set: String::new(),
        lane: "m".into(),
        classes: Arc::from(vec![WIDGETS.to_string()]),
        arrived: NOW,
        fee: FeeRefund::CallerStatus,
        charge: Default::default(),
    };
    money.open_admitted(UnitKey::new(1), unit.clone(), Arc::clone(&grant));
    let parent = money
        .parent_money(UnitKey::new(1), &key)
        .expect("a live admitted parent");
    money
        .open_child(
            &parent,
            UnitKey::new(2),
            "m".into(),
            unit.classes.clone(),
            FeeRefund::CallerStatus,
        )
        .expect("the child rides the parent's admission");
    drop(parent);
    drop(grant);

    money.settle_end_as(
        UnitKey::new(1),
        UnitEnd {
            caller_status: 403,
            cut: false,
            refused_unspent: true,
        },
    );
    let owner_end = capture.take();
    // The child's worker: its own thread, its own tail.
    let child_end = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let worker = seam::capture();
                money.settle_end(UnitKey::new(2), 503);
                worker.take()
            })
            .join()
            .expect("the child's worker ends")
    });
    assert_eq!(money.open_units(), 0, "both units ended");

    // The race's batch order: the child's tail was handed before the owner's end closed. ONE
    // TAIL (designer 1A-SWITCH 19:07): the owner's end hands none; the child's nets charge,
    // release and refund to nothing (shown by value with the child served in
    // `a_child_serving_on_another_worker_carries_the_charge_and_the_owed_release`).
    assert!(
        owner_end.is_empty(),
        "the owner's end hands no tail: {owner_end:?}"
    );
    assert!(
        child_end.is_empty(),
        "the child's tail nets charge, release and refund to nothing: {child_end:?}"
    );
    let mut writer = Writer::open(&store).await;
    writer.repair(&cells).await;

    for (bucket, window) in &cells {
        let (req, billable, _) = read_fees(&store, bucket, *window, &[]).await;
        assert_eq!(req, 0, "{bucket}@{window}: the request was released");
        assert_eq!(
            billable, 0,
            "{bucket}@{window}: the fee refund is never repaired away"
        );
    }
    assert!(
        writer.repaired.is_empty(),
        "no reversal read below zero before its charge: {:?}",
        writer.repaired
    );
    drop(capture);
}

/// The fee owner (unit 1) ends refused with nothing spent while its child (unit 2) lives; the
/// child then ends `child_status`, on its own worker thread when `another_worker`. Answers the
/// admission's charge, the tails the owner's end built and the tails the child's end built.
fn owner_refused_while_a_child_lives(
    gov: &Arc<GovState>,
    cost: &Arc<CostBasis>,
    key: &Arc<VirtualKey>,
    child_status: u32,
    another_worker: bool,
) -> (FeeCharge, Vec<Built>, Vec<Built>) {
    let money = PlaneMoney::new(Arc::clone(gov), Arc::new(Post));
    let capture = seam::capture();
    let grant = Arc::new(gov.try_admit(cost, key, "", NOW).expect("admitted"));
    let charge = grant.charge().clone();
    let unit = UnitMoney {
        key: Arc::clone(key),
        cost: Arc::clone(cost),
        member_set: String::new(),
        lane: "m".into(),
        classes: Arc::from(vec![WIDGETS.to_string()]),
        arrived: NOW,
        fee: FeeRefund::CallerStatus,
        charge: Default::default(),
    };
    money.open_admitted(UnitKey::new(1), unit.clone(), Arc::clone(&grant));
    let parent = money
        .parent_money(UnitKey::new(1), key)
        .expect("a live admitted parent");
    money
        .open_child(
            &parent,
            UnitKey::new(2),
            "m".into(),
            unit.classes.clone(),
            FeeRefund::CallerStatus,
        )
        .expect("the child rides the parent's admission");
    drop(parent);
    drop(grant);

    money.settle_end_as(
        UnitKey::new(1),
        UnitEnd {
            caller_status: 403,
            cut: false,
            refused_unspent: true,
        },
    );
    let owner_end = capture.take();
    let child_end = if another_worker {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let worker = seam::capture();
                    money.settle_end(UnitKey::new(2), child_status);
                    worker.take()
                })
                .join()
                .expect("the child's worker ends")
        })
    } else {
        money.settle_end(UnitKey::new(2), child_status);
        capture.take()
    };
    assert_eq!(money.open_units(), 0, "both units ended");
    drop(capture);
    (charge, owner_end, child_end)
}

/// The cells the tails of `built` carry, summed; every tail is unit `unit`'s end, built, with no
/// metering row (nothing here is served by count).
fn cells_carried(built: &[Built], unit: u64) -> BTreeMap<CellKey, i128> {
    let mut carried: BTreeMap<CellKey, i128> = BTreeMap::new();
    for one in built {
        assert_eq!(
            one.event,
            TailEvent::UnitEnd { unit },
            "a tail of unit {unit}'s end: {one:?}"
        );
        let tail = one.tail.as_ref().expect("every tail builds");
        assert_eq!(tail.meters().count(), 0, "no metering row: {tail:?}");
        for (cell, delta) in tail.cells() {
            *carried.entry(cell.clone()).or_default() += *delta;
        }
    }
    carried.retain(|_, delta| *delta != 0);
    carried
}

/// The served child's tail, derived from the charge: on every cell the charge reached, the
/// charge's +1 request is netted by the owed release's -1 (no request cell is left) and the
/// charge's +1 fee stands in the admission's own cohort.
fn served_child_tail(charge: &FeeCharge) -> BTreeMap<CellKey, i128> {
    cells_of(charge)
        .into_iter()
        .map(|(bucket, window)| {
            (
                CellKey {
                    bucket,
                    window,
                    segment: Segment::Fee {
                        era: era_tag(charge.era),
                    },
                },
                1,
            )
        })
        .collect()
}

/// THE CONTROL OF `a_request_released_while_a_child_lives_is_never_erased_by_a_repair` (designer
/// 1A-SWITCH 19:07: a test that passes when nothing is built proves nothing): the same scenario,
/// the child SERVED (200, no refund), so its tail keeps what the charge and the release leave.
/// The owner's end hands NO tail; the child's ONE tail carries exactly the charge and the owner's
/// owed release: no request cell (+1 - 1) and +1 fee in the admission's cohort on every cell the
/// charge reached. Committed, read through the one reader: requests 0, billable 1, nothing repaired.
#[tokio::test]
async fn a_served_child_carries_the_charge_and_the_owed_release_in_its_own_tail() {
    let store = crate::real_store::core().await;
    let gov = gov_over(&store).await;
    let (cost, key) = (cost(LimitWindow::Day), key());
    let (charge, owner_end, child_end) =
        owner_refused_while_a_child_lives(&gov, &cost, &key, 200, false);
    let cells: BTreeSet<(String, u64)> = cells_of(&charge).into_iter().collect();
    assert!(!cells.is_empty(), "the charge reached the key's chain");

    assert!(
        owner_end.is_empty(),
        "the owner's end hands no tail: its release is owed: {owner_end:?}"
    );
    assert_eq!(
        child_end.len(),
        1,
        "the child's end is ONE tail: {child_end:?}"
    );
    assert_eq!(
        cells_carried(&child_end, 2),
        served_child_tail(&charge),
        "the child's tail: the charge, netted by the owed release, the fee standing"
    );

    let mut writer = Writer::open(&store).await;
    writer.commit_each(child_end, &cells).await;
    for (bucket, window) in &cells {
        let (req, billable, _) = read_fees(&store, bucket, *window, &[]).await;
        assert_eq!(req, 0, "{bucket}@{window}: the request was released");
        assert_eq!(
            billable, 1,
            "{bucket}@{window}: the served child kept the fee"
        );
    }
    assert!(
        writer.repaired.is_empty(),
        "nothing read below zero: {:?}",
        writer.repaired
    );
}

/// THE CONTROL OF `a_child_ending_on_another_worker_before_the_owner_s_end_closes_is_never_erased`:
/// the same race, the child SERVED on its own worker: the owner's end hands no tail, the child's
/// worker hands ONE tail carrying exactly the charge and the owed release (+1 fee per cell, no
/// request cell). Committed: requests 0, billable 1, nothing repaired.
#[tokio::test]
async fn a_child_serving_on_another_worker_carries_the_charge_and_the_owed_release() {
    let store = crate::real_store::core().await;
    let gov = gov_over(&store).await;
    let (cost, key) = (cost(LimitWindow::Day), key());
    let (charge, owner_end, child_end) =
        owner_refused_while_a_child_lives(&gov, &cost, &key, 200, true);
    let cells: BTreeSet<(String, u64)> = cells_of(&charge).into_iter().collect();
    assert!(!cells.is_empty(), "the charge reached the key's chain");

    assert!(
        owner_end.is_empty(),
        "the owner's end hands no tail: {owner_end:?}"
    );
    assert_eq!(
        child_end.len(),
        1,
        "the child's worker hands ONE tail: {child_end:?}"
    );
    assert_eq!(
        cells_carried(&child_end, 2),
        served_child_tail(&charge),
        "the child's tail: the charge, netted by the owed release, the fee standing"
    );

    let mut writer = Writer::open(&store).await;
    writer.commit_each(child_end, &cells).await;
    for (bucket, window) in &cells {
        let (req, billable, _) = read_fees(&store, bucket, *window, &[]).await;
        assert_eq!(req, 0, "{bucket}@{window}: the request was released");
        assert_eq!(
            billable, 1,
            "{bucket}@{window}: the served child kept the fee"
        );
    }
    assert!(
        writer.repaired.is_empty(),
        "nothing read below zero: {:?}",
        writer.repaired
    );
}
