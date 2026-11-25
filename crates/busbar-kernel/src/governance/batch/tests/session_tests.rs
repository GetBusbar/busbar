// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B2b: A HELD SESSION PUBLISHES EACH ACCEPTED RUNNING REPORT (money doctor's ruling), ported
//! onto the switch's cold path (designer 1A-switch RULING 20:29/20:50: port, not retire). Scripted
//! held sessions are driven through the plane driver's entry points (admission, the running
//! checkpoints and ends) with a test capture of the tails the seam hands on. Every accepted report
//! publishes its DELTA since the session's last published total (cells, metering, a tail-only
//! tail); the end publishes only the SIGNED remainder beside its line; the sum of a session's tails
//! is its final stated totals exactly, on every budget-chain cell. A crash loses at most what was
//! reported since the last flush. A report that lowers a class below what was published is
//! refused (`Checkpoint::Unpriced`); the session runs on its previous totals.
//!
//! THE OLD PATH'S HALF IS LITERAL: where the dark track ran each script a second time with no seam
//! ("today"), the port states the totals that run produced, as numbers ([`billed`]: one request
//! and one fee per admission on every bucket, unless refunded; the end's billed units), and the
//! old path's metering usage. The switch has no seam to turn off, so no test runs "today".
//!
//! Declared from the batch tests module (`tests/mod.rs`): the seam has no test module of its own.

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::build::{self, era_tag, SessionCursor};
use crate::governance::batch::seam::{capture, Built, TailEvent};
use crate::governance::batch::{fold, CellKey, MeterDelta, MoneyTail, Segment};
use crate::governance::{GovState, MeterIdentity, VirtualKey};
use crate::plane_driver::{
    CancelBill, Checkpoint, EndPost, FeeRefund, MoneySeam, PlaneMoney, UnitMoney,
};
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};
use busbar_contract::caps::{OriginKind, ReasonCode};
use busbar_contract::count::Count;
use busbar_contract::measurement::UnitCount;
use busbar_contract::measurement::{UNITS_ESTIMATED, UNITS_REPORTED_MICROS};
use busbar_contract::plane::codes::CANCEL_OK_PARTIAL;
use busbar_contract::UnitKey;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const NOW: u64 = 1_700_000_000;
const LANE: &str = "widget-lane";
const GROUP: &str = "widgets";
const POOL: &str = "widget-pool";
const KEY: &str = "vk_widget_sessions";
const WIDGETS: u32 = 0;
const GADGETS: u32 = 1;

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

/// A key in a group pooled under a parent group: three buckets on the chain.
fn cost() -> Arc<CostBasis> {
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
                limits: per_day(1_000_000),
                ..Default::default()
            },
        ),
    ]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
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

struct Quiet;
impl EndPost for Quiet {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

struct Rig {
    g: Arc<GovState>,
    money: PlaneMoney,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
}

async fn rig() -> Rig {
    let g = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("native Store constructs"),
    );
    let money = PlaneMoney::new(g.clone(), Arc::new(Quiet));
    Rig {
        g,
        money,
        cost: cost(),
        key: key(),
    }
}

fn ctx(unit: u64) -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(unit),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

/// How a held session is held and ended.
#[derive(Clone, Copy, Debug)]
enum Held {
    /// The port driver's committed live message session (`session_live`), ended by its unit's
    /// settlement: the production shape.
    Live,
    /// A session opened on the unit (`session_opened`), ended by `session_ended` then settled.
    Opened,
}

/// Admit unit `unit` through the governor's admission, open it on the plane driver and hold it.
fn open_held(r: &Rig, unit: u64, held: Held) -> BTreeSet<String> {
    let grant = r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let buckets = grant
        .charge()
        .cells
        .iter()
        .map(|(bucket, _)| String::from(bucket.as_str()))
        .collect();
    r.money.open_admitted(
        UnitKey::new(unit),
        UnitMoney {
            key: r.key.clone(),
            cost: r.cost.clone(),
            member_set: String::new(),
            lane: LANE.into(),
            classes: Arc::from(vec!["widgets".to_string(), "gadgets".to_string()]),
            arrived: NOW,
            fee: FeeRefund::CallerStatus,
            charge: Default::default(),
        },
        Arc::new(grant),
    );
    match held {
        Held::Live => r.money.session_live(&ctx(unit)),
        Held::Opened => r.money.session_opened(&ctx(unit)).expect("a session"),
    }
    buckets
}

fn end_held(r: &Rig, unit: u64, held: Held) {
    if let Held::Opened = held {
        r.money.session_ended(&ctx(unit));
    }
    r.money.settle_end(UnitKey::new(unit), 200);
}

/// A cumulative report: widgets and gadgets so far, in micro-units.
fn report(widgets: u64, gadgets: u64) -> [UnitCount; 2] {
    [
        UnitCount {
            class: WIDGETS,
            source: UNITS_REPORTED_MICROS,
            amount: widgets,
        },
        UnitCount {
            class: GADGETS,
            source: UNITS_REPORTED_MICROS,
            amount: gadgets,
        },
    ]
}

/// The same report as named counts (micro-units).
fn named(widgets: u64, gadgets: u64) -> BTreeMap<String, i128> {
    let mut out = BTreeMap::new();
    for (class, n) in [("widgets", widgets), ("gadgets", gadgets)] {
        if n != 0 {
            out.insert(class.to_string(), i128::from(n));
        }
    }
    out
}

/// Signed named counts (micro-units), zero classes left out.
fn signed(widgets: i128, gadgets: i128) -> BTreeMap<String, i128> {
    let mut out = BTreeMap::new();
    for (class, n) in [("widgets", widgets), ("gadgets", gadgets)] {
        if n != 0 {
            out.insert(class.to_string(), n);
        }
    }
    out
}

/// Five cumulative reports: a class first stated late, a class unchanged, fractional counts.
const FIVE: [(u64, u64); 5] = [
    (1_000_000, 0),
    (2_500_000, 0),
    (2_500_000, 750_000),
    (4_000_000, 750_001),
    (6_250_000, 2_000_000),
];

/// Every segment a bucket's cell holds now, under its window: the in-memory view of the cell.
fn held_cells(g: &GovState, buckets: &BTreeSet<String>) -> BTreeMap<CellKey, i128> {
    let mut out: BTreeMap<CellKey, i128> = BTreeMap::new();
    for bucket in buckets {
        let cells = g.budget.read(bucket.as_str());
        let Some(cell) = cells.get(bucket.as_str()) else {
            continue;
        };
        let window = cell.window_start;
        let mut add = |segment: Segment, n: i128| {
            if n != 0 {
                *out.entry(CellKey {
                    bucket: bucket.clone(),
                    window,
                    segment,
                })
                .or_default() += n;
            }
        };
        add(Segment::Requests, i128::from(cell.requests));
        let mut dated = 0i128;
        for (era, n) in cell.fee_eras.dated() {
            add(Segment::Fee { era: era_tag(*era) }, i128::from(*n));
            dated += i128::from(*n);
        }
        add(
            Segment::Fee { era: None },
            i128::from(cell.billable_requests) - dated,
        );
        for row in &cell.lanes {
            for (unit, n) in &row.cur {
                add(
                    Segment::Unit {
                        lane: String::from(&*row.lane),
                        unit: unit.clone(),
                        era: era_tag(row.cohort()),
                    },
                    n.micros(),
                );
            }
        }
    }
    out
}

fn pending(g: &GovState) -> BTreeMap<MeterIdentity, MeterDelta> {
    let mut rows = BTreeMap::new();
    for (identity, counts) in g.pending_metering.drain() {
        if !counts.is_zero() {
            rows.insert(identity, MeterDelta::from(&counts));
        }
    }
    rows
}

/// What one bucket's cells bill, summed over its windows, lanes and cohorts: its admitted
/// requests, its fees and each named unit's exact count (micro-units, zero units left out).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Bill {
    requests: i128,
    fees: i128,
    units: BTreeMap<String, i128>,
}

/// The bill of every bucket `cells` name.
fn bills(cells: &BTreeMap<CellKey, i128>) -> BTreeMap<String, Bill> {
    let mut out: BTreeMap<String, Bill> = BTreeMap::new();
    for (key, n) in cells {
        let bill = out.entry(key.bucket.clone()).or_default();
        match &key.segment {
            Segment::Requests => bill.requests += *n,
            Segment::Fee { .. } => bill.fees += *n,
            Segment::Unit { unit, .. } => *bill.units.entry(unit.clone()).or_default() += *n,
        }
    }
    for bill in out.values_mut() {
        bill.units.retain(|_, n| *n != 0);
    }
    out
}

/// THE OLD PATH'S BILL, LITERAL: on every budget-chain bucket, `requests` admitted requests,
/// `fees` fees standing and the units `units` (widgets, gadgets; micro-units) billed.
fn billed(
    buckets: &BTreeSet<String>,
    requests: i128,
    fees: i128,
    units: (u64, u64),
) -> BTreeMap<String, Bill> {
    buckets
        .iter()
        .map(|bucket| {
            (
                bucket.clone(),
                Bill {
                    requests,
                    fees,
                    units: named(units.0, units.1),
                },
            )
        })
        .collect()
}

/// The usage the metering rows carry, per class, summed over every row (zero classes left out).
fn metered_usage(rows: &BTreeMap<MeterIdentity, MeterDelta>) -> BTreeMap<String, i128> {
    let mut out: BTreeMap<String, i128> = BTreeMap::new();
    for delta in rows.values() {
        for (class, n) in &delta.usage_units {
            *out.entry(class.clone()).or_default() += n.micros();
        }
    }
    out.retain(|_, n| *n != 0);
    out
}

/// The usage counts (micro-units) `tails` move, per (bucket, window), summed.
fn usage_of<'a>(
    tails: impl IntoIterator<Item = &'a MoneyTail>,
) -> BTreeMap<(String, u64), BTreeMap<String, i128>> {
    let mut out: BTreeMap<(String, u64), BTreeMap<String, i128>> = BTreeMap::new();
    for tail in tails {
        for (cell, units) in build::unit_counts(tail) {
            let held = out.entry(cell).or_default();
            for (unit, n) in units {
                *held.entry(unit).or_default() += n;
            }
        }
    }
    for units in out.values_mut() {
        units.retain(|_, n| *n != 0);
    }
    out.retain(|_, units| !units.is_empty());
    out
}

/// The usage counts the metering rows of `tails` carry, per class, summed over every row.
fn metered_of<'a>(tails: impl IntoIterator<Item = &'a MoneyTail>) -> BTreeMap<String, i128> {
    let mut out: BTreeMap<String, i128> = BTreeMap::new();
    for tail in tails {
        for (_, delta) in tail.meters() {
            for (class, n) in &delta.usage_units {
                *out.entry(class.clone()).or_default() += n.micros();
            }
        }
    }
    out.retain(|_, n| *n != 0);
    out
}

fn tails(built: Vec<Built>) -> Vec<(TailEvent, MoneyTail)> {
    built
        .into_iter()
        .map(|Built { event, tail }| (event, tail.expect("the tail was built")))
        .collect()
}

/// Each bucket of `buckets` (all on one window) states exactly `counts`.
fn on_every_bucket(
    usage: &BTreeMap<(String, u64), BTreeMap<String, i128>>,
    buckets: &BTreeSet<String>,
    counts: &BTreeMap<String, i128>,
    what: &str,
) {
    let named: BTreeSet<String> = usage.keys().map(|(bucket, _)| bucket.clone()).collect();
    assert_eq!(&named, buckets, "{what}: every budget-chain bucket");
    for (cell, units) in usage {
        assert_eq!(units, counts, "{what}: on {cell:?}");
    }
}

/// Whether a tail is the unit end's (its line's) and not a running report's tail-only item.
fn is_end(event: &TailEvent, unit: u64) -> bool {
    *event == TailEvent::UnitEnd { unit }
}

#[tokio::test]
async fn five_cumulative_reports_and_an_end_tail_exactly_the_final_totals_as_today_bills() {
    let last = FIVE[FIVE.len() - 1];
    for held in [Held::Live, Held::Opened] {
        let r = rig().await;
        let capture = capture();
        let buckets = open_held(&r, 1, held);
        assert_eq!(buckets.len(), 3, "the key's, the group's and the pool's");
        assert!(
            capture.take().is_empty(),
            "the admission is in memory only: its charge rides the unit's end tail"
        );
        let mut session: Vec<MoneyTail> = Vec::new();
        let mut previous = (0u64, 0u64);
        for (widgets, gadgets) in FIVE {
            let before = held_cells(&r.g, &buckets);
            assert_eq!(
                r.money.checkpoint(&ctx(1), &report(widgets, gadgets)),
                Checkpoint::Continue
            );
            let built = tails(capture.take());
            assert_eq!(built.len(), 1, "{held:?}: one tail per accepted report");
            let (event, tail) = built.into_iter().next().expect("one");
            assert!(
                !is_end(&event, 1),
                "tail-only: a running report has no line to ride beside"
            );
            let delta = named(widgets - previous.0, gadgets - previous.1);
            on_every_bucket(&usage_of([&tail]), &buckets, &delta, "the report's delta");
            let moved = fold(std::iter::once(&tail)).expect("folds");
            let after = held_cells(&r.g, &buckets);
            let mut applied = after.clone();
            for (key, n) in &before {
                *applied.entry(key.clone()).or_default() -= *n;
            }
            applied.retain(|_, n| *n != 0);
            let folded: BTreeMap<CellKey, i128> =
                moved.cells().map(|(k, n)| (k.clone(), n)).collect();
            assert_eq!(
                folded, applied,
                "the cells moved by the report's delta, now"
            );
            assert_eq!(
                metered_of([&tail]),
                delta,
                "the delta goes to the metering row"
            );
            session.push(tail);
            previous = (widgets, gadgets);
        }
        end_held(&r, 1, held);
        for (event, tail) in tails(capture.take()) {
            assert_eq!(event, TailEvent::UnitEnd { unit: 1 }, "the end's tail");
            assert!(
                usage_of([&tail]).is_empty(),
                "{held:?}: the end stated the last report: no remainder"
            );
            session.push(tail);
        }
        on_every_bucket(
            &usage_of(session.iter()),
            &buckets,
            &named(last.0, last.1),
            "the fold of the session's tails is its final totals",
        );
        assert_eq!(metered_of(session.iter()), named(last.0, last.1));

        let all: Vec<MoneyTail> = session;
        let folded: BTreeMap<CellKey, i128> = fold(all.iter())
            .expect("folds")
            .cells()
            .map(|(k, n)| (k.clone(), n))
            .collect();
        let cells = held_cells(&r.g, &buckets);
        assert_eq!(folded, cells, "{held:?}: the tails are the cells");
        assert_eq!(
            bills(&cells),
            billed(&buckets, 1, 1, last),
            "{held:?}: the old path's bill: one request, one fee and the last report (6.25 \
             widgets, 2 gadgets) on every bucket"
        );
        let meters = pending(&r.g);
        assert_eq!(
            metered_usage(&meters),
            named(last.0, last.1),
            "{held:?}: the old path's metering usage: the last report"
        );
        let tailed: BTreeMap<MeterIdentity, MeterDelta> = fold(all.iter())
            .expect("folds")
            .meters()
            .map(|(identity, delta)| (identity.clone(), delta.clone()))
            .collect();
        assert_eq!(tailed, meters, "{held:?}: the tails are the metering rows");
    }
}

fn cancel_bill(widgets: u64, gadgets: u64) -> CancelBill {
    let mut billed = Vec::new();
    for (class, n) in [(WIDGETS, widgets), (GADGETS, gadgets)] {
        if n != 0 {
            billed.push((class, Count::from_micros(i128::from(n))));
        }
    }
    CancelBill {
        cause: ReasonCode::ClientGone,
        disposition: CANCEL_OK_PARTIAL,
        far_end_answered: true,
        streamed: true,
        billed,
        unread: None,
    }
}

/// A live session's end bills more than its last running report (its cancel bill): only the
/// remainder rides beside its line, and the session's tails sum to what the end billed.
#[tokio::test]
async fn the_end_tails_only_what_it_adds_beyond_the_published_reports() {
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    let _ = r.money.checkpoint(&ctx(1), &report(2_000_000, 0));
    r.money.cancelled(&ctx(1), &cancel_bill(3_000_000, 500_000));
    r.money.settle_end(UnitKey::new(1), 200);
    let mut session = Vec::new();
    let mut end = Vec::new();
    let mut all = Vec::new();
    for (event, tail) in tails(capture.take()) {
        if is_end(&event, 1) {
            end.push(tail.clone());
        } else if event != TailEvent::Alone {
            session.push(tail.clone());
        }
        all.push(tail);
    }
    on_every_bucket(
        &usage_of(end.iter()),
        &buckets,
        &named(1_000_000, 500_000),
        "the end's remainder",
    );
    on_every_bucket(
        &usage_of(session.iter().chain(&end)),
        &buckets,
        &named(3_000_000, 500_000),
        "running deltas plus the remainder: the billed totals",
    );
    let cells = held_cells(&r.g, &buckets);
    let folded: BTreeMap<CellKey, i128> = fold(all.iter())
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    assert_eq!(folded, cells);
    assert_eq!(
        bills(&cells),
        billed(&buckets, 1, 1, (3_000_000, 500_000)),
        "the old path's bill: the cancel's 3 widgets and 0.5 gadgets, one request, one fee"
    );
    let meters = pending(&r.g);
    assert_eq!(
        metered_usage(&meters),
        named(3_000_000, 500_000),
        "the old path's metering usage: the cancel's bill"
    );
    assert_eq!(
        tails_metering(all.iter()),
        per_identity(&meters),
        "the tails' metering rows are the accumulator's, identity by identity"
    );
}

/// THE SIGNED REMAINDER (designer M10-SESSION-END-BELOW-PUBLISHED option 1; replaces B2b's
/// `a_cancel_that_bills_less_than_was_published_keeps_the_published_and_counts_it`, which pinned
/// the old clamp). A live session whose cancel bills LESS than its running reports already
/// published (the cancel table bills nothing: the far end never answered): the end emits the
/// NEGATIVE remainder beside its line, so the session's tails sum to exactly the old path's end
/// bill (zero) on every budget-chain cell and in the metering rows; nothing is clamped.
#[tokio::test]
async fn a_cancel_that_bills_less_than_was_published_emits_the_signed_remainder() {
    let unanswered = CancelBill {
        far_end_answered: false,
        streamed: false,
        billed: Vec::new(),
        ..cancel_bill(0, 0)
    };
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    let _ = r.money.checkpoint(&ctx(1), &report(2_000_000, 250_000));
    r.money.cancelled(&ctx(1), &unanswered);
    r.money.settle_end(UnitKey::new(1), 200);
    let mut running = Vec::new();
    let mut end = Vec::new();
    let mut all = Vec::new();
    for (event, tail) in tails(capture.take()) {
        if is_end(&event, 1) {
            end.push(tail.clone());
        } else if event != TailEvent::Alone {
            running.push(tail.clone());
        }
        all.push(tail);
    }
    on_every_bucket(
        &usage_of(running.iter()),
        &buckets,
        &named(2_000_000, 250_000),
        "the running report published",
    );
    let returned = signed(-2_000_000, -250_000);
    on_every_bucket(
        &usage_of(end.iter()),
        &buckets,
        &returned,
        "the end's signed remainder: the old path's bill (zero) minus the published",
    );
    assert!(
        usage_of(running.iter().chain(&end)).is_empty(),
        "the session's tails sum to the old path's end bill: nothing"
    );
    assert_eq!(metered_of(end.iter()), returned, "the metering row too");
    assert!(metered_of(running.iter().chain(&end)).is_empty());
    let cells = held_cells(&r.g, &buckets);
    let folded: BTreeMap<CellKey, i128> = fold(all.iter())
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    assert_eq!(folded, cells, "the tails are the cells");
    assert_eq!(
        bills(&cells),
        billed(&buckets, 1, 1, (0, 0)),
        "the old path's bill: one request, one fee, no usage (the far end never answered)"
    );
    let meters = pending(&r.g);
    assert_eq!(
        metered_usage(&meters),
        BTreeMap::new(),
        "the old path's metering usage: nothing"
    );
    assert_eq!(
        tails_metering(all.iter()),
        per_identity(&meters),
        "the tails' metering rows are the accumulator's, identity by identity"
    );
    assert!(
        meters
            .values()
            .all(|row| row.usage_units.values().all(|n| !n.is_negative())),
        "the remainder only returns what this session published: nothing below zero, no clamp"
    );
}

/// THE REMAINDER GOES TO THE WINDOW THE USAGE WAS PUBLISHED IN (designer binding 2). The session
/// published in its arrival day; another admission on the next day rolls the group's and the
/// pool's cells; the cancel then bills below the published. The negative remainder lands on the
/// arrival day's window on every budget-chain cell (parked under it on the rolled cells), never on
/// the current one, and the session's tails sum to the cancel's bill there.
#[tokio::test]
async fn a_negative_remainder_after_the_window_rolled_returns_to_the_window_it_was_published_in() {
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    let _ = r.money.checkpoint(&ctx(1), &report(3_000_000, 1_000_000));
    let running: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .filter(|(event, _)| !is_end(event, 1))
        .map(|(_, tail)| tail)
        .collect();
    assert_eq!(running.len(), 1);
    let published: BTreeSet<(String, u64)> = usage_of(running.iter()).into_keys().collect();
    let next =
        r.g.try_admit(&r.cost, &r.key, "", NOW + 86_400)
            .expect("the next day admits");
    let rolled_to: BTreeSet<(String, u64)> = next
        .charge()
        .cells
        .iter()
        .map(|(bucket, window)| (String::from(bucket.as_str()), *window))
        .collect();
    assert!(
        rolled_to.difference(&published).count() >= 2,
        "the day buckets moved on: {rolled_to:?} vs {published:?}"
    );
    let _ = capture.take();
    r.money.cancelled(&ctx(1), &cancel_bill(1_000_000, 0));
    let end: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .filter(|(event, _)| is_end(event, 1))
        .map(|(_, tail)| tail)
        .collect();
    let at: BTreeSet<(String, u64)> = usage_of(end.iter()).into_keys().collect();
    assert_eq!(
        at, published,
        "the remainder's windows are the published ones"
    );
    on_every_bucket(
        &usage_of(end.iter()),
        &buckets,
        &signed(-2_000_000, -1_000_000),
        "the signed remainder",
    );
    on_every_bucket(
        &usage_of(running.iter().chain(&end)),
        &buckets,
        &named(1_000_000, 0),
        "the session's tails: the cancel's bill",
    );
    drop(next);
}

/// THE OLD METERING FLUSHER NEVER SAW A NEGATIVE CLASS (designer, before the switch): it asserted
/// every pending class non-negative (`metering_flush::metering_chunk`). When the running reports'
/// rows were already flushed, the end's negative remainder finds nothing pending to net against:
/// the pending row is never driven below zero, while the tail still carries the whole signed
/// remainder (the cold path's committed rows hold the published part it returns).
#[tokio::test]
async fn a_negative_remainder_never_leaves_a_negative_class_for_today_s_metering_flusher() {
    let r = rig().await;
    let capture = capture();
    open_held(&r, 1, Held::Live);
    let _ = r.money.checkpoint(&ctx(1), &report(3_000_000, 1_000_000));
    // A FLUSH TOOK THE PUBLISHED ROWS: drained as a flush pass drains them.
    let flushed: Vec<_> = r.g.pending_metering.drain().collect();
    assert!(!flushed.is_empty(), "the running report was metered");
    let _ = capture.take();
    r.money.cancelled(&ctx(1), &cancel_bill(1_000_000, 0));
    let end: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .filter(|(event, _)| is_end(event, 1))
        .map(|(_, tail)| tail)
        .collect();
    let returned = signed(-2_000_000, -1_000_000);
    assert_eq!(
        metered_of(end.iter()),
        returned,
        "the tail carries the whole signed remainder"
    );
    let mut left: BTreeMap<String, i128> = BTreeMap::new();
    for (identity, counts) in r.g.pending_metering.drain() {
        assert!(
            counts.usage_units.values().all(|n| !n.is_negative()),
            "no negative class is left for the metering flusher: {identity:?} {:?}",
            counts.usage_units
        );
        // The flusher chunks every pending row; it must not panic.
        let _ = crate::governance::metering_flush::metering_chunk(&identity, &counts);
        for (class, n) in &counts.usage_units {
            *left.entry(class.clone()).or_default() += n.micros();
        }
    }
    left.retain(|_, n| *n != 0);
    assert!(
        left.is_empty(),
        "nothing was pending to net: what the accumulator could not net is all in the tail's \
         signed remainder, never silent: {left:?}"
    );
}

/// A CRASH BETWEEN THE LAST RUNNING TAIL AND THE END (designer binding 3): the session never ends
/// in this process, so no end tail is ever built and nothing recovers a remainder (no custody
/// holds the session after the switch). Its committed running tails stand, and THAT is its bill:
/// the old path's rule for a session abandoned after a report (`abandoned` bills its last
/// accepted report) applied to the last report that was sealed. What the crash loses is exactly
/// what was reported since the last sealed tick.
#[tokio::test]
async fn a_crash_after_report_three_s_tick_loses_at_most_the_reports_since_that_tick() {
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    let mut sealed: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .map(|(_, tail)| tail)
        .collect();
    for (widgets, gadgets) in &FIVE[..3] {
        let _ = r.money.checkpoint(&ctx(1), &report(*widgets, *gadgets));
    }
    // THE TICK: everything built so far is sealed in one commit.
    sealed.extend(tails(capture.take()).into_iter().map(|(_, tail)| tail));
    for (widgets, gadgets) in &FIVE[3..] {
        let _ = r.money.checkpoint(&ctx(1), &report(*widgets, *gadgets));
    }
    // THE CRASH: reports 4 and 5 are built but never sealed.
    let lost: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .map(|(_, tail)| tail)
        .collect();
    let at_tick = FIVE[2];
    let at_crash = FIVE[4];
    on_every_bucket(
        &usage_of(sealed.iter()),
        &buckets,
        &named(at_tick.0, at_tick.1),
        "the committed prefix holds the session's totals at the tick",
    );
    assert_eq!(
        metered_of(sealed.iter()),
        named(at_tick.0, at_tick.1),
        "and its metering"
    );
    on_every_bucket(
        &usage_of(lost.iter()),
        &buckets,
        &named(at_crash.0 - at_tick.0, at_crash.1 - at_tick.1),
        "what the crash loses is exactly what was reported since the tick",
    );
    // The live cells at the crash instant hold the totals; the sealed fold differs by the lost
    // reports only.
    let live = usage_of(sealed.iter().chain(&lost));
    on_every_bucket(
        &live,
        &buckets,
        &named(at_crash.0, at_crash.1),
        "the totals at the instant",
    );
}

#[tokio::test]
async fn a_report_with_nothing_new_publishes_no_tail() {
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    let _ = capture.take();
    let _ = r.money.checkpoint(&ctx(1), &report(1_000_000, 0));
    assert_eq!(tails(capture.take()).len(), 1);
    let before = held_cells(&r.g, &buckets);
    assert_eq!(
        r.money.checkpoint(&ctx(1), &report(1_000_000, 0)),
        Checkpoint::Continue
    );
    assert!(capture.take().is_empty(), "the same totals: no item");
    let estimate = [
        report(1_000_000, 0)[0],
        UnitCount {
            class: GADGETS,
            source: UNITS_ESTIMATED,
            amount: 9_000_000,
        },
    ];
    assert_eq!(r.money.checkpoint(&ctx(1), &estimate), Checkpoint::Continue);
    assert!(
        capture.take().is_empty(),
        "an estimate never bills: no item"
    );
    assert_eq!(held_cells(&r.g, &buckets), before, "no cell moved");
    end_held(&r, 1, Held::Live);
    for (_, tail) in tails(capture.take()) {
        assert!(usage_of([&tail]).is_empty(), "nothing left for the end");
    }
    assert_eq!(
        bills(&held_cells(&r.g, &buckets)),
        billed(&buckets, 1, 1, (1_000_000, 0)),
        "the old path's bill: one request, one fee and the one widget reported"
    );
}

#[tokio::test]
async fn two_sessions_on_one_key_interleaved_each_tail_their_own_totals() {
    let a = [(1_000_000u64, 0u64), (3_000_000, 1), (3_000_000, 2_000_000)];
    let b = [
        (500_000u64, 500_000u64),
        (500_000, 900_000),
        (7_000_000, 900_000),
    ];
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    open_held(&r, 2, Held::Opened);
    // Each step's tails are taken right after it, so each is its session's (a running report's
    // tail-only item names no unit).
    let mut by_unit: BTreeMap<u64, Vec<MoneyTail>> = BTreeMap::new();
    let mut step = |unit: u64| {
        let built = tails(capture.take());
        by_unit
            .entry(unit)
            .or_default()
            .extend(built.into_iter().map(|(_, tail)| tail));
    };
    for at in 0..3 {
        let _ = r.money.checkpoint(&ctx(1), &report(a[at].0, a[at].1));
        step(1);
        let _ = r.money.checkpoint(&ctx(2), &report(b[at].0, b[at].1));
        step(2);
    }
    end_held(&r, 2, Held::Opened);
    step(2);
    end_held(&r, 1, Held::Live);
    step(1);
    let all: Vec<MoneyTail> = by_unit.values().flatten().cloned().collect();
    on_every_bucket(
        &usage_of(by_unit[&1].iter()),
        &buckets,
        &named(a[2].0, a[2].1),
        "session 1",
    );
    on_every_bucket(
        &usage_of(by_unit[&2].iter()),
        &buckets,
        &named(b[2].0, b[2].1),
        "session 2",
    );
    let folded: BTreeMap<CellKey, i128> = fold(all.iter())
        .expect("folds")
        .cells()
        .map(|(k, n)| (k.clone(), n))
        .collect();
    let cells = held_cells(&r.g, &buckets);
    assert_eq!(folded, cells, "the tails are the cells");
    let both = (a[2].0 + b[2].0, a[2].1 + b[2].1);
    assert_eq!(
        bills(&cells),
        billed(&buckets, 2, 2, both),
        "the old path's bill: two requests, two fees, 10 widgets and 2.9 gadgets on every bucket"
    );
    let meters = pending(&r.g);
    assert_eq!(
        metered_usage(&meters),
        named(both.0, both.1),
        "the old path's metering usage: both sessions' last reports"
    );
    assert_eq!(
        tails_metering(all.iter()),
        per_identity(&meters),
        "the tails' metering rows are the accumulator's, identity by identity"
    );
}

/// THE RULING ON A LOWERED CLASS. The old path took a running report that lowers a class in place
/// of the last and the end billed the lower figure (usage.rs `SessionUsage::answer` replaces;
/// money.rs `MoneySeam::checkpoint` replaces `Open::last`). Published money cannot be unpublished
/// by a tail, so with sessions publishing the lowering is REFUSED: `Unpriced` (rejected as invalid
/// usage), no item, no cell moved; the session runs on its previous totals and a later report at
/// or above them is taken. BEHAVIOUR CHANGE (doctor -> designer): the end bills the higher
/// published totals where the old path billed the lower.
#[tokio::test]
async fn a_lowered_class_is_refused_counted_and_the_session_runs_on_its_previous_totals() {
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    // THE OLD PATH, LITERAL: the lowered report (2 widgets, 1 gadget) replaced the last, and the
    // end billed it.
    let today = billed(&buckets, 1, 1, (2_000_000, 1_000_000));
    let _ = capture.take();
    let _ = r.money.checkpoint(&ctx(1), &report(3_000_000, 1_000_000));
    assert_eq!(tails(capture.take()).len(), 1);
    let before = held_cells(&r.g, &buckets);
    assert_eq!(
        r.money.checkpoint(&ctx(1), &report(2_000_000, 1_000_000)),
        Checkpoint::Unpriced,
        "a lowered class is rejected as invalid usage"
    );
    assert_eq!(
        r.money.checkpoint(&ctx(1), &report(3_000_000, 1_000_000)),
        Checkpoint::Continue,
        "the session runs on its previous totals: restated, they are taken"
    );
    assert!(capture.take().is_empty(), "no item");
    assert_eq!(held_cells(&r.g, &buckets), before, "no cell moved");
    // A class the session stops naming is a lowering too.
    assert_eq!(
        r.money.checkpoint(&ctx(1), &report(3_000_000, 0)),
        Checkpoint::Unpriced
    );
    assert!(capture.take().is_empty());
    end_held(&r, 1, Held::Live);
    let mut session: Vec<MoneyTail> = Vec::new();
    for (_, tail) in tails(capture.take()) {
        session.push(tail);
    }
    assert!(
        usage_of(session.iter()).is_empty(),
        "the end bills the previous totals: nothing beyond the published"
    );
    let cells = held_cells(&r.g, &buckets);
    assert_ne!(
        bills(&cells),
        today,
        "the behaviour change: the old path billed the lowered figure"
    );
    let units = |cells: &BTreeMap<CellKey, i128>, unit: &str| -> i128 {
        cells
            .iter()
            .filter(|(key, _)| matches!(&key.segment, Segment::Unit { unit: u, .. } if u == unit))
            .map(|(_, n)| *n)
            .sum()
    };
    assert_eq!(units(&cells, "widgets"), 3 * 3_000_000, "3 on 3 buckets");
    assert_eq!(
        bills(&cells),
        billed(&buckets, 1, 1, (3_000_000, 1_000_000)),
        "the previous totals on every bucket"
    );

    // A later report at or above the published totals is taken, and only its delta tails.
    let r = rig().await;
    let buckets = open_held(&r, 2, Held::Live);
    let _ = capture.take();
    let _ = r.money.checkpoint(&ctx(2), &report(3_000_000, 0));
    let _ = r.money.checkpoint(&ctx(2), &report(1_000_000, 0));
    let _ = r.money.checkpoint(&ctx(2), &report(4_000_000, 0));
    let built = tails(capture.take());
    assert_eq!(built.len(), 2, "the lowered report built nothing");
    on_every_bucket(
        &usage_of([&built[1].1]),
        &buckets,
        &named(1_000_000, 0),
        "the delta over the published total",
    );
}

/// One live session on a fresh rig: `published` reported first (when there is one), then a
/// cancel billing `end` and a 2xx settlement. Answers the usage its END tails state, per class
/// (checked the same on every budget-chain bucket): the end's signed remainder.
async fn end_remainder(published: Option<(u64, u64)>, end: (u64, u64)) -> BTreeMap<String, i128> {
    let r = rig().await;
    let capture = capture();
    let buckets = open_held(&r, 1, Held::Live);
    if let Some((widgets, gadgets)) = published {
        let _ = r.money.checkpoint(&ctx(1), &report(widgets, gadgets));
    }
    let _ = capture.take();
    r.money.cancelled(&ctx(1), &cancel_bill(end.0, end.1));
    r.money.settle_end(UnitKey::new(1), 200);
    let ends: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .filter(|(event, _)| is_end(event, 1))
        .map(|(_, tail)| tail)
        .collect();
    let usage = usage_of(ends.iter());
    let Some(first) = usage.values().next().cloned() else {
        return BTreeMap::new();
    };
    on_every_bucket(&usage, &buckets, &first, "the end's remainder");
    first
}

/// THE END'S SIGNED REMAINDER (designer M10-SESSION-END-BELOW-PUBLISHED option 1; replaces B2b's
/// `the_cursor_remainder_is_what_the_end_adds_never_below_zero`, which pinned the old floor at
/// zero): per class, the end's total minus what the running reports published, NEGATIVE where the
/// end bills less (a class the end leaves out returns all of it), zero classes left out. Ported
/// from the cursor's `remainder`/`lowers` (absent on the switch) onto what a session's end tails,
/// and onto `SessionCursor::advance`'s refusal for what lowers.
#[tokio::test]
async fn the_cursor_remainder_is_the_signed_difference_the_end_adds() {
    let counts = |pairs: &[(&str, &str)]| -> BTreeMap<String, Count> {
        pairs
            .iter()
            .map(|(unit, n)| (unit.to_string(), Count::parse(n).expect("exact")))
            .collect()
    };
    assert_eq!(
        end_remainder(None, (2_000_000, 0)).await,
        named(2_000_000, 0),
        "nothing published: the end bills its totals"
    );
    let mut cursor = SessionCursor::new();
    assert_eq!(
        cursor.advance(&counts(&[("widgets", "2"), ("gadgets", "0.5")])),
        Ok(counts(&[("widgets", "2"), ("gadgets", "0.5")]))
    );
    let lowers = |cursor: &SessionCursor, cumulative: BTreeMap<String, Count>| {
        cursor.clone().advance(&cumulative).is_err()
    };
    assert!(!lowers(
        &cursor,
        counts(&[("widgets", "2"), ("gadgets", "0.5")])
    ));
    assert!(lowers(
        &cursor,
        counts(&[("widgets", "1.5"), ("gadgets", "0.5")])
    ));
    assert!(
        lowers(&cursor, counts(&[("widgets", "2")])),
        "a class left out"
    );
    let published = Some((2_000_000, 500_000));
    assert_eq!(
        end_remainder(published, (3_000_000, 500_000)).await,
        signed(1_000_000, 0)
    );
    assert_eq!(
        end_remainder(published, (1_000_000, 750_000)).await,
        signed(-1_000_000, 250_000),
        "a class below the published returns the difference"
    );
    assert_eq!(
        end_remainder(published, (2_000_000, 0)).await,
        signed(0, -500_000),
        "a class the end leaves out returns all it published"
    );
    assert_eq!(
        end_remainder(published, (0, 0)).await,
        signed(-2_000_000, -500_000),
        "an end that bills nothing returns everything published"
    );
}

/// A NEGATIVE METERING CLASS RIDES ONLY A SESSION'S REMAINDER (doctor's ruling): an ordinary row
/// still refuses one; a session's end returns what it published with a signed row (a class that
/// nets to zero leaves the row), the signed row round-trips the codec, and over the session's
/// tails a returned class nets to nothing. Ported from `MoneyTail::add_session_meter` (absent on
/// the switch) onto the tails a session's end hands on.
#[tokio::test]
async fn a_negative_meter_row_rides_only_a_session_remainder() {
    let identity = MeterIdentity::from((
        KEY.to_string(),
        crate::governance::metering_bucket(NOW),
        LANE.to_string(),
        String::new(),
        0,
        GROUP.to_string(),
        String::new(),
    ));
    let row = |pairs: &[(&str, i128)]| MeterDelta {
        pricing: None,
        requests: 0,
        usage_units: pairs
            .iter()
            .map(|(class, n)| (class.to_string(), Count::from_micros(*n)))
            .collect(),
    };
    let mut tail = MoneyTail::new();
    assert!(
        tail.add_meter(identity.clone(), row(&[("widgets", -5)]))
            .is_err(),
        "an ordinary row is never negative"
    );
    assert!(tail.is_empty());
    tail.add_meter(identity, row(&[("widgets", 7)]))
        .expect("ordinary");

    // A live session publishes 2 widgets and 0.25 gadgets; its cancel bills the widgets only.
    let r = rig().await;
    let capture = capture();
    open_held(&r, 1, Held::Live);
    let _ = capture.take();
    let _ = r.money.checkpoint(&ctx(1), &report(2_000_000, 250_000));
    let running: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .map(|(_, tail)| tail)
        .collect();
    r.money.cancelled(&ctx(1), &cancel_bill(2_000_000, 0));
    r.money.settle_end(UnitKey::new(1), 200);
    let end: Vec<MoneyTail> = tails(capture.take())
        .into_iter()
        .filter(|(event, _)| is_end(event, 1))
        .map(|(_, tail)| tail)
        .collect();
    let negative = |delta: &MeterDelta| delta.usage_units.values().any(|n| n.is_negative());
    let returned: Vec<BTreeMap<String, Count>> = end
        .iter()
        .flat_map(|tail| tail.meters().map(|(_, delta)| delta.clone()))
        .filter(|delta| negative(delta))
        .map(|delta| delta.usage_units)
        .collect();
    assert_eq!(
        returned,
        vec![row(&[("gadgets", -250_000)]).usage_units],
        "the end returns the gadgets; widgets netted to zero and left the row"
    );
    let signed_tail = end
        .iter()
        .find(|tail| tail.meters().any(|(_, delta)| negative(delta)))
        .expect("the end's signed tail");
    let mut bytes = Vec::new();
    signed_tail.encode_into(&mut bytes).expect("encodes");
    assert_eq!(
        MoneyTail::decode(&bytes),
        Ok(signed_tail.clone()),
        "round-trips"
    );
    assert_eq!(
        metered_of(running.iter().chain(&end)),
        named(2_000_000, 0),
        "over the session's tails the returned gadgets net to nothing"
    );
}

/// One step of a deterministic generator (xorshift64*): the property runs a fixed set of seeds,
/// so a failure names its seed and reproduces.
fn next(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

/// Every way a held session ends (designer binding 1).
#[derive(Clone, Copy, Debug)]
enum EndKind {
    /// A live session settled 2xx.
    EndLive,
    /// An opened session's `session_ended`, then its settlement.
    EndOpened,
    /// A live session settled 5xx: its usage still bills, its fee is refunded.
    Failed,
    /// A live session cancelled; the far end answered and streamed: the cancel table bills `bill`.
    CancelAnswered,
    /// A live session cancelled before the far end answered: the cancel table bills nothing.
    CancelUnanswered,
    /// A running report lowers a class (refused while sessions publish, taken by the old path),
    /// then the cancel bills the lowered figure (the session's usage view holds it).
    CancelAfterLowered,
    /// A finished live session the port abandons: its last accepted report bills.
    Abandoned,
}

const END_KINDS: [EndKind; 7] = [
    EndKind::EndLive,
    EndKind::EndOpened,
    EndKind::Failed,
    EndKind::CancelAnswered,
    EndKind::CancelUnanswered,
    EndKind::CancelAfterLowered,
    EndKind::Abandoned,
];

/// One random held session: up to six cumulative reports (never lowered, sometimes unchanged,
/// a class sometimes first stated late) and, for a cancel, a bill anywhere from nothing to twice
/// the last report.
fn random_session(seed: u64) -> (Vec<(u64, u64)>, (u64, u64)) {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut reports = Vec::new();
    let (mut widgets, mut gadgets) = (0u64, 0u64);
    for _ in 0..(next(&mut state) % 7) {
        widgets += next(&mut state) % 3_000_000;
        if next(&mut state) % 3 != 0 {
            gadgets += next(&mut state) % 1_500_000;
        }
        reports.push((widgets, gadgets));
    }
    let bill = (
        next(&mut state) % (2 * widgets + 1),
        next(&mut state) % (2 * gadgets + 1),
    );
    (reports, bill)
}

/// Drive one session of `kind` through the plane driver's entry points.
fn drive(r: &Rig, kind: EndKind, reports: &[(u64, u64)], bill: (u64, u64)) -> BTreeSet<String> {
    let held = match kind {
        EndKind::EndOpened => Held::Opened,
        _ => Held::Live,
    };
    let buckets = open_held(r, 1, held);
    for (widgets, gadgets) in reports {
        let _ = r.money.checkpoint(&ctx(1), &report(*widgets, *gadgets));
    }
    match kind {
        EndKind::EndLive | EndKind::EndOpened => end_held(r, 1, held),
        EndKind::Failed => r.money.settle_end(UnitKey::new(1), 502),
        EndKind::CancelAnswered => {
            r.money.cancelled(&ctx(1), &cancel_bill(bill.0, bill.1));
            r.money.settle_end(UnitKey::new(1), 200);
        }
        EndKind::CancelUnanswered => {
            let unanswered = CancelBill {
                far_end_answered: false,
                streamed: false,
                billed: Vec::new(),
                ..cancel_bill(0, 0)
            };
            r.money.cancelled(&ctx(1), &unanswered);
            r.money.settle_end(UnitKey::new(1), 200);
        }
        EndKind::CancelAfterLowered => {
            let last = reports.last().copied().unwrap_or_default();
            let lowered = (last.0 / 2, last.1);
            let _ = r.money.checkpoint(&ctx(1), &report(lowered.0, lowered.1));
            r.money
                .cancelled(&ctx(1), &cancel_bill(lowered.0, lowered.1));
            r.money.settle_end(UnitKey::new(1), 200);
        }
        EndKind::Abandoned => {
            r.money.finished(&ctx(1));
            r.money.abandoned(&ctx(1), Ended::AlreadySettled);
        }
    }
    buckets
}

/// THE OLD PATH'S END BILL OF ONE SESSION, LITERAL BY RULE (what the dark track's "today" run
/// produced for each end kind): the fee stands unless the caller was answered 5xx; the units
/// billed are the last report, the cancel's bill, nothing for an unanswered cancel, or the lowered
/// figure; the usage is metered unless the answer was not delivered (5xx).
fn old_path_bill(
    kind: EndKind,
    reports: &[(u64, u64)],
    bill: (u64, u64),
) -> (i128, (u64, u64), bool) {
    let last = reports.last().copied().unwrap_or_default();
    match kind {
        EndKind::EndLive | EndKind::EndOpened | EndKind::Abandoned => (1, last, true),
        EndKind::Failed => (0, last, false),
        EndKind::CancelAnswered => (1, bill, true),
        EndKind::CancelUnanswered => (1, (0, 0), true),
        EndKind::CancelAfterLowered => (1, (last.0 / 2, last.1), true),
    }
}

/// Metering rows PER IDENTITY, canonical: a class that netted to zero left out, a row that counts
/// nothing left out (a signed remainder can net a published class or row to zero; the old path
/// never had it). Compared identity by identity, never summed across rows.
fn per_identity<'a>(
    rows: impl IntoIterator<Item = (&'a MeterIdentity, &'a MeterDelta)>,
) -> BTreeMap<MeterIdentity, MeterDelta> {
    let mut out = BTreeMap::new();
    for (identity, delta) in rows {
        let mut delta = delta.clone();
        delta.usage_units.retain(|_, n| !n.is_zero());
        if !delta.is_zero() {
            out.insert(identity.clone(), delta);
        }
    }
    out
}

/// The metering rows `tails` fold to, per identity.
fn tails_metering<'a>(
    tails: impl Iterator<Item = &'a MoneyTail>,
) -> BTreeMap<MeterIdentity, MeterDelta> {
    per_identity(fold(tails).expect("folds").meters())
}

/// THE INVARIANT (designer binding 1), by property over random report sequences and every end
/// kind: the sum of ALL of a session's tails (its admission, every running report's delta, the
/// end's SIGNED remainder) is exactly the old path's end bill (stated by rule, literal per end
/// kind), per cell, to the micro-unit; the cells and the metering the publishing path leaves are
/// its tails'; and nothing is left below zero (the remainder only returns what the same session
/// published, designer binding 2).
#[tokio::test]
async fn the_tails_of_a_session_sum_to_today_s_end_bill_for_every_random_report_sequence_and_end_kind(
) {
    for seed in 0..12u64 {
        for kind in END_KINDS {
            let (reports, bill) = random_session(seed);
            let what = format!("seed {seed}, {kind:?}, reports {reports:?}, bill {bill:?}");
            let (fees, units, metered) = old_path_bill(kind, &reports, bill);

            let r = rig().await;
            let capture = capture();
            let buckets = drive(&r, kind, &reports, bill);
            let all: Vec<MoneyTail> = tails(capture.take())
                .into_iter()
                .map(|(_, tail)| tail)
                .collect();
            let folded: BTreeMap<CellKey, i128> = fold(all.iter())
                .expect("folds")
                .cells()
                .map(|(k, n)| (k.clone(), n))
                .collect();
            let cells = held_cells(&r.g, &buckets);
            assert_eq!(
                bills(&folded),
                billed(&buckets, 1, fees, units),
                "{what}: the tails sum to the old path's bill"
            );
            assert_eq!(folded, cells, "{what}: the tails are the cells");
            let meters = pending(&r.g);
            assert_eq!(
                tails_metering(all.iter()),
                per_identity(&meters),
                "{what}: the tails' metering rows are the accumulator's, identity by identity"
            );
            assert_eq!(
                metered_usage(&meters),
                if metered {
                    named(units.0, units.1)
                } else {
                    BTreeMap::new()
                },
                "{what}: the old path's metering usage"
            );
            assert!(
                meters
                    .values()
                    .all(|row| row.usage_units.values().all(|n| !n.is_negative())),
                "{what}: nothing below zero: no clamp bites"
            );
            drop(capture);
        }
    }
}
