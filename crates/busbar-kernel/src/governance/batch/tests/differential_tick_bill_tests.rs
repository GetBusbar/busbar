// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TICK-SHAPED DIFFERENTIAL BILL (designer 1A freeze bar point 9; SW-DIFF 15:45 BLOCKER 2 and
//! CHANGES 4 and 5; THE SWITCH piece SW-DIFF2). Two jobs:
//!
//! 1. A DOUBLE BILL IS CAUGHT. The node's real housekeeping tick
//!    ([`crate::governance::run_budget_flusher`], the very loop the root spawns: before the flip it
//!    runs `flush_unit_checkpoints`, `flush_budgets`, `flush_metering` every interval and the final
//!    flushes at its stop) runs BESIDE the money writer (MW's `MoneyWriter`, committing every tail
//!    the seam built as the node's own rows), the tick first, then the writer, as a process runs
//!    them. The bill that leaves must equal the bill of the money writer alone, read back through
//!    THE ONE READER after each process. While the old flushes still write (before the flip) both
//!    paths write one ledger and the test is RED, naming every cell billed twice; once the tick
//!    writes no money (the flip) it is GREEN.
//! 2. THE WHOLE BILL IS PINNED, as a literal table of every cell (bucket, window, plain or dated
//!    row, lane, counter) and every metering row (identity, counter) the one reader returns, plus
//!    the priced money the production budget read derives from what was stored.
//! 3. THE COLD PATH ACROSS TICKS (freeze blocker 7, on the tip): the money writer commits the
//!    process's tails over several writer ticks between the housekeeping tick's passes, then ticks
//!    with nothing handed: every tail commits once, and the bill is the writer-alone bill and the
//!    whole pinned bill.
//!
//! THE TRAFFIC (made-up units: widgets, gadgets) on a PRICED rate card (widgets 400 and gadgets
//! 1000 micro-units each, a flat fee of 2 minor units, a money budget beside the requests limit),
//! through the plane driver's real money seam (`PlaneMoney`) as the root drives it:
//! - process 1 (node 1): unit 1 delivered (1.5 widgets, 1 gadget); unit 2 served, answered 502
//!   (0.5 widgets kept, fee refunded, request kept); unit 3 refused before it was served (request
//!   released, fee refunded); unit 4 a REAL SESSION (opened on the unit, three cumulative running
//!   reports, ended, then settled 2xx: the end bills the last report, 4 widgets and 2 gadgets);
//!   unit 5 counts served in another DATED rate era (an exact rate entry, 0.25 widgets); unit 6
//!   OPEN ACROSS THE RESTART (admitted, served, one running report of 5 widgets, never ended);
//! - the process persists its money, then DIES: nothing of it runs again, and what it built after
//!   its last batch (the open unit's money, in memory only) is lost with it;
//! - process 2 (node 2, writer taken over) hydrates and delivers units of 1 widget until the
//!   group's requests limit REFUSES one; then persists its money;
//! - process 3 boots on the result and reads the money the bill prices to.
//!
//! The open unit bills NOTHING (designer ruling M10-RT-FINDINGS B, 24 Nov 14:06: an admission's
//! charge lives in memory and is never durable before its unit's outcome; the cold path nets it
//! into the unit's one end tail): its request, its fee and its running report are all gone with
//! the dead process, and the restarted node admits exactly what the committed units left of the
//! limit. In kernel tests no dated rate history is installed, so every era prices at the live rate
//! card; the dated era keeps its own cohort and metering row.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::caps::OriginKind;
use busbar_contract::count::Count;
use busbar_contract::measurement::{UnitCount, UNITS_REPORTED_MICROS};
use busbar_contract::persistence::PersistenceBackend;
use busbar_contract::records::UsageLedger;
use busbar_contract::UnitKey;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra, UnitRate};
use tokio::time::Instant;

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId, TickEnd};
use crate::governance::batch::{bucket_totals, metering_totals, seam, Built, MoneyTail};
use crate::governance::{
    cohort_lane, cohort_tag, metering_bucket, BudgetEra, GovState, VirtualKey, ERA_FEE_UNIT,
};
use crate::persistence::facade::CoreStore;
use crate::plane_driver::{EndPost, FeeRefund, MoneySeam, PlaneMoney, UnitEnd, UnitMoney};
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};

/// TODAY, read once per test process from the real clock (designer 1A SW-DIFF2 CHANGE 2): the
/// tick's boot purge prunes usage windows past the horizon by the REAL clock, so a fixed date in the
/// past would let process 2's purge delete process 1's rows and the test go red for the wrong
/// reason. Every run of the binary shares the one value, so the writer-alone run and the tick run
/// charge the same windows.
fn now() -> u64 {
    static NOW: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *NOW.get_or_init(crate::store::now)
}
const LANE: &str = "widget-lane";
const PROVIDER: &str = "widget-works";
const GROUP: &str = "widgets";
const KEY: &str = "vk_widgets_tick";
const WIDGETS: &str = "widgets";
const GADGETS: &str = "gadgets";
/// The group's requests limit per day.
const LIMIT: u64 = 6;
/// The group's money budget per day, in minor units (far above the traffic: it prices, never
/// refuses).
const BUDGET_MINOR: u64 = 100;
/// The flat fee per billable request, in minor units.
const FEE_MINOR: i64 = 2;
/// Micro-units in one minor unit (`NANOS_PER_CENT` over `NANOS_PER_MICRO`).
const MICROS_PER_MINOR: i64 = 10_000;
/// The rate card's prices, in micro-units per unit.
const WIDGET_MICROS: u64 = 400;
const GADGET_MICROS: u64 = 1_000;
/// Requests process 1 leaves on the group's window: units 1, 2 and 4 (unit 3 was released; the
/// open unit 6 never ended, so its admission never became durable).
const FIRST_REQUESTS: u64 = 3;
const SESSION_UNIT: u64 = 4;
const OPEN_UNIT: u64 = 6;
/// Process 2's first unit id.
const SECOND_UNITS: u64 = 101;
const FIRST_NODE: u64 = 1;
const SECOND_NODE: u64 = 2;
const THIRD_NODE: u64 = 3;
/// The dated rate era of unit 5: an exact rate entry in force from one second before now.
fn dated_era() -> RawRateEra {
    RawRateEra::entry(now() * 1_000 - 1_000, EntryId([9; 12]))
}

fn limit(metric: LimitMetric, amount: u64) -> LimitCfg {
    LimitCfg {
        of: None,
        metric,
        amount,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

/// The priced rates: a rate card pricing both units on the lane, a flat fee, and one daily bucket
/// on the group carrying the requests limit and the money budget.
fn cost() -> Arc<CostBasis> {
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![
                limit(LimitMetric::Requests, LIMIT),
                limit(LimitMetric::Budget, BUDGET_MINOR),
            ],
            ..Default::default()
        },
    )]);
    let rates = crate::config::RateEntryCfg {
        units: BTreeMap::from([
            (
                WIDGETS.into(),
                UnitRate::from_whole_micros(WIDGET_MICROS).expect("a rate"),
            ),
            (
                GADGETS.into(),
                UnitRate::from_whole_micros(GADGET_MICROS).expect("a rate"),
            ),
        ]),
    };
    let card = BTreeMap::from([(LANE.to_string(), rates)]);
    Arc::new(CostBasis::resolve_parts(Some(&card), FEE_MINOR, &groups))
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

fn count(n: &str) -> Count {
    Count::parse(n).expect("an exact count")
}

fn micros(n: &str) -> i128 {
    count(n).micros()
}

/// A running report of `amount` micro-units of class `class` (0 widgets, 1 gadgets).
fn reported(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED_MICROS,
        amount,
    }
}

struct Quiet;
impl EndPost for Quiet {
    fn post(&self, _: &UnitCtx, _: Ended) {}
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

/// One live process: its governance, the plane driver's money over it, and its rates.
struct Process {
    gov: Arc<GovState>,
    money: PlaneMoney,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
}

impl Process {
    async fn over(store: &Arc<CoreStore>, cost: &Arc<CostBasis>, key: &Arc<VirtualKey>) -> Self {
        let gov = Arc::new(
            GovState::new_with_core(Arc::clone(store), None, None)
                .await
                .expect("native Store constructs"),
        );
        let money = PlaneMoney::new(Arc::clone(&gov), Arc::new(Quiet));
        Self {
            gov,
            money,
            cost: Arc::clone(cost),
            key: Arc::clone(key),
        }
    }

    /// Admit unit `unit` and open it on the plane driver, served on the lane by the provider.
    /// `None`: the admission was refused. Answers the (bucket, window) cells the charge reached
    /// and its era.
    fn open(&self, unit: u64) -> Option<(BTreeSet<(String, u64)>, RawRateEra)> {
        let grant = self.gov.try_admit(&self.cost, &self.key, "", now()).ok()?;
        let charge = grant.charge().clone();
        self.money.open_admitted(
            UnitKey::new(unit),
            UnitMoney {
                key: Arc::clone(&self.key),
                cost: Arc::clone(&self.cost),
                member_set: Default::default(),
                lane: LANE.into(),
                classes: Arc::from(vec![WIDGETS.to_string(), GADGETS.to_string()]),
                arrived: now(),
                fee: FeeRefund::CallerStatus,
                charge: Default::default(),
            },
            Arc::new(grant),
        );
        self.money.served(&ctx(unit), LANE, PROVIDER);
        let cells = charge
            .cells
            .iter()
            .map(|(bucket, window)| (bucket.as_str().to_owned(), *window))
            .collect();
        Some((cells, charge.raw_era()))
    }

    fn report(&self, unit: u64, units: &[UnitCount]) {
        let _ = self.money.checkpoint(&ctx(unit), units);
    }
}

/// What process 1's admissions charged: every (bucket, window), and the admission era.
struct Charged {
    buckets: BTreeSet<(String, u64)>,
    era: RawRateEra,
}

/// Process 1's traffic (module doc): units 1 to 6, unit 6 left open.
fn first_process(p: &Process) -> Charged {
    // Unit 1: delivered.
    let (buckets, era) = p.open(1).expect("unit 1 admits");
    p.report(1, &[reported(0, 1_500_000), reported(1, 1_000_000)]);
    p.money.settle_end(UnitKey::new(1), 200);

    // Unit 2: served, answered 502: its counts stay, its fee comes back, its request is kept.
    p.open(2).expect("unit 2 admits");
    p.report(2, &[reported(0, 500_000)]);
    p.money.settle_end(UnitKey::new(2), 502);

    // Unit 3: refused before it was served: its request released, its fee refunded.
    p.open(3).expect("unit 3 admits");
    p.money.settle_end_as(
        UnitKey::new(3),
        UnitEnd {
            caller_status: 403,
            cut: false,
            refused_unspent: true,
        },
    );

    // Unit 4: a session: three cumulative running reports, then its end bills the last, once.
    p.open(SESSION_UNIT).expect("the session admits");
    p.money
        .session_opened(&ctx(SESSION_UNIT))
        .expect("the unit opens a session");
    p.report(SESSION_UNIT, &[reported(0, 1_000_000)]);
    p.report(
        SESSION_UNIT,
        &[reported(0, 2_500_000), reported(1, 1_000_000)],
    );
    p.report(
        SESSION_UNIT,
        &[reported(0, 4_000_000), reported(1, 2_000_000)],
    );
    p.money.session_ended(&ctx(SESSION_UNIT));
    p.money.settle_end(UnitKey::new(SESSION_UNIT), 200);

    // Unit 5: counts served in another dated rate era.
    p.gov
        .record_counts_served_in_era(
            &p.cost,
            &p.key,
            "",
            LANE,
            Some(PROVIDER),
            &BTreeMap::from([(WIDGETS.to_owned(), count("0.25"))]),
            now(),
            dated_era(),
        )
        .expect("served in the dated era");

    // Unit 6: open across the restart: admitted, served, one running report, never ended.
    p.open(OPEN_UNIT).expect("the open unit admits");
    p.report(OPEN_UNIT, &[reported(0, 5_000_000)]);

    Charged { buckets, era }
}

/// The restarted process's traffic: delivered units of 1 widget until the group's requests limit
/// refuses one. Answers how many were admitted.
fn second_process(p: &Process) -> u64 {
    let mut admitted = 0u64;
    while p.open(SECOND_UNITS + admitted).is_some() {
        let unit = SECOND_UNITS + admitted;
        p.report(unit, &[reported(0, 1_000_000)]);
        p.money.settle_end(UnitKey::new(unit), 200);
        admitted += 1;
        assert!(admitted <= LIMIT, "the requests limit never refused");
    }
    admitted
}

/// The key the hydrates read from the Store.
async fn admin(store: &CoreStore, key: &VirtualKey) {
    store
        .identity()
        .put_key(key)
        .await
        .expect("the key persists");
}

/// A process restart: the dead process's Store handle is fenced and a new one takes the writer.
async fn restart(backend: &Arc<dyn PersistenceBackend>, dead: &Arc<CoreStore>) -> Arc<CoreStore> {
    let live = crate::writer_takeover::started_over(Arc::clone(backend)).await;
    crate::writer_takeover::take_over(&live, dead.authority().expect("the dead writer"))
        .await
        .expect("the restarted process takes the writer over");
    live
}

/// Every tail the seam built, each with its caller's handle (in build order).
fn tails(built: Vec<Built>) -> Vec<(TailId, MoneyTail)> {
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
    tails
}

/// A fresh node's money writer over `store`.
async fn open_writer(store: &Arc<CoreStore>, node: u64) -> MoneyWriter {
    let latch = MoneyLatch::new(1 << 20, Instant::now());
    MoneyWriter::open(Arc::clone(store), node, latch)
        .await
        .expect("a fresh node opens its money writer")
}

/// MW's money writer: every tail the seam built, committed as `node`'s own rows in one tick.
async fn commit(store: &Arc<CoreStore>, node: u64, built: Vec<Built>) {
    let mut writer = open_writer(store, node).await;
    let outcome = writer.tick(tails(built)).await;
    assert_eq!(outcome.end, TickEnd::Applied, "{outcome:?}");
    assert!(outcome.refused.is_empty(), "no tail refused: {outcome:?}");
}

/// How a process persists its money.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Persist {
    /// The money writer alone (the cold path as its piece built it).
    Writer,
    /// THE PROCESS AS IT RUNS: the real housekeeping tick for a few intervals, then the money
    /// writer, then the tick's stop (its final pass).
    TickThenWriter,
    /// THE COLD PATH ACROSS TICKS (FX-B7, freeze blocker 7): the real housekeeping tick runs, and
    /// between its passes ONE money writer commits the process's tails over two writer ticks (the
    /// first half, then the rest, in build order), then ticks twice more with nothing handed; then
    /// the tick's stop. Every tail commits exactly once, in the writer tick it was handed to; the
    /// empty ticks commit no batch and leave the watermark where it was.
    AcrossTicks,
}

/// Drive the real housekeeping tick until `whole` more of its interval passes ran whole, counted
/// through its hook (its Nth call is the start of pass N, so pass N - 1 ran every rider). The
/// deadline only stops a hung tick; it never stands for a pass.
async fn passes<F: Future<Output = ()>>(
    tick: &mut Pin<&mut F>,
    entered: &AtomicU64,
    pass: &tokio::sync::Notify,
    whole: u64,
) {
    let until = entered.load(Ordering::SeqCst).max(1) + whole;
    let interval = Duration::from_millis(crate::limits::usage_flush_interval_ms());
    let run = async {
        while entered.load(Ordering::SeqCst) < until {
            tokio::select! {
                () = tick.as_mut() => panic!("the tick ran until it was stopped, yet it ended"),
                () = pass.notified() => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(60).max(interval * 40), run)
        .await
        .expect("the tick's interval passes run");
}

/// THE COLD PATH ACROSS TICKS ([`Persist::AcrossTicks`]): one writer for `node`, the tails over two
/// writer ticks with housekeeping passes between them, then two writer ticks with nothing handed.
async fn across_ticks<F: Future<Output = ()>>(
    store: &Arc<CoreStore>,
    node: u64,
    built: Vec<Built>,
    tick: &mut Pin<&mut F>,
    entered: &AtomicU64,
    pass: &tokio::sync::Notify,
) {
    let mut rest = tails(built);
    assert!(
        rest.len() >= 2,
        "the process built tails for two writer ticks: {}",
        rest.len()
    );
    let first: Vec<(TailId, MoneyTail)> = rest.drain(..rest.len() / 2).collect();
    let mut writer = open_writer(store, node).await;
    let mut watermark = writer.watermark();
    for (at, handed) in [first, rest].into_iter().enumerate() {
        let ids: BTreeSet<TailId> = handed.iter().map(|(id, _)| *id).collect();
        let outcome = writer.tick(handed).await;
        assert_eq!(
            outcome.end,
            TickEnd::Applied,
            "writer tick {at}: {outcome:?}"
        );
        assert!(
            outcome.refused.is_empty(),
            "writer tick {at}: no tail refused: {outcome:?}"
        );
        assert_eq!(
            outcome.committed.len(),
            ids.len(),
            "writer tick {at} commits each tail it was handed once: {outcome:?}"
        );
        assert_eq!(
            outcome.committed.iter().copied().collect::<BTreeSet<_>>(),
            ids,
            "writer tick {at} commits exactly the tails it was handed: {outcome:?}"
        );
        assert_eq!(
            outcome.watermark.seq,
            watermark.seq + u64::from(outcome.chunks),
            "writer tick {at}: every applied batch advances the watermark by one: {outcome:?}"
        );
        watermark = outcome.watermark;
        passes(tick, entered, pass, 2).await;
    }
    for at in 2..4 {
        let outcome = writer.tick(Vec::<(TailId, MoneyTail)>::new()).await;
        assert_eq!(
            outcome.end,
            TickEnd::Applied,
            "writer tick {at}: {outcome:?}"
        );
        assert_eq!(
            (outcome.chunks, outcome.committed.len(), outcome.watermark),
            (0, 0, watermark),
            "writer tick {at}, with nothing handed, commits nothing again: {outcome:?}"
        );
        passes(tick, entered, pass, 1).await;
    }
    assert_eq!(writer.pending(), 0, "the writer holds no tail");
    assert_eq!(writer.watermark(), watermark);
}

async fn persist(
    store: &Arc<CoreStore>,
    node: u64,
    p: &Process,
    cold: &seam::Capture,
    how: Persist,
) {
    if how == Persist::Writer {
        commit(store, node, cold.take()).await;
        return;
    }
    let (stop, stopped) = tokio::sync::broadcast::channel::<()>(1);
    // The tick's own hook (the core watch's rider slot) counts its interval passes (designer 1A
    // SW-DIFF2 CHANGE 1: no real-clock wait stands for a pass). The loop calls it at the start of
    // every interval pass, before that pass's flushes, so its Nth call proves N - 1 whole passes ran.
    let entered = Arc::new(AtomicU64::new(0));
    let pass = Arc::new(tokio::sync::Notify::new());
    let hook: crate::core_watch::Tick = {
        let (entered, pass) = (Arc::clone(&entered), Arc::clone(&pass));
        Box::new(move || {
            entered.fetch_add(1, Ordering::SeqCst);
            pass.notify_one();
        })
    };
    let mut tick = std::pin::pin!(crate::governance::run_budget_flusher(
        Arc::clone(&p.gov),
        stopped,
        None,
        None,
        Some(hook),
    ));
    // Drive the tick until its fourth pass begins: passes one to three ran every flush the loop
    // runs.
    passes(&mut tick, &entered, &pass, 3).await;
    let whole = entered.load(Ordering::SeqCst).saturating_sub(1);
    assert!(
        whole >= 3,
        "at least three whole interval passes of the tick ran before the writer, counted through \
         its hook: {whole}"
    );
    if how == Persist::AcrossTicks {
        across_ticks(store, node, cold.take(), &mut tick, &entered, &pass).await;
    } else {
        commit(store, node, cold.take()).await;
    }
    stop.send(()).expect("the tick listens for its stop");
    tick.await;
}

/// A process dies: nothing of it runs again. What it built after its last batch (here: the open
/// unit's money, released as its in-memory state goes) is never committed by anyone.
fn die(p: Process, cold: &seam::Capture) {
    drop(p);
    drop(cold.take());
}

/// (bucket, window, "plain" | "dated", lane, counter): requests and the fee base are whole counts
/// on lane ""; a unit's count (and a dated era's fee base) is exact micro-units. Zeros left out.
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
}

/// Read `store` back through the one reader: every bucket-window the traffic charged, and the
/// day's metering.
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
    let rows = metering_totals(store, metering_bucket(now()))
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

/// The money a bucket's budget read derives (`GovState::budget_state` of a process booted on the
/// stored bill): (bucket, spend micros at the current rate card, micros remaining under its cap).
type Priced = BTreeSet<(String, i64, Option<i64>)>;

/// One path's run of the traffic.
struct Run {
    /// The bill after process 1 died (node 1's money only).
    first: Bill,
    /// The bill after process 2 (both nodes).
    bill: Bill,
    /// Units the restarted process admitted before the limit refused one.
    admitted: u64,
    era: RawRateEra,
    buckets: BTreeSet<(String, u64)>,
    priced: Priced,
}

/// Every key where two tables differ: (key, left, right).
fn differences<K: Ord + Clone>(
    left: &BTreeMap<K, i128>,
    right: &BTreeMap<K, i128>,
) -> Vec<(K, i128, i128)> {
    let keys: BTreeSet<&K> = left.keys().chain(right.keys()).collect();
    keys.into_iter()
        .filter_map(|at| {
            let (l, r) = (
                left.get(at).copied().unwrap_or(0),
                right.get(at).copied().unwrap_or(0),
            );
            (l != r).then(|| (at.clone(), l, r))
        })
        .collect()
}

/// THE DOUBLE-BILL CHECK at one point of the run: the bill with the real tick beside the money
/// writer equals the bill of the money writer alone, per cell and per metering row.
fn assert_billed_once(stage: &str, writer: &Bill, ticked: &Bill) {
    let cells = differences(&writer.cells, &ticked.cells);
    let meters = differences(&writer.meters, &ticked.meters);
    assert!(
        cells.is_empty() && meters.is_empty(),
        "DOUBLE BILL {stage}: the node's housekeeping tick wrote money beside the money writer, so \
         both paths wrote one ledger. Cells (cell, writer alone, tick + writer): {cells:#?}; \
         metering rows (row, writer alone, tick + writer): {meters:#?}"
    );
}

/// One run of the traffic (module doc), persisted `how`. With `against` (the writer-alone run)
/// the bill is checked against it after each process, before the run goes on.
async fn run(how: Persist, against: Option<&Run>) -> Run {
    let (cost, key) = (cost(), key());
    let cold = seam::capture();
    let backend = crate::real_store::native_backend().await;

    let first = crate::writer_takeover::started_over(Arc::clone(&backend)).await;
    admin(&first, &key).await;
    let p = Process::over(&first, &cost, &key).await;
    let charged = first_process(&p);
    persist(&first, FIRST_NODE, &p, &cold, how).await;
    die(p, &cold);
    let first_bill = bill(&first, &charged.buckets).await;
    if let Some(writer) = against {
        assert_billed_once("after process 1 (node 1)", &writer.first, &first_bill);
    }

    let second = restart(&backend, &first).await;
    let p = Process::over(&second, &cost, &key).await;
    p.gov
        .hydrate_node_budgets(&cost, SECOND_NODE, now())
        .await
        .expect("the restarted process hydrates as a fresh node");
    let admitted = second_process(&p);
    persist(&second, SECOND_NODE, &p, &cold, how).await;
    die(p, &cold);

    let third = restart(&backend, &second).await;
    let final_bill = bill(&third, &charged.buckets).await;
    if let Some(writer) = against {
        assert_billed_once("after process 2 (nodes 1 and 2)", &writer.bill, &final_bill);
        assert_eq!(
            admitted, writer.admitted,
            "the limit refuses at the same admission with the tick beside the writer"
        );
    }
    let gov = GovState::new_with_core(Arc::clone(&third), None, None)
        .await
        .expect("native Store constructs");
    gov.hydrate_node_budgets(&cost, THIRD_NODE, now())
        .await
        .expect("a process boots on the bill");
    let priced = gov
        .budget_state(&cost, &key, now())
        .into_iter()
        .filter(|state| state.unit.is_none() && state.bucket_id.starts_with("group:"))
        .map(|state| {
            (
                state.bucket_id,
                state.spend_micros_at_current_rate,
                state.remaining_micros,
            )
        })
        .collect();
    drop(gov);
    drop(cold);
    Run {
        first: first_bill,
        bill: final_bill,
        admitted,
        era: charged.era,
        buckets: charged.buckets,
        priced,
    }
}

/// THE WHOLE PINNED BILL (module doc), derived from the traffic. Every bucket the admissions
/// charged holds the same counts.
fn pinned(run: &Run) -> Bill {
    let admitted = BudgetEra::at(run.era, now());
    let dated = BudgetEra::at(dated_era(), now());
    let mut cells = BTreeMap::new();
    for (bucket, window) in &run.buckets {
        let mut put = |row: &'static str, lane: &str, counter: &str, n: i128| {
            cells.insert(
                (
                    bucket.clone(),
                    *window,
                    row,
                    lane.to_owned(),
                    counter.to_owned(),
                ),
                n,
            );
        };
        // Requests: units 1, 2 and 4, then the restarted process's three (unit 3 released, the
        // open unit 6 never durable).
        put("plain", "", "requests", 6);
        // The fee base: units 1 and 4, then three (unit 2 refunded at 502, unit 3 refused).
        put("plain", "", "billable_requests", 5);
        // Widgets on the lane, every era: 1.5 + 0.5 + 4 (the session) + 0.25 (dated) + 3 x 1.
        put("plain", LANE, WIDGETS, micros("9.25"));
        // Gadgets: 1 + 2 (the session).
        put("plain", LANE, GADGETS, micros("3"));
        // The admission era's fee base, its dated fee lane in micro-units.
        put("dated", &cohort_tag(admitted), ERA_FEE_UNIT, micros("5"));
        // The admission era's cohort: every settled unit's counts.
        put("dated", &cohort_lane(admitted, LANE), WIDGETS, micros("9"));
        put("dated", &cohort_lane(admitted, LANE), GADGETS, micros("3"));
        // The other dated era: unit 5's 0.25 widgets.
        put("dated", &cohort_lane(dated, LANE), WIDGETS, micros("0.25"));
    }
    let meter = |era: RawRateEra, counter: &str| {
        (
            KEY.to_owned(),
            LANE.to_owned(),
            PROVIDER.to_owned(),
            era.effective_from,
            GROUP.to_owned(),
            era.entry_id
                .map(|id| id.metering_version())
                .unwrap_or_default(),
            counter.to_owned(),
        )
    };
    let meters = BTreeMap::from([
        // The admission era's row: the delivered units' requests (1, the session 4, and the
        // three), every class settled in it (502's 0.5 widgets included). Its fee base is the
        // same 5: every metering row carries billable_requests = requests, the cell table's
        // plain billable_requests above.
        (meter(run.era, "requests"), 5),
        (meter(run.era, "billable_requests"), 5),
        (meter(run.era, WIDGETS), micros("9")),
        (meter(run.era, GADGETS), micros("3")),
        // The dated era's row: unit 5's classes, no request.
        (meter(dated_era(), WIDGETS), micros("0.25")),
    ]);
    Bill { cells, meters }
}

/// The money the pinned bill prices to on the group's bucket: every count at the live rate card,
/// every billable request at the flat fee; and what is left under the money budget.
fn pinned_priced(run: &Run) -> Priced {
    let widgets = i64::try_from(micros("9.25")).expect("small")
        * i64::try_from(WIDGET_MICROS).expect("small")
        / 1_000_000;
    let gadgets = i64::try_from(micros("3")).expect("small")
        * i64::try_from(GADGET_MICROS).expect("small")
        / 1_000_000;
    let fees = 5 * FEE_MINOR * MICROS_PER_MINOR;
    let spend = widgets + gadgets + fees;
    assert_eq!(spend, 106_700, "3 700 + 3 000 + 100 000 micro-units");
    let cap = i64::try_from(BUDGET_MINOR).expect("small") * MICROS_PER_MINOR;
    run.buckets
        .iter()
        .filter(|(bucket, _)| bucket.starts_with("group:"))
        .map(|(bucket, _)| (bucket.clone(), spend, Some(cap - spend)))
        .collect()
}

/// THE WHOLE BILL, every cell and every metering row, equals the pinned table; the restarted node
/// admitted what the committed units left of the limit; the stored bill prices to the pinned money.
fn assert_whole(run: &Run) {
    assert_eq!(
        run.buckets.len(),
        2,
        "the key's own bucket and the group's: {:?}",
        run.buckets
    );
    let pinned = pinned(run);
    let cells = differences(&pinned.cells, &run.bill.cells);
    let meters = differences(&pinned.meters, &run.bill.meters);
    assert!(
        cells.is_empty() && meters.is_empty(),
        "the bill read back differs from the pinned table. Cells (cell, pinned, read): {cells:#?}; \
         metering rows (row, pinned, read): {meters:#?}; the whole bill read: {:#?}",
        run.bill
    );
    assert_eq!(run.bill, pinned);
    assert_eq!(
        run.admitted,
        LIMIT - FIRST_REQUESTS,
        "after the restart the limit admits only what the committed units left of it, then \
         refuses (the open unit's admission died with its process)"
    );
    assert_eq!(
        run.priced,
        pinned_priced(run),
        "the stored bill prices to the pinned money (bucket, spend, remaining)"
    );
}

/// THE FLIP'S LAST RED-TO-GREEN (designer 1A SW-DIFF BLOCKER 2): the process as it runs, the real
/// housekeeping tick and then the money writer, bills exactly what the money writer alone bills,
/// after each process; and that is the whole pinned bill. RED while the tick's old flushes still
/// write the shared cells and metering rows beside the writer (both paths on one ledger: every
/// cell billed twice); GREEN once the tick writes no money.
#[tokio::test]
async fn differential_the_real_tick_beside_the_money_writer_bills_once_through_a_real_store() {
    let writer = run(Persist::Writer, None).await;
    let ticked = run(Persist::TickThenWriter, Some(&writer)).await;
    assert_whole(&ticked);
}

/// THE WHOLE BILL (designer 1A SW-DIFF CHANGES 4 and 5): a priced era, a real session and a unit
/// open across a restart, through the money writer and a real Store, read back by the one reader
/// and priced by the budget read: every cell and every metering row pinned.
#[tokio::test]
async fn differential_the_whole_bill_with_a_session_and_a_unit_open_across_a_restart_is_pinned() {
    let run = run(Persist::Writer, None).await;
    assert_whole(&run);
}

/// THE WHOLE-BILL PIN ON THE COLD PATH, ACROSS TICKS (FX-B7, freeze blocker 7: the tip's half of
/// the bar, the old path being deleted). The process as it runs on the cold path, its money writer
/// committing over several writer ticks between the real housekeeping tick's passes and then
/// ticking with nothing to commit, bills exactly what the money writer alone bills, after each
/// process: every tail once, nothing billed twice. And that is the whole pinned bill, through a
/// real Store, read back by the one reader and priced by the budget read.
#[tokio::test]
async fn differential_the_cold_path_across_ticks_bills_the_whole_pinned_bill_once_through_a_real_store(
) {
    // The double-bill check runs inside the second run, after each process, before any pin.
    let writer = run(Persist::Writer, None).await;
    let across = run(Persist::AcrossTicks, Some(&writer)).await;
    assert_whole(&writer);
    assert_whole(&across);
}
