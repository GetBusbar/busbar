// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SUPPORT FOR THE PORTED MONEY ASSERTIONS (M10 DEL, port first). The custody suites that D1-D5
//! delete (MONEY-COLD-PATH-DELETION section 4) carry money assertions the cold path must keep. They
//! are ported here against the batch API that survives the deletion: the tail ([`MoneyTail`]), the
//! pure fold (`fold`), the per-node rows (`node_cells`), the seam's capture and THE REAL MONEY
//! WRITER. Nothing here names the custody book, recovery, fee-debt flights or metering flights, so
//! these files outlive D1-D5 unchanged.
//!
//! [`Node`] is a handle on the SHIPPING money commit (M10 MW [`MoneyWriter`], designer CHANGE
//! 14:25 item A): `Node::fresh` opens the writer (the fresh-node take of its watermark row) and
//! `Node::flush` is ONE `MoneyWriter::tick`. Nothing in the harness builds a candidate, guesses a
//! head or decides an outcome: lost replies, unknown answers, resends and restarts are the
//! writer's own, against faults injected BELOW the store facade ([`Faults`], the same shape as
//! commit_tests.rs). A restart is a new `CoreStore` over the same backend and a FRESH node id.
//! Every money assertion reads the Store, never the writer's memory. Made-up units: widgets and
//! gadgets.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::caps::OriginKind;
use busbar_contract::count::Count;
use busbar_contract::measurement::UnitCount;
use busbar_contract::measurement::{UNITS_REPORTED, UNITS_REPORTED_MICROS};
use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, ExpectedValue, Failure,
    Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::UnitKey;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{
    read_watermark, usage_cell, MoneyCommitError, MoneyLatch, MoneyWriter, TailId, TickEnd,
    TickOutcome, Watermark, MONEY_WATERMARK,
};
use crate::governance::batch::seam::Built;
use crate::governance::batch::{CellKey, MeterDelta, MoneyTail, Segment, TailEvent};
use crate::governance::{cohort_tag, metering_bucket, BudgetEra, FeeCharge, GovState};
use crate::governance::{MeterIdentity, VirtualKey};
use crate::off_path::governance::persistence::node_cells::{
    read_bucket, read_metering, Counter, MeterCell, UsageCell,
};
use crate::persistence::facade::CoreStore;
use crate::plane_driver::{EndPost, FeeRefund, MoneySeam, PlaneMoney, UnitEnd, UnitMoney};
use crate::real_store::memory_backend::MemoryBackend;
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};

pub(super) const NOW: u64 = 1_700_000_000;
pub(super) const WINDOW: u64 = 86_400 * 19_675;
pub(super) const BUCKET: &str = "group:widgets@day";
pub(super) const LANE: &str = "widget-lane";
pub(super) const GROUP: &str = "widgets";
pub(super) const POOL: &str = "widget-pool";
pub(super) const KEY: &str = "vk_widgets";
/// The provider a served member of [`admit`] was sent to (the source tests' `Some("checkpoint")`).
pub(super) const PROVIDER: &str = "checkpoint";

/// A dated cohort tag (a legacy rate era).
pub(super) fn era_a() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(RawRateEra::legacy(5), NOW)))
}

/// Another dated cohort tag (a rate-card entry era).
pub(super) fn era_b() -> Option<String> {
    Some(cohort_tag(BudgetEra::at(
        RawRateEra::entry(7, EntryId([3; 12])),
        NOW,
    )))
}

pub(super) fn cell(bucket: &str, segment: Segment) -> CellKey {
    CellKey {
        bucket: bucket.into(),
        window: WINDOW,
        segment,
    }
}

pub(super) fn unit(lane: &str, unit: &str, era: Option<String>) -> Segment {
    Segment::Unit {
        lane: lane.into(),
        unit: unit.into(),
        era,
    }
}

pub(super) fn micros(text: &str) -> i128 {
    Count::parse(text).expect("an exact count").micros()
}

pub(super) fn tail_of(cells: &[(CellKey, i128)]) -> MoneyTail {
    let mut tail = MoneyTail::new();
    for (key, delta) in cells {
        tail.add_cell(key.clone(), *delta).expect("a valid cell");
    }
    tail
}

/// A metering identity of `key_id` today (no pricing role: the legacy row).
pub(super) fn meter_identity(key_id: &str, priced_from_ms: u64) -> MeterIdentity {
    meter_identity_at(key_id, metering_bucket(NOW), priced_from_ms, &version_of(1))
}

/// The metering version a rate-card entry prices under (the fee evidence the row key keeps).
pub(super) fn version_of(entry: u8) -> String {
    EntryId([entry; 12]).metering_version()
}

/// A metering identity of `key_id` on `day`, priced under `version` (no selected role: rule a).
pub(super) fn meter_identity_at(
    key_id: &str,
    day: u64,
    priced_from_ms: u64,
    version: &str,
) -> MeterIdentity {
    MeterIdentity {
        common: (
            key_id.into(),
            day,
            LANE.into(),
            "widget-works".into(),
            priced_from_ms,
            GROUP.into(),
            version.into(),
        ),
        role: None,
    }
}

pub(super) fn meter_delta(requests: u64, widgets: &str) -> MeterDelta {
    let mut usage_units = BTreeMap::new();
    if !widgets.is_empty() {
        usage_units.insert("widgets".into(), Count::parse(widgets).expect("exact"));
    }
    MeterDelta {
        pricing: None,
        requests,
        usage_units,
    }
}

/// What the Store holds for one bucket in [`WINDOW`], summed across every node.
pub(super) async fn stored(store: &CoreStore, bucket: &str) -> BTreeMap<UsageCell, i128> {
    stored_at(store, bucket, WINDOW).await
}

/// What the Store holds for one bucket-window, summed across every node.
pub(super) async fn stored_at(
    store: &CoreStore,
    bucket: &str,
    window: u64,
) -> BTreeMap<UsageCell, i128> {
    read_bucket(store, bucket, window)
        .await
        .expect("the store reads the bucket's node rows")
        .sum()
        .expect("the rows sum")
}

/// What the Store holds for today's metering day, summed across every node.
pub(super) async fn stored_meters(store: &CoreStore) -> BTreeMap<MeterCell, i128> {
    stored_meters_on(store, metering_bucket(NOW)).await
}

/// What the Store holds for one metering day, summed across every node.
pub(super) async fn stored_meters_on(store: &CoreStore, day: u64) -> BTreeMap<MeterCell, i128> {
    read_metering(store, day)
        .await
        .expect("the store reads the day's node rows")
        .sum()
        .expect("the rows sum")
}

/// The usage cells `tails` must leave in the Store, each counted once: a PLAIN per-cell sum of
/// every tail's cells (not the production fold, so a fold bug cannot hide behind it).
pub(super) fn expected(tails: &[MoneyTail]) -> BTreeMap<UsageCell, i128> {
    let mut out = BTreeMap::new();
    for tail in tails {
        for (key, delta) in tail.cells() {
            *out.entry(usage_cell(key)).or_default() += *delta;
        }
    }
    out.retain(|_, n| *n != 0);
    out
}

/// A LITERAL expectation: one usage cell of `bucket` in `window`.
pub(super) fn usage_at(
    bucket: &str,
    window: u64,
    lane: &str,
    counter: Counter,
    era: Option<String>,
) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: lane.into(),
        counter,
        era: era.unwrap_or_default(),
    }
}

/// The cells of one bucket only.
pub(super) fn of_bucket(
    cells: &BTreeMap<UsageCell, i128>,
    bucket: &str,
) -> BTreeMap<UsageCell, i128> {
    cells
        .iter()
        .filter(|(cell, _)| cell.bucket == bucket)
        .map(|(cell, n)| (cell.clone(), *n))
        .collect()
}

// ---- THE REAL MONEY WRITER (MW `MoneyWriter`), one per node. ----

/// How one tick of the real writer ended (its [`TickEnd`], without the terminal cases: those,
/// and a tail refused alone, are the `Err` of [`Node::flush`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Flushed {
    /// Everything the writer held is committed (`TickEnd::Applied`).
    Applied,
    /// Not decided applied (a lost reply, an unknown answer, the store refusing before write):
    /// the batch in flight is retained and the next tick drives it first, identical.
    Uncertain,
}

/// The latch the writer runs under (the tests never let it stall).
fn latch() -> Arc<MoneyLatch> {
    MoneyLatch::new(1_000_000, tokio::time::Instant::now())
}

/// Every tail gets a handle unique in the test binary.
fn ids(tails: &[MoneyTail]) -> Vec<(TailId, MoneyTail)> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    tails
        .iter()
        .map(|tail| (TailId(NEXT.fetch_add(1, Ordering::Relaxed)), tail.clone()))
        .collect()
}

/// ONE NODE: the shipping money writer over a real Store.
pub(super) struct Node {
    store: Arc<CoreStore>,
    money: MoneyWriter,
    pub(super) node: u64,
    /// What the last tick did (chunks, committed handles, refusals, end).
    pub(super) last: Option<TickOutcome>,
}

impl Node {
    /// Open the writer of a FRESH node (`MoneyWriter::open`: the take of its watermark row). A new
    /// process is a new node: never the old id.
    pub(super) async fn fresh(store: &Arc<CoreStore>, node: u64) -> Self {
        Self::open(store, node)
            .await
            .expect("a fresh node takes its id")
    }

    /// Open, or the writer's refusal (`NotFresh` for a node id already taken).
    pub(super) async fn open(store: &Arc<CoreStore>, node: u64) -> Result<Self, MoneyCommitError> {
        let money = MoneyWriter::open(Arc::clone(store), node, latch()).await?;
        Ok(Self {
            store: Arc::clone(store),
            money,
            node,
            last: None,
        })
    }

    /// ONE TICK of the real writer with `tails` (the batch in flight from an earlier tick is
    /// driven first, identical). `Err` when the writer went terminal (fenced, refused) or refused
    /// a tail alone.
    pub(super) async fn flush(&mut self, tails: &[MoneyTail]) -> Result<Flushed, String> {
        let outcome = self.money.tick(ids(tails)).await;
        let flushed = if let Some((_, refusal)) = outcome.refused.first() {
            Err(format!("a tail was refused alone: {refusal:?}"))
        } else {
            match &outcome.end {
                TickEnd::Applied => Ok(Flushed::Applied),
                TickEnd::Uncertain(_) => Ok(Flushed::Uncertain),
                TickEnd::Fenced(reason) | TickEnd::Refused(reason) => Err(reason.clone()),
            }
        };
        self.last = Some(outcome);
        flushed
    }

    /// Batches the last tick applied (each advancing the watermark by one).
    pub(super) fn chunks(&self) -> u32 {
        self.last.as_ref().map_or(0, |outcome| outcome.chunks)
    }

    /// The tails this node still holds (queued, or in the batch in flight).
    pub(super) fn carried(&self) -> usize {
        self.money.pending()
    }

    /// The node's committed watermark as the Store holds it.
    pub(super) async fn stored_head(&self) -> Option<Watermark> {
        read_watermark(&self.store, self.node)
            .await
            .expect("the watermark reads")
    }
}

// ---- FAULTS BELOW THE STORE FACADE: only the writer's money batches (they guard on `W`). ----

/// One scripted answer to a money batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reply {
    /// The batch applies; its answer is lost (`Failure::Unknown`).
    Lost,
    /// Nothing applies; the answer is `Failure::Unknown` (the attempt timed out).
    Unknown,
    /// The store answers as itself.
    Pass,
}

/// The memory Store behind a script of answers to money batches, keeping every money batch it
/// was handed. The fresh-node take (a `W` Put under `Absent`) and every other commit pass through.
#[derive(Default)]
pub(super) struct Faults {
    inner: MemoryBackend,
    replies: Mutex<VecDeque<Reply>>,
    sent: Mutex<Vec<PreparedCandidate>>,
}

impl Faults {
    /// Script the next answers to money batches (after the script: the store answers).
    pub(super) fn script(&self, replies: impl IntoIterator<Item = Reply>) {
        self.replies.lock().unwrap().extend(replies);
    }

    /// Each money batch handed to the store, in order: its attempt id and exact fingerprint.
    pub(super) fn sends(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .map(|prepared| format!("{:?} {:?}", prepared.candidate().id, prepared.fingerprint()))
            .collect()
    }

    /// Each money batch handed to the store, in order.
    pub(super) fn sent(&self) -> Vec<PreparedCandidate> {
        self.sent.lock().unwrap().clone()
    }
}

/// A money batch: guarded by `Exact(previous W)` on a watermark row (the take is `Absent`).
fn money_batch(prepared: &PreparedCandidate) -> bool {
    prepared.candidate().predicates.iter().any(|predicate| {
        predicate.address.namespace == MONEY_WATERMARK.0
            && matches!(predicate.expected, ExpectedValue::Exact(_))
    })
}

impl PersistenceBackend for Faults {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        self.inner.max_commit_bytes()
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            if !money_batch(&prepared) {
                return self.inner.commit(prepared, key).await;
            }
            self.sent.lock().unwrap().push(prepared.clone());
            let reply = self.replies.lock().unwrap().pop_front();
            match reply {
                Some(Reply::Unknown) => Err(Failure::Unknown),
                Some(Reply::Lost) => {
                    let _ = self.inner.commit(prepared, key).await?;
                    Err(Failure::Unknown)
                }
                Some(Reply::Pass) | None => self.inner.commit(prepared, key).await,
            }
        })
    }
}

/// A fresh Store over [`Faults`], admitted as a node's boot leaves it (its first start published,
/// so a restart over the same backend registers at once).
pub(super) async fn fault_store() -> (Arc<CoreStore>, Arc<Faults>) {
    let faults = Arc::new(Faults::default());
    let store = restart(&faults).await;
    (store, faults)
}

/// THE RESTART: a new process's Store over the same backend (the old writer and its retained
/// attempt died with the old process).
pub(super) async fn restart(faults: &Arc<Faults>) -> Arc<CoreStore> {
    let backend: Arc<dyn PersistenceBackend> = faults.clone();
    crate::writer_takeover::started_over(backend).await
}

// ---- THE SEAM RIG: today's appliers with the dark seam's capture on (as seam_tests). ----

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

struct Quiet;
impl EndPost for Quiet {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

pub(super) struct Rig {
    pub(super) g: Arc<GovState>,
    pub(super) money: PlaneMoney,
    pub(super) cost: Arc<CostBasis>,
    pub(super) key: Arc<VirtualKey>,
    pub(super) store: Arc<CoreStore>,
}

pub(super) async fn rig() -> Rig {
    let store = crate::real_store::core().await;
    let g = Arc::new(
        GovState::new_with_core(Arc::clone(&store), None, None)
            .await
            .expect("native Store constructs"),
    );
    let money = PlaneMoney::new(g.clone(), Arc::new(Quiet));
    Rig {
        g,
        money,
        cost: cost(),
        key: key(KEY),
        store,
    }
}

/// The micro-units of spend one whole widget or gadget costs on [`LANE`] under [`priced_rig`].
pub(super) const MICROS_PER_UNIT: i64 = 1;

/// The rig's groups with a BUDGET limit each (so every bucket of the chain has a spend state),
/// and a rate card pricing [`LANE`]'s widgets and gadgets at [`MICROS_PER_UNIT`] each.
fn priced_cost() -> Arc<CostBasis> {
    let budget = |amount: u64| {
        let mut limits = per_day(1_000_000);
        let spend = LimitCfg {
            metric: LimitMetric::Budget,
            amount,
            ..limits[0].clone()
        };
        limits.push(spend);
        limits
    };
    let groups = BTreeMap::from([
        (
            POOL.to_string(),
            GroupCfg {
                parent: None,
                enabled: true,
                limits: budget(1_000_000_000),
                ..Default::default()
            },
        ),
        (
            GROUP.to_string(),
            GroupCfg {
                parent: Some(POOL.into()),
                enabled: true,
                limits: budget(1_000_000_000),
                ..Default::default()
            },
        ),
    ]);
    let nanos = u64::try_from(MICROS_PER_UNIT).expect("positive") * 1_000;
    let card = BTreeMap::from([(
        LANE.to_string(),
        crate::config::RateEntryCfg::of([("widgets", nanos), ("gadgets", nanos)]),
    )]);
    Arc::new(CostBasis::resolve_parts(Some(&card), 0, &groups))
}

/// [`rig`] under [`priced_cost`].
pub(super) async fn priced_rig() -> Rig {
    Rig {
        cost: priced_cost(),
        ..rig().await
    }
}

impl Rig {
    /// Another key in the same group.
    pub(super) fn other_key(&self, id: &str) -> Arc<VirtualKey> {
        key(id)
    }
}

pub(super) fn ctx(unit: u64) -> UnitCtx {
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

/// Admit unit `unit` through today's admission and open it on the plane driver, on `lane`
/// (`""`: a unit that ends before any member binds its lane). A named lane is served by a member
/// of provider [`PROVIDER`], as the source tests set it (`provider: Some("checkpoint")`, root
/// durability/unit_checkpoint_tests.rs:264): a unit with no provider meters no request. Designer
/// 1A ruling 2026-11-25 04:05 (b) 1.
pub(super) fn admit(r: &Rig, unit: u64, lane: &str) -> FeeCharge {
    let grant = r.g.try_admit(&r.cost, &r.key, "", NOW).expect("admitted");
    let charge = grant.charge().clone();
    r.money.open_admitted(
        UnitKey::new(unit),
        UnitMoney {
            key: r.key.clone(),
            cost: r.cost.clone(),
            member_set: Default::default(),
            lane: lane.into(),
            classes: Arc::from(vec![
                "widgets".to_string(),
                "gadgets".to_string(),
                busbar_contract::plane::PER_REQUEST.to_string(),
            ]),
            arrived: NOW,
            fee: FeeRefund::CallerStatus,
            charge: Default::default(),
        },
        Arc::new(grant),
    );
    if !lane.is_empty() {
        r.money.served(&ctx(unit), lane, PROVIDER);
    }
    charge
}

/// A report of `amount` micro-units of class `class` (0 widgets, 1 gadgets).
pub(super) fn reported_micros(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED_MICROS,
        amount,
    }
}

/// A report of `amount` whole units of class `class`.
pub(super) fn reported(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_REPORTED,
        amount,
    }
}

pub(super) fn end(caller_status: u32, refused_unspent: bool) -> UnitEnd {
    UnitEnd {
        caller_status,
        cut: false,
        refused_unspent,
    }
}

/// The cells (bucket, the window the charge landed on) a charge reached.
pub(super) fn buckets_of(charge: &FeeCharge) -> BTreeSet<(String, u64)> {
    charge
        .cells
        .iter()
        .map(|(bucket, window)| (String::from(bucket.as_str()), *window))
        .collect()
}

/// The money of `event` in `built`: its tails merged into one (the seam builds one tail per
/// unit end today; a grouped seam may build several, B2c). Every tail must be of `event`.
pub(super) fn only(built: Vec<Built>, event: TailEvent) -> MoneyTail {
    assert!(!built.is_empty(), "no tail of {event:?}");
    let mut money = MoneyTail::new();
    for Built { event: seen, tail } in built {
        assert_eq!(seen, event, "a tail of another event");
        let tail = tail.expect("the tail was built");
        for (key, delta) in tail.cells() {
            money
                .add_cell(key.clone(), *delta)
                .expect("the unit's cells sum");
        }
        for (identity, delta) in tail.meters() {
            money
                .add_meter(identity.clone(), delta.clone())
                .expect("the unit's metering rows sum");
        }
    }
    money
}

/// Every cell a tail (or a fold) moves on a lane with no name: the poisoned row of UPG-H2.
pub(super) fn laneless(cells: &BTreeMap<UsageCell, i128>) -> Vec<UsageCell> {
    cells
        .keys()
        .filter(|cell| matches!(cell.counter, Counter::Unit(_)) && cell.lane.is_empty())
        .cloned()
        .collect()
}
