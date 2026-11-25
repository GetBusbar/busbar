// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R11-TRAITS: the real in-memory Store the C1 correction suites (`correction_candidate_tests.rs`,
//! `batch/tests/ported_corrections.rs`) drive [`NodeCorrectionCells`] over, in place of the
//! in-memory book each suite once implemented a single-impl cells trait over.
//!
//! Seeds are written as production writes them: the frozen shared rows (`Ledger::add_usage`,
//! today's shared-cell layout) or a node's own usage rows (a tick's blind absolute Puts,
//! `node_cell_puts`), the key and the day's metering. Every count is read back through THE ONE
//! READER (`read_ledger_cell`, `adjustment_pair`, `metering_totals`). Faults (a lost reply, a
//! process gone right after its commit lands, a store that never answers) and races (another
//! writer landing between a correction's read and its commit) are injected at the store port
//! ([`Probe`], a `PersistenceBackend` over the in-tree memory backend), the seam every store
//! implements. Seeds, races and every read of the suites go through a SECOND writer over the same
//! memory backend, past the probe: they are never faulted and never counted.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::count::COUNT_SCALE;
use busbar_contract::persistence::{
    Address, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Failure,
    Mutation, Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::records::correction::{self, UsageAddress};
use busbar_contract::records::{
    LaneTokensDelta, MeteringDelta, MeteringRow, OpId, RecordStoreResult, UsageDelta, UsageLedger,
    VirtualKey,
};
use futures::future::BoxFuture;

use super::{adjustment_pair, era_tag, NodeCorrectionCells, NODE_ADJUSTMENT};
use crate::governance::state::ledger_adjust::{AdjustRefused, Adjustment};
use crate::governance::{era_bucket, metering_bucket, BudgetEra};
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, CorrectionOutcome,
};
use crate::off_path::governance::correction_rows::{decided, prepare, read_ledger_cell, Landed};
use crate::off_path::governance::persistence::node_cells::{node_cell_puts, Counter, UsageCell};
use crate::persistence::facade::CoreStore;
use crate::real_store::memory_backend::MemoryBackend;

/// The nodes the suites name: `a` accrues, `b` corrects, `c` is another writer.
pub(crate) const A: u64 = 1;
pub(crate) const B: u64 = 2;
pub(crate) const C: u64 = 3;

/// What runs at the store port right before a correction's commit reaches the store.
pub(crate) type Hook = Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The store port the correcting process writes through: the real memory backend, with faults
/// and a race hook on the commits of a CORRECTION only (a candidate writing the correction audit
/// family's index: every correction writes its audit rows, no other writer of these suites does),
/// so writer registration, seeds and races pass untouched.
pub(crate) struct Probe {
    inner: Arc<MemoryBackend>,
    /// Correction commits sent to the store port (a redrive of a retained attempt included).
    commits: AtomicUsize,
    /// How many of the next correction commits answer an unknown outcome AFTER the store has
    /// answered them (their effect, if any, kept): a lost reply, of an applied commit or of a
    /// refused one alike.
    lost_replies: AtomicUsize,
    /// The process dies right after its next correction commit lands, before the reply.
    die_after_commit: AtomicBool,
    /// The process is gone: every call fails, nothing reaches the store.
    dead: AtomicBool,
    /// Run before each of the next `left` correction commits reaches the store.
    before: Mutex<Option<(usize, Hook)>>,
    /// Reads of this address (the key: one per plan, its first read), counted.
    watched: Mutex<Option<Address>>,
    watched_reads: AtomicUsize,
}

impl Probe {
    fn new(inner: Arc<MemoryBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            commits: AtomicUsize::new(0),
            lost_replies: AtomicUsize::new(0),
            die_after_commit: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            before: Mutex::new(None),
            watched: Mutex::new(None),
            watched_reads: AtomicUsize::new(0),
        })
    }

    /// Correction commits sent so far.
    pub(crate) fn commits(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    /// Lose the replies of the next `n` correction commits (their effect kept).
    pub(crate) fn lose_replies(&self, n: usize) {
        self.lost_replies.store(n, Ordering::SeqCst);
    }

    /// The process dies right after its next correction commit lands.
    pub(crate) fn die_after_commit(&self) {
        self.die_after_commit.store(true, Ordering::SeqCst);
    }

    /// The process is gone now: nothing it sends reaches the store.
    pub(crate) fn kill(&self) {
        self.dead.store(true, Ordering::SeqCst);
    }

    /// Run `hook` before each of the next `left` correction commits reaches the store.
    pub(crate) fn before_commits<F, Fut>(&self, left: usize, hook: F)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let hook: Hook = Arc::new(move || -> BoxFuture<'static, ()> { Box::pin(hook()) });
        *lock(&self.before) = Some((left, hook));
    }

    /// Count the reads of `key_id`'s key row (a correction plan reads it first, once).
    pub(crate) fn watch_key(&self, key_id: &str) {
        let at = crate::off_path::governance::persistence::identity::key_address(key_id)
            .expect("a key address");
        *lock(&self.watched) = Some(at);
        self.watched_reads.store(0, Ordering::SeqCst);
    }

    /// Plans read since [`Self::watch_key`]: reads of the watched key row.
    pub(crate) fn plans(&self) -> usize {
        self.watched_reads.load(Ordering::SeqCst)
    }

    /// Corrections the store APPLIED: the commits that mutated the correction audit family's
    /// index (every applied correction writes it; a replay of an applied attempt mutates nothing).
    pub(crate) fn applied(&self) -> u64 {
        lock(&self.inner.state)
            .generations
            .get(&NODE_ADJUSTMENT.0)
            .copied()
            .unwrap_or(0)
    }

    fn alive(&self) -> Result<(), Failure> {
        if self.dead.load(Ordering::SeqCst) {
            return Err(Failure::Unavailable);
        }
        Ok(())
    }

    fn hook(&self) -> Option<Hook> {
        let mut before = lock(&self.before);
        match before.as_mut() {
            Some((left, hook)) if *left > 0 => {
                *left -= 1;
                Some(Arc::clone(hook))
            }
            _ => None,
        }
    }
}

/// Whether `prepared` is a correction's candidate: it writes the correction audit family's index.
fn is_correction(prepared: &PreparedCandidate) -> bool {
    prepared
        .candidate()
        .mutations
        .iter()
        .any(|mutation| match mutation {
            Mutation::Put { address, .. } => address.namespace == NODE_ADJUSTMENT.0,
            Mutation::Delete(address) => address.namespace == NODE_ADJUSTMENT.0,
            Mutation::DeleteRange { namespace, .. } => *namespace == NODE_ADJUSTMENT,
        })
}

impl PersistenceBackend for Probe {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            self.alive()?;
            if lock(&self.watched)
                .as_ref()
                .is_some_and(|at| request.addresses.contains(at))
            {
                self.watched_reads.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.read(request).await
        })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            self.alive()?;
            self.inner.scan(request).await
        })
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async move {
            self.alive()?;
            self.inner.clock(dataset).await
        })
    }
    fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            if self.dead.load(Ordering::SeqCst) {
                return Err(Failure::Unknown);
            }
            if !is_correction(&prepared) {
                return self.inner.commit(prepared, key).await;
            }
            self.commits.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.hook() {
                hook().await;
            }
            let answer = self.inner.commit(prepared, key).await;
            if matches!(answer, Ok(Decision::Applied(_)))
                && self.die_after_commit.swap(false, Ordering::SeqCst)
            {
                self.dead.store(true, Ordering::SeqCst);
                return Err(Failure::Unknown);
            }
            if self
                .lost_replies
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(Failure::Unknown);
            }
            answer
        })
    }
}

/// Another writer over the same Store: seeds and races, as production writes them.
#[derive(Clone)]
pub(crate) struct Writer {
    pub(crate) store: Arc<CoreStore>,
    /// Each node's own committed usage totals (a tick builds its blind absolute Puts from them).
    own: Arc<Mutex<BTreeMap<u64, BTreeMap<UsageCell, i128>>>>,
}

/// A usage cell of one unit on `lane`, era `cohort` (`None`: the undated legacy-zero era).
pub(crate) fn unit_cell(
    bucket: &str,
    window: u64,
    lane: &str,
    unit: &str,
    cohort: Option<BudgetEra>,
) -> UsageCell {
    UsageCell {
        bucket: bucket.to_owned(),
        window,
        lane: lane.to_owned(),
        counter: Counter::Unit(unit.to_owned()),
        era: cohort.map(era_tag).unwrap_or_default(),
    }
}

/// A bucket-level request counter (`billable`: the fee base) of the undated era.
pub(crate) fn request_cell(bucket: &str, window: u64, billable: bool) -> UsageCell {
    UsageCell {
        bucket: bucket.to_owned(),
        window,
        lane: String::new(),
        counter: if billable {
            Counter::BillableRequests
        } else {
            Counter::Requests
        },
        era: String::new(),
    }
}

fn unit_delta(lane: &str, unit: &str, micros: i128) -> UsageDelta {
    UsageDelta {
        lanes: vec![LaneTokensDelta {
            scale: COUNT_SCALE,
            lane: lane.to_owned(),
            usage_units: BTreeMap::from([(unit.to_owned(), micros)]),
        }],
        ..Default::default()
    }
}

impl Writer {
    /// One tick of `node`: the blind absolute Puts of its own rows moved by `cells`.
    pub(crate) async fn batch(&self, node: u64, cells: &[(UsageCell, i128)]) {
        let write = {
            let own = lock(&self.own);
            let previous = own.get(&node).cloned().unwrap_or_default();
            node_cell_puts(
                node,
                cells.iter().map(|(cell, micros)| (cell, *micros)),
                &previous,
            )
            .expect("the tick's rows")
        };
        let candidate = prepare(&self.store, Vec::new(), write.mutations).expect("a candidate");
        let result = self.store.submit(candidate).await.expect("admitted").result;
        assert!(
            matches!(decided(&result), Ok(Some(Landed::Applied))),
            "the tick lands: {result:?}"
        );
        lock(&self.own)
            .entry(node)
            .or_default()
            .extend(write.totals);
    }

    /// The frozen shared row at `bucket`/`window` (today's shared-cell layout) moved by `micros`
    /// of `unit` on `lane`.
    pub(crate) async fn shared(
        &self,
        bucket: &str,
        window: u64,
        lane: &str,
        unit: &str,
        micros: i128,
    ) {
        self.store
            .ledger()
            .add_usage(bucket, window, &unit_delta(lane, unit, micros))
            .await
            .expect("the frozen shared row");
    }

    /// A correction `node` applies on its own (another operator), through the real candidate.
    pub(crate) async fn correct(
        &self,
        node: u64,
        op: OpId,
        adj: &Adjustment<'_, busbar_contract::count::Count>,
        targets: &[(String, u64)],
    ) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
        apply_correction_candidate(
            &NodeCorrectionCells::new(Arc::clone(&self.store), node),
            op,
            adj,
            targets,
            None,
            crate::store::now_ms(),
        )
        .await
    }
}

/// Where a suite seeds its counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seed {
    /// Today's shared cell: the frozen shared rows, one per bucket and window.
    Shared,
    /// The M10 per-node rows of this node.
    Node(u64),
}

/// One correcting process over a real Store, and another writer over the same Store.
pub(crate) struct Rows {
    pub(crate) probe: Arc<Probe>,
    /// The correcting process's store (through the probe).
    pub(crate) store: Arc<CoreStore>,
    writer: Writer,
    /// Every bucket-window seeded or corrected, and every day corrected: what [`Self::view`] reads.
    buckets: Mutex<BTreeSet<(String, u64)>>,
    days: Mutex<BTreeSet<u64>>,
    /// Every operation id a correction was asked under.
    ops: Mutex<BTreeSet<[u8; 16]>>,
}

impl Rows {
    pub(crate) async fn new() -> Self {
        let inner = Arc::new(MemoryBackend::default());
        let probe = Probe::new(Arc::clone(&inner));
        let side: Arc<dyn PersistenceBackend> = inner;
        let writer = Writer {
            store: crate::writer_takeover::started_over(side).await,
            own: Arc::default(),
        };
        let through: Arc<dyn PersistenceBackend> = probe.clone();
        let store = crate::writer_takeover::started_over(through).await;
        Self {
            probe,
            store,
            writer,
            buckets: Mutex::default(),
            days: Mutex::default(),
            ops: Mutex::default(),
        }
    }

    /// The other writer (seeds and races).
    pub(crate) fn writer(&self) -> Writer {
        self.writer.clone()
    }

    /// The correcting process restarts: alive again, a new writer over the same store port.
    pub(crate) async fn restart(&mut self) {
        self.probe.dead.store(false, Ordering::SeqCst);
        let through: Arc<dyn PersistenceBackend> = self.probe.clone();
        self.store = crate::writer_takeover::started_over(through).await;
    }

    /// `node`'s correction cells, in the correcting process.
    pub(crate) fn cells(&self, node: u64) -> NodeCorrectionCells<'static> {
        NodeCorrectionCells::new(Arc::clone(&self.store), node)
    }

    /// Apply one correction from `cells` (the correcting process), noting what it touches.
    pub(crate) async fn apply(
        &self,
        cells: &NodeCorrectionCells<'_>,
        op: OpId,
        adj: &Adjustment<'_, busbar_contract::count::Count>,
        targets: &[(String, u64)],
        history: Option<&busbar_kernel_ledger::cost::History>,
    ) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
        lock(&self.ops).insert(op.0);
        lock(&self.days).insert(metering_bucket(adj.rate_card_epoch_ms / 1_000));
        lock(&self.buckets).extend(targets.iter().cloned());
        apply_correction_candidate(cells, op, adj, targets, history, crate::store::now_ms()).await
    }

    /// A live key.
    pub(crate) async fn key(&self, id: &str) {
        let key = VirtualKey {
            id: id.to_owned(),
            generation_hash: format!("h:{id}"),
            name: id.to_owned(),
            enabled: true,
            revision: 1,
            ..Default::default()
        };
        self.writer
            .store
            .identity()
            .put_key(&key)
            .await
            .expect("the key persists");
    }

    /// The day's metering rows (each as one accumulation of its row's counts).
    pub(crate) async fn metering(&self, day: u64, rows: &[MeteringRow]) {
        lock(&self.days).insert(day);
        for row in rows {
            self.writer
                .store
                .ledger()
                .add_metering(&MeteringDelta {
                    pricing: row.pricing.clone(),
                    scale: row.scale,
                    key_id: row.key_id.clone(),
                    bucket: day,
                    lane: row.lane.clone(),
                    provider: row.provider.clone(),
                    requests: row.requests,
                    billable_requests: row.billable_requests,
                    key_group_at_use: row.key_group_at_use.clone(),
                    pricing_version: row.pricing_version.clone(),
                    priced_from_ms: row.priced_from_ms,
                    usage_units: row.usage_units.clone(),
                })
                .await
                .expect("the day's metering");
        }
    }

    /// `micros` of `unit` on `lane` of the plain row `at`, era `cohort` (`None`: undated): on the
    /// shared rows the plain row AND (dated) the era row's cohort lane, as today's shared cell
    /// holds a dated count; on a node, its one usage cell of that era (the reader sums it into
    /// both rows).
    pub(crate) async fn put(
        &self,
        seed: Seed,
        at: &UsageAddress,
        lane: &str,
        unit: &str,
        cohort: Option<BudgetEra>,
        micros: i128,
    ) {
        let (bucket, window) = (at.bucket_id.as_str(), at.window_start);
        lock(&self.buckets).insert((bucket.to_owned(), window));
        if micros == 0 {
            return;
        }
        match seed {
            Seed::Shared => {
                self.writer.shared(bucket, window, lane, unit, micros).await;
                if let Some(cohort) = cohort {
                    self.writer
                        .shared(
                            &era_bucket(bucket),
                            window,
                            &crate::governance::cohort_lane(cohort, lane),
                            unit,
                            micros,
                        )
                        .await;
                }
            }
            Seed::Node(node) => {
                self.writer
                    .batch(
                        node,
                        &[(unit_cell(bucket, window, lane, unit, cohort), micros)],
                    )
                    .await;
            }
        }
    }

    /// `node`'s admitted and billable requests on `bucket`/`window`, moved.
    pub(crate) async fn put_fee(
        &self,
        node: u64,
        bucket: &str,
        window: u64,
        requests: i128,
        billable: i128,
    ) {
        lock(&self.buckets).insert((bucket.to_owned(), window));
        let mut cells = Vec::new();
        if requests != 0 {
            cells.push((request_cell(bucket, window, false), requests));
        }
        if billable != 0 {
            cells.push((request_cell(bucket, window, true), billable));
        }
        self.writer.batch(node, &cells).await;
    }

    /// The plain bucket a dated row's name stands for, among the buckets seen.
    fn dated_of(&self, name: &str, window: u64) -> Option<String> {
        lock(&self.buckets)
            .iter()
            .find(|(bucket, at)| *at == window && era_bucket(bucket) == name)
            .map(|(bucket, _)| bucket.clone())
    }

    /// The row a fresh reader sees at `at`: a plain row, a dated row (of a bucket seen) or a
    /// correction audit row.
    pub(crate) async fn total(&self, at: &UsageAddress) -> UsageLedger {
        let store = &self.writer.store;
        if correction::reserved_bucket(&at.bucket_id) {
            let (up, down) = adjustment_pair(store, at.window_start)
                .await
                .expect("the audit rows read");
            return if at.bucket_id == correction::ADJUST_UP_BUCKET {
                up
            } else {
                down
            };
        }
        if let Some(bucket) = self.dated_of(&at.bucket_id, at.window_start) {
            return read_ledger_cell(store, &bucket, at.window_start)
                .await
                .expect("the bucket-window reads")
                .reading()
                .expect("the bucket-window sums")
                .dated;
        }
        read_ledger_cell(store, &at.bucket_id, at.window_start)
            .await
            .expect("the bucket-window reads")
            .reading()
            .expect("the bucket-window sums")
            .plain
    }

    /// The summed count of `unit` on `lane` of the row at `at`, as a fresh reader sees it.
    pub(crate) async fn count(&self, at: &UsageAddress, lane: &str, unit: &str) -> i128 {
        lane_units(&self.total(at).await, lane, unit)
    }

    /// `node`'s own committed count (usage and correction rows, every era) of `unit` on `lane` of
    /// the plain row at `at`.
    pub(crate) async fn node_count(
        &self,
        node: u64,
        at: &UsageAddress,
        lane: &str,
        unit: &str,
    ) -> i128 {
        read_ledger_cell(&self.writer.store, &at.bucket_id, at.window_start)
            .await
            .expect("the bucket-window reads")
            .own(node)
            .expect("the node's rows sum")
            .into_iter()
            .filter(|(cell, _)| {
                cell.lane == lane && matches!(&cell.counter, Counter::Unit(name) if name == unit)
            })
            .map(|(_, total)| total)
            .sum()
    }

    /// The summed (admitted, billable) requests of the plain row at `at`.
    pub(crate) async fn fee_total(&self, at: &UsageAddress) -> (u64, u64) {
        let row = self.total(at).await;
        (row.requests, row.billable_requests)
    }

    /// Every nonzero summed count, per (row, lane, unit), of every bucket-window seen (its plain
    /// and dated rows) and both audit rows of every day seen: what a fresh reader sees.
    pub(crate) async fn view(&self) -> BTreeMap<(UsageAddress, String, String), i128> {
        let buckets: Vec<(String, u64)> = lock(&self.buckets).iter().cloned().collect();
        let days: Vec<u64> = lock(&self.days).iter().copied().collect();
        let mut out = BTreeMap::new();
        let mut add = |address: UsageAddress, row: UsageLedger| {
            for lane in row.lanes {
                for (unit, micros) in lane.usage_units {
                    let micros = busbar_contract::count::Count::from_stored(micros, lane.scale)
                        .expect("a stored count")
                        .micros();
                    if micros != 0 {
                        out.insert((address.clone(), lane.lane.clone(), unit), micros);
                    }
                }
            }
        };
        for (bucket, window) in buckets {
            let reading = read_ledger_cell(&self.writer.store, &bucket, window)
                .await
                .expect("the bucket-window reads")
                .reading()
                .expect("the bucket-window sums");
            add(address(&bucket, window), reading.plain);
            add(address(&era_bucket(&bucket), window), reading.dated);
        }
        for day in days {
            let (up, down) = adjustment_pair(&self.writer.store, day)
                .await
                .expect("the audit rows read");
            add(address(correction::ADJUST_UP_BUCKET, day), up);
            add(address(correction::ADJUST_DOWN_BUCKET, day), down);
        }
        out
    }

    /// The receipts stored under every operation id a correction was asked under.
    pub(crate) async fn receipts(&self) -> usize {
        let ops: Vec<[u8; 16]> = lock(&self.ops).iter().copied().collect();
        let cells = NodeCorrectionCells::new(Arc::clone(&self.writer.store), A);
        let mut found = 0;
        for op in ops {
            if cells
                .receipt(OpId(op))
                .await
                .expect("the receipt reads")
                .is_some()
            {
                found += 1;
            }
        }
        found
    }

    /// Whether a receipt is stored under `op`.
    pub(crate) async fn receipt(&self, op: OpId) -> bool {
        NodeCorrectionCells::new(Arc::clone(&self.writer.store), A)
            .receipt(op)
            .await
            .expect("the receipt reads")
            .is_some()
    }

    /// The day's metering of `key_id`, as the reader sums it.
    pub(crate) async fn metering_of(&self, day: u64, key_id: &str) -> Vec<MeteringRow> {
        let mut rows = crate::governance::batch::hydrate::metering_totals(&self.writer.store, day)
            .await
            .expect("the day's metering reads");
        rows.retain(|row| row.key_id == key_id);
        rows
    }
}

fn address(bucket: &str, window: u64) -> UsageAddress {
    UsageAddress {
        bucket_id: bucket.into(),
        window_start: window,
    }
}

/// The exact micro-units of `unit` on `lane` of a summed row (0 when absent).
pub(crate) fn lane_units(row: &UsageLedger, lane: &str, unit: &str) -> i128 {
    row.lanes
        .iter()
        .filter(|entry| entry.lane == lane)
        .filter_map(|entry| {
            entry.usage_units.get(unit).map(|micros| {
                busbar_contract::count::Count::from_stored(*micros, entry.scale)
                    .expect("a stored count")
                    .micros()
            })
        })
        .sum()
}
