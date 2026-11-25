// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 C1: a correction is one deduped candidate. The function is driven over two cell layouts
//! (today's shared cell; the M10 per-node rows) and, for a table of cases, against today's path
//! on the native store: the same rows read by a fresh reader.

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::state::ledger_adjust::{ADJUST_DOWN_BUCKET, ADJUST_UP_BUCKET};
use crate::governance::{metering_bucket, GovState};
use busbar_contract::count::COUNT_SCALE;
use busbar_contract::records::correction::canonical_ledger;
use busbar_contract::records::{LaneTokens, MeteringDelta, ScopeRef, VirtualKey};
use busbar_kernel_ledger::cost::RawRateEra;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const LANE: &str = "m";
const WIDGETS: &str = "widgets";
const GADGETS: &str = "gadgets";
const KEY: &str = "vk_c1_widgets";
/// The node today's shared-cell layout writes every row under.
const SHARED: &str = "";

const fn units(n: i128) -> i128 {
    n * 1_000_000
}

fn at(bucket: &str, window: u64) -> UsageAddress {
    UsageAddress {
        bucket_id: bucket.into(),
        window_start: window,
    }
}

// ---- the two layouts, over one in-memory book ----

type Units = BTreeMap<(String, String), i128>;

#[derive(Default)]
struct Book {
    /// (row, node) -> (lane, unit) -> signed micro-units.
    rows: BTreeMap<(UsageAddress, String), Units>,
    receipts: BTreeMap<[u8; 16], [u8; 32]>,
    keys: BTreeMap<String, bool>,
    metering: BTreeMap<u64, Vec<MeteringRow>>,
    /// Candidates committed.
    applied: usize,
}

#[derive(Clone, Debug, PartialEq)]
enum Seen {
    Key(String, bool),
    Metering(u64, String, Vec<MeteringRow>),
    Row(UsageAddress, Vec<(String, Units)>),
}

fn summed(
    rows: &BTreeMap<(UsageAddress, String), Units>,
    at: &UsageAddress,
    lane: &str,
    unit: &str,
) -> i128 {
    rows.iter()
        .filter(|((address, _), _)| address == at)
        .filter_map(|(_, units)| units.get(&(lane.to_owned(), unit.to_owned())))
        .sum()
}

impl Book {
    fn put(&mut self, node: &str, at: &UsageAddress, lane: &str, unit: &str, micros: i128) {
        *self
            .rows
            .entry((at.clone(), node.to_owned()))
            .or_default()
            .entry((lane.to_owned(), unit.to_owned()))
            .or_default() += micros;
    }

    fn node_rows(&self, at: &UsageAddress) -> Vec<(String, Units)> {
        self.rows
            .iter()
            .filter(|((address, _), _)| address == at)
            .map(|((_, node), units)| (node.clone(), units.clone()))
            .collect()
    }

    fn node_count(&self, node: &str, at: &UsageAddress, lane: &str, unit: &str) -> i128 {
        self.rows
            .get(&(at.clone(), node.to_owned()))
            .and_then(|units| units.get(&(lane.to_owned(), unit.to_owned())))
            .copied()
            .unwrap_or(0)
    }

    fn count(&self, at: &UsageAddress, lane: &str, unit: &str) -> i128 {
        summed(&self.rows, at, lane, unit)
    }

    /// What a fresh reader sees: every node's row summed, canonical.
    fn total(&self, at: &UsageAddress) -> UsageLedger {
        let mut lanes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
        for (_, units) in self.node_rows(at) {
            for ((lane, unit), micros) in units {
                *lanes.entry(lane).or_default().entry(unit).or_default() += micros;
            }
        }
        UsageLedger {
            requests: 0,
            billable_requests: 0,
            lanes: lanes
                .into_iter()
                .map(|(lane, mut usage_units)| {
                    usage_units.retain(|_, micros| *micros != 0);
                    LaneTokens {
                        scale: COUNT_SCALE,
                        lane,
                        usage_units,
                    }
                })
                .filter(|lane| !lane.usage_units.is_empty())
                .collect(),
        }
    }

    fn metering_of(&self, day: u64, key_id: &str) -> Vec<MeteringRow> {
        self.metering
            .get(&day)
            .map(|rows| {
                rows.iter()
                    .filter(|row| row.key_id == key_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn holds(&self, seen: &Seen) -> bool {
        match seen {
            Seen::Key(id, live) => self.keys.get(id).copied().unwrap_or(false) == *live,
            Seen::Metering(day, key_id, rows) => self.metering_of(*day, key_id) == *rows,
            Seen::Row(at, rows) => self.node_rows(at) == *rows,
        }
    }

    fn read(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, Seen)> {
        let total = self.total(at);
        if total
            .lanes
            .iter()
            .any(|lane| lane.usage_units.values().any(|micros| *micros < 0))
        {
            return Err(RecordStoreError::fixed("a summed count is below zero"));
        }
        Ok((total, Seen::Row(at.clone(), self.node_rows(at))))
    }

    /// One atomic candidate: receipt absent and every guard holding, or nothing is written.
    fn commit(
        &mut self,
        node: &str,
        candidate: &CorrectionCandidate<Seen>,
    ) -> RecordStoreResult<Commit> {
        if self.receipts.contains_key(&candidate.op.0)
            || !candidate.guards.iter().all(|seen| self.holds(seen))
        {
            return Ok(Commit::Conflict);
        }
        let mut next = self.rows.clone();
        for delta in &candidate.deltas {
            *next
                .entry((delta.address.clone(), node.to_owned()))
                .or_default()
                .entry((delta.lane.clone(), delta.unit.clone()))
                .or_default() += delta.micros;
        }
        for delta in &candidate.deltas {
            if summed(&next, &delta.address, &delta.lane, &delta.unit) < 0 {
                return Err(RecordStoreError::fixed(
                    "the candidate would take a summed count below zero",
                ));
            }
        }
        self.rows = next;
        self.receipts.insert(candidate.op.0, candidate.receipt);
        self.applied += 1;
        Ok(Commit::Applied)
    }
}

type Shared = Arc<Mutex<Book>>;

fn book(shared: &Shared) -> std::sync::MutexGuard<'_, Book> {
    shared.lock().unwrap_or_else(|p| p.into_inner())
}

/// Today's layout: one row per bucket and window, every writer writes it.
#[derive(Clone)]
struct SharedCell(Shared);

/// The M10 layout: one row per bucket, window and node; a writer writes only its own node's row.
#[derive(Clone)]
struct NodeRows {
    book: Shared,
    node: &'static str,
}

impl CorrectionCells for SharedCell {
    type Guard = Seen;
    async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
        Ok(book(&self.0).receipts.get(&op.0).copied())
    }
    async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, Seen)> {
        let live = book(&self.0).keys.get(key_id).copied().unwrap_or(false);
        Ok((live, Seen::Key(key_id.to_owned(), live)))
    }
    async fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> RecordStoreResult<(Vec<MeteringRow>, Seen)> {
        let rows = book(&self.0).metering_of(day, key_id);
        Ok((rows.clone(), Seen::Metering(day, key_id.to_owned(), rows)))
    }
    async fn usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, Seen)> {
        book(&self.0).read(at)
    }
    async fn commit(&self, candidate: &CorrectionCandidate<Seen>) -> RecordStoreResult<Commit> {
        book(&self.0).commit(SHARED, candidate)
    }
}

impl CorrectionCells for NodeRows {
    type Guard = Seen;
    async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
        Ok(book(&self.book).receipts.get(&op.0).copied())
    }
    async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, Seen)> {
        let live = book(&self.book).keys.get(key_id).copied().unwrap_or(false);
        Ok((live, Seen::Key(key_id.to_owned(), live)))
    }
    async fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> RecordStoreResult<(Vec<MeteringRow>, Seen)> {
        let rows = book(&self.book).metering_of(day, key_id);
        Ok((rows.clone(), Seen::Metering(day, key_id.to_owned(), rows)))
    }
    async fn usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, Seen)> {
        book(&self.book).read(at)
    }
    async fn commit(&self, candidate: &CorrectionCandidate<Seen>) -> RecordStoreResult<Commit> {
        book(&self.book).commit(self.node, candidate)
    }
}

/// A store that loses acks, or whose process dies right after a commit lands.
struct Faulty<C> {
    inner: C,
    lost_acks: AtomicUsize,
    die_after_commit: bool,
    dead: AtomicBool,
}

impl<C> Faulty<C> {
    fn new(inner: C, lost_acks: usize, die_after_commit: bool) -> Self {
        Self {
            inner,
            lost_acks: AtomicUsize::new(lost_acks),
            die_after_commit,
            dead: AtomicBool::new(false),
        }
    }
    fn alive(&self) -> RecordStoreResult<()> {
        if self.dead.load(Ordering::SeqCst) {
            return Err(RecordStoreError::fixed("the process is gone"));
        }
        Ok(())
    }
}

impl<C: CorrectionCells> CorrectionCells for Faulty<C> {
    type Guard = C::Guard;
    async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
        self.alive()?;
        self.inner.receipt(op).await
    }
    async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, C::Guard)> {
        self.alive()?;
        self.inner.key_live(key_id).await
    }
    async fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> RecordStoreResult<(Vec<MeteringRow>, C::Guard)> {
        self.alive()?;
        self.inner.metering(day, key_id).await
    }
    async fn usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, C::Guard)> {
        self.alive()?;
        self.inner.usage(at).await
    }
    async fn commit(&self, candidate: &CorrectionCandidate<C::Guard>) -> RecordStoreResult<Commit> {
        self.alive()?;
        let commit = self.inner.commit(candidate).await?;
        if commit == Commit::Applied && self.die_after_commit {
            self.dead.store(true, Ordering::SeqCst);
            return Err(RecordStoreError::fixed(
                "the process died after the commit, before the ack",
            ));
        }
        if commit == Commit::Applied && self.lost_acks.load(Ordering::SeqCst) > 0 {
            self.lost_acks.fetch_sub(1, Ordering::SeqCst);
            return Err(RecordStoreError::fixed("the ack was lost"));
        }
        Ok(commit)
    }
}

/// What another writer does between a read and a commit.
type Race = Box<dyn FnOnce(&mut Book) + Send>;

/// A store where another writer lands a change between this correction's read and its commit.
struct Racing {
    inner: NodeRows,
    race: Mutex<Option<Race>>,
}

impl Racing {
    fn new(inner: NodeRows, race: impl FnOnce(&mut Book) + Send + 'static) -> Self {
        let race: Race = Box::new(race);
        Self {
            inner,
            race: Mutex::new(Some(race)),
        }
    }
}

impl CorrectionCells for Racing {
    type Guard = Seen;
    async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
        self.inner.receipt(op).await
    }
    async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, Seen)> {
        self.inner.key_live(key_id).await
    }
    async fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> RecordStoreResult<(Vec<MeteringRow>, Seen)> {
        self.inner.metering(day, key_id).await
    }
    async fn usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, Seen)> {
        self.inner.usage(at).await
    }
    async fn commit(&self, candidate: &CorrectionCandidate<Seen>) -> RecordStoreResult<Commit> {
        let race = self.race.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(race) = race {
            let mut held = book(&self.inner.book);
            race(&mut *held);
        }
        self.inner.commit(candidate).await
    }
}

// ---- fixtures ----

struct Fixture {
    book: Shared,
    now: u64,
    day: u64,
}

fn metering_row(key_id: &str, micros: i128) -> MeteringRow {
    MeteringRow {
        pricing: None,
        scale: COUNT_SCALE,
        key_id: key_id.into(),
        lane: LANE.into(),
        provider: String::new(),
        requests: 1,
        billable_requests: 1,
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([(WIDGETS.to_owned(), micros)]),
    }
}

/// `plain` widgets accrued by `node` in the key's own (total-window) bucket, `metered` widgets
/// in the day's metering, legacy era 0.
fn fixture(node: &str, plain: i128, metered: i128) -> Fixture {
    let now = crate::store::now();
    let day = metering_bucket(now);
    let mut book = Book::default();
    book.keys.insert(KEY.into(), true);
    if plain != 0 {
        book.put(node, &at(KEY, 0), LANE, WIDGETS, plain);
    }
    book.metering.insert(day, vec![metering_row(KEY, metered)]);
    Fixture {
        book: Arc::new(Mutex::new(book)),
        now,
        day,
    }
}

fn adj(delta: &BTreeMap<String, Count>, now: u64) -> Adjustment<'_, Count> {
    Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: 0,
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta,
        now,
    }
}

fn delta(changes: &[(&str, i128)]) -> BTreeMap<String, Count> {
    changes
        .iter()
        .map(|(unit, micros)| ((*unit).to_owned(), Count::from_micros(*micros)))
        .collect()
}

fn own_targets() -> Vec<(String, u64)> {
    vec![(KEY.to_owned(), 0)]
}

async fn correct<C: CorrectionCells>(
    cells: &C,
    op: OpId,
    changes: &BTreeMap<String, Count>,
    now: u64,
) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
    apply_correction_candidate(
        cells,
        op,
        &adj(changes, now),
        &own_targets(),
        None,
        crate::store::now_ms(),
    )
    .await
}

fn applied(outcome: RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>>) -> bool {
    matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_))))
}

/// Both layouts: today's shared cell seeded on its one row, per-node rows seeded on node `a` and
/// corrected from node `b`.
fn layouts(plain: i128, metered: i128) -> [(Fixture, &'static str); 2] {
    [
        (fixture(SHARED, plain, metered), SHARED),
        (fixture("a", plain, metered), "b"),
    ]
}

// ---- red-first tests ----

#[tokio::test]
async fn a_correction_applies_once() {
    for (fx, node) in layouts(units(10), units(10)) {
        let op = OpId::from_parts(7, 1);
        let changes = delta(&[(WIDGETS, units(-3))]);
        let outcome = if node == SHARED {
            correct(&SharedCell(fx.book.clone()), op, &changes, fx.now).await
        } else {
            correct(
                &NodeRows {
                    book: fx.book.clone(),
                    node,
                },
                op,
                &changes,
                fx.now,
            )
            .await
        };
        let deltas = match outcome {
            Ok(Ok(CorrectionOutcome::Applied(deltas))) => deltas,
            other => panic!("layout {node:?}: {other:?}"),
        };
        assert!(
            deltas.iter().any(|d| d.address == at(KEY, 0)
                && d.lane == LANE
                && d.unit == WIDGETS
                && d.micros == units(-3)),
            "the plain row's signed delta: {deltas:?}"
        );
        let b = book(&fx.book);
        assert_eq!(b.applied, 1, "one candidate");
        assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), units(7));
        let slot =
            crate::off_path::governance::ledger::adjustment_slot(KEY, LANE, RawRateEra::legacy(0));
        assert_eq!(
            b.count(&at(ADJUST_DOWN_BUCKET, fx.day), &slot, WIDGETS),
            units(3)
        );
        assert_eq!(b.count(&at(ADJUST_UP_BUCKET, fx.day), &slot, WIDGETS), 0);
        assert!(
            b.receipts.contains_key(&op.0),
            "the receipt rides the same candidate"
        );
    }
}

#[tokio::test]
async fn a_retry_with_the_same_op_id_after_a_lost_ack_applies_nothing_more() {
    for (fx, node) in layouts(units(10), units(10)) {
        let op = OpId::from_parts(7, 2);
        let changes = delta(&[(WIDGETS, units(-4))]);
        let first = if node == SHARED {
            let cells = Faulty::new(SharedCell(fx.book.clone()), 1, false);
            correct(&cells, op, &changes, fx.now).await
        } else {
            let cells = Faulty::new(
                NodeRows {
                    book: fx.book.clone(),
                    node,
                },
                1,
                false,
            );
            correct(&cells, op, &changes, fx.now).await
        };
        assert!(
            applied(first),
            "the identical candidate is re-driven and the receipt proves it landed"
        );
        // The admin lost the HTTP answer too and sends the same action again.
        let again = if node == SHARED {
            correct(&SharedCell(fx.book.clone()), op, &changes, fx.now).await
        } else {
            correct(
                &NodeRows {
                    book: fx.book.clone(),
                    node,
                },
                op,
                &changes,
                fx.now,
            )
            .await
        };
        assert!(matches!(again, Ok(Ok(CorrectionOutcome::AlreadyApplied))));
        let b = book(&fx.book);
        assert_eq!(b.applied, 1);
        assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), units(6));
    }
}

#[tokio::test]
async fn a_crash_after_the_commit_before_the_ack_then_a_retry_applies_once() {
    for (fx, node) in layouts(units(10), units(10)) {
        let op = OpId::from_parts(7, 3);
        let changes = delta(&[(WIDGETS, units(-5))]);
        let crashed = if node == SHARED {
            let cells = Faulty::new(SharedCell(fx.book.clone()), 0, true);
            correct(&cells, op, &changes, fx.now).await
        } else {
            let cells = Faulty::new(
                NodeRows {
                    book: fx.book.clone(),
                    node,
                },
                0,
                true,
            );
            correct(&cells, op, &changes, fx.now).await
        };
        assert!(
            crashed.is_err(),
            "no acknowledgement without a known commit"
        );
        assert_eq!(book(&fx.book).applied, 1, "it did land");
        // A new process takes the same action.
        let retried = if node == SHARED {
            correct(&SharedCell(fx.book.clone()), op, &changes, fx.now).await
        } else {
            correct(
                &NodeRows {
                    book: fx.book.clone(),
                    node,
                },
                op,
                &changes,
                fx.now,
            )
            .await
        };
        assert!(matches!(retried, Ok(Ok(CorrectionOutcome::AlreadyApplied))));
        let b = book(&fx.book);
        assert_eq!(b.applied, 1);
        assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), units(5));
    }
}

#[tokio::test]
async fn a_store_that_never_answers_acknowledges_nothing_and_writes_nothing() {
    let fx = fixture(SHARED, units(10), units(10));
    let cells = Faulty::new(SharedCell(fx.book.clone()), 0, false);
    cells.dead.store(true, Ordering::SeqCst);
    let outcome = correct(
        &cells,
        OpId::from_parts(7, 4),
        &delta(&[(WIDGETS, units(-1))]),
        fx.now,
    )
    .await;
    assert!(outcome.is_err());
    let b = book(&fx.book);
    assert_eq!((b.applied, b.receipts.len()), (0, 0));
}

#[tokio::test]
async fn an_over_large_correction_is_refused_whole_and_writes_nothing() {
    for (fx, node) in layouts(units(10), units(100)) {
        let group = "group:c1@day";
        let window = crate::governance::budget_window("day", fx.now);
        book(&fx.book).put(
            if node == SHARED { SHARED } else { "a" },
            &at(group, window),
            LANE,
            WIDGETS,
            units(5),
        );
        let targets = vec![(group.to_owned(), window), (KEY.to_owned(), 0)];
        let changes = delta(&[(WIDGETS, units(-7))]);
        let outcome = if node == SHARED {
            apply_correction_candidate(
                &SharedCell(fx.book.clone()),
                OpId::from_parts(7, 5),
                &adj(&changes, fx.now),
                &targets,
                None,
                crate::store::now_ms(),
            )
            .await
        } else {
            apply_correction_candidate(
                &NodeRows {
                    book: fx.book.clone(),
                    node,
                },
                OpId::from_parts(7, 5),
                &adj(&changes, fx.now),
                &targets,
                None,
                crate::store::now_ms(),
            )
            .await
        };
        match outcome {
            Ok(Err(AdjustRefused::Exceeds {
                bucket,
                class,
                count,
                delta,
            })) => {
                assert_eq!(bucket, group);
                assert_eq!(class, WIDGETS);
                assert_eq!(count, Count::from_micros(units(5)));
                assert_eq!(delta, Count::from_micros(units(-7)));
            }
            other => panic!("expected Exceeds, got {other:?}"),
        }
        let b = book(&fx.book);
        assert_eq!((b.applied, b.receipts.len()), (0, 0), "nothing written");
        assert_eq!(
            b.count(&at(KEY, 0), LANE, WIDGETS),
            units(10),
            "the bucket that fit is untouched too"
        );
        assert_eq!(b.count(&at(group, window), LANE, WIDGETS), units(5));
    }
}

#[tokio::test]
async fn a_correction_on_a_plane_qualified_set_reaches_the_scoped_bucket() {
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let limit = |pool: Option<&str>| LimitCfg {
        of: None,
        metric: LimitMetric::Requests,
        amount: 1_000,
        per: Some(LimitWindow::Day),
        scope: pool.map(|pool| ScopeRef::of("pool", pool)),
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    };
    let group = GroupCfg {
        parent: None,
        enabled: true,
        limits: vec![limit(None), limit(Some("pool-a")), limit(Some("pool-b"))],
        ..Default::default()
    };
    let cost = CostBasis::resolve_parts(None, 0, &BTreeMap::from([("c1".to_owned(), group)]));
    let key = VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some("c1".into()),
        revision: 1,
        ..Default::default()
    };
    let fx = fixture(SHARED, units(10), units(10));
    let window = crate::governance::budget_window("day", fx.now);
    let wide = crate::cost::group_bucket_id("c1", "day", None);
    let pool_a = crate::cost::group_bucket_id("c1", "day", Some(&ScopeRef::of("pool", "pool-a")));
    let pool_b = crate::cost::group_bucket_id("c1", "day", Some(&ScopeRef::of("pool", "pool-b")));
    // The set as the accrual judged it: plane-qualified (the fallback plane's empty instance).
    let set = format!("{}pool-a", busbar_kernel_ledger::cost::PLANE_LANE_SEP);
    let mut targets = correction_targets(&cost, &key, &set, fx.now);
    targets.sort();
    let mut expected = vec![
        (KEY.to_owned(), 0),
        (wide.clone(), window),
        (pool_a.clone(), window),
    ];
    expected.sort();
    assert_eq!(
        targets, expected,
        "the scoped bucket of pool-a, never pool-b's"
    );
    for bucket in [&wide, &pool_a, &pool_b] {
        book(&fx.book).put(SHARED, &at(bucket, window), LANE, WIDGETS, units(10));
    }
    let changes = delta(&[(WIDGETS, units(-2))]);
    let adjustment = Adjustment {
        set: &set,
        ..adj(&changes, fx.now)
    };
    let outcome = apply_correction_candidate(
        &SharedCell(fx.book.clone()),
        OpId::from_parts(7, 6),
        &adjustment,
        &targets,
        None,
        crate::store::now_ms(),
    )
    .await;
    assert!(applied(outcome));
    let b = book(&fx.book);
    assert_eq!(b.count(&at(&pool_a, window), LANE, WIDGETS), units(8));
    assert_eq!(b.count(&at(&wide, window), LANE, WIDGETS), units(8));
    assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), units(8));
    assert_eq!(
        b.count(&at(&pool_b, window), LANE, WIDGETS),
        units(10),
        "pool-b untouched"
    );
}

#[tokio::test]
async fn fractional_counts_stay_exact() {
    for (fx, node) in layouts(1_500_000, 1_500_000) {
        let run = |op: OpId, changes: BTreeMap<String, Count>| {
            let book = fx.book.clone();
            let now = fx.now;
            async move {
                if node == SHARED {
                    correct(&SharedCell(book), op, &changes, now).await
                } else {
                    correct(&NodeRows { book, node }, op, &changes, now).await
                }
            }
        };
        assert!(applied(
            run(OpId::from_parts(8, 1), delta(&[(WIDGETS, -250_000)])).await
        ));
        assert!(applied(
            run(OpId::from_parts(8, 2), delta(&[(WIDGETS, 125_000)])).await
        ));
        let b = book(&fx.book);
        let slot =
            crate::off_path::governance::ledger::adjustment_slot(KEY, LANE, RawRateEra::legacy(0));
        assert_eq!(
            b.count(&at(KEY, 0), LANE, WIDGETS),
            1_375_000,
            "1.5 - 0.25 + 0.125"
        );
        assert_eq!(
            b.count(&at(ADJUST_DOWN_BUCKET, fx.day), &slot, WIDGETS),
            250_000
        );
        assert_eq!(
            b.count(&at(ADJUST_UP_BUCKET, fx.day), &slot, WIDGETS),
            125_000
        );
    }
}

#[tokio::test]
async fn a_correction_of_another_nodes_usage_is_a_negative_delta_in_the_correcting_nodes_row() {
    let fx = fixture("a", units(10), units(100));
    let b_cells = NodeRows {
        book: fx.book.clone(),
        node: "b",
    };
    let outcome = correct(
        &b_cells,
        OpId::from_parts(9, 1),
        &delta(&[(WIDGETS, units(-4))]),
        fx.now,
    )
    .await;
    assert!(applied(outcome));
    {
        let b = book(&fx.book);
        assert_eq!(
            b.node_count("a", &at(KEY, 0), LANE, WIDGETS),
            units(10),
            "node a's row is never written by b"
        );
        assert_eq!(
            b.node_count("b", &at(KEY, 0), LANE, WIDGETS),
            units(-4),
            "b's own row goes negative"
        );
        assert_eq!(
            b.count(&at(KEY, 0), LANE, WIDGETS),
            units(6),
            "the sum is exact"
        );
    }
    let more = correct(
        &b_cells,
        OpId::from_parts(9, 2),
        &delta(&[(WIDGETS, units(-7))]),
        fx.now,
    )
    .await;
    assert!(
        matches!(more, Ok(Err(AdjustRefused::Exceeds { ref bucket, count, .. })) if bucket == KEY && count == Count::from_micros(units(6))),
        "capacity is the sum across nodes: {more:?}"
    );
    assert_eq!(book(&fx.book).count(&at(KEY, 0), LANE, WIDGETS), units(6));
}

#[tokio::test]
async fn a_change_between_read_and_commit_rebuilds_from_a_fresh_read() {
    // Another node's debit lands first: the rebuilt candidate sees 4 left and refuses 6.
    let fx = fixture("a", units(10), units(10));
    let racing = Racing::new(
        NodeRows {
            book: fx.book.clone(),
            node: "b",
        },
        // Another operator debits 6 on node c between this read and its commit.
        |book: &mut Book| book.put("c", &at(KEY, 0), LANE, WIDGETS, units(-6)),
    );
    let outcome = correct(
        &racing,
        OpId::from_parts(9, 3),
        &delta(&[(WIDGETS, units(-6))]),
        fx.now,
    )
    .await;
    assert!(
        matches!(outcome, Ok(Err(AdjustRefused::Exceeds { count, .. })) if count == Count::from_micros(units(4))),
        "{outcome:?}"
    );
    assert_eq!(
        book(&fx.book).count(&at(KEY, 0), LANE, WIDGETS),
        units(4),
        "never two debits past zero"
    );
    // Another node's accrual lands first: the rebuilt candidate applies against the larger sum.
    let fx = fixture("a", units(10), units(10));
    let racing = Racing::new(
        NodeRows {
            book: fx.book.clone(),
            node: "b",
        },
        // Another node accrues 5 between this read and its commit.
        |book: &mut Book| book.put("c", &at(KEY, 0), LANE, WIDGETS, units(5)),
    );
    let outcome = correct(
        &racing,
        OpId::from_parts(9, 4),
        &delta(&[(WIDGETS, units(-6))]),
        fx.now,
    )
    .await;
    assert!(applied(outcome));
    let b = book(&fx.book);
    assert_eq!(
        (b.applied, b.count(&at(KEY, 0), LANE, WIDGETS)),
        (1, units(9))
    );
}

/// A store whose rows change under every read: before each of the first `churns` commits another
/// node accrues one widget on the target row, so that commit's guard fails. Counts the plans
/// (one key read each) and the commits sent.
struct Churning {
    inner: NodeRows,
    churns: AtomicUsize,
    plans: AtomicUsize,
    commits: AtomicUsize,
}

impl Churning {
    fn new(inner: NodeRows, churns: usize) -> Self {
        Self {
            inner,
            churns: AtomicUsize::new(churns),
            plans: AtomicUsize::new(0),
            commits: AtomicUsize::new(0),
        }
    }
}

impl CorrectionCells for Churning {
    type Guard = Seen;
    async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
        self.inner.receipt(op).await
    }
    async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, Seen)> {
        self.plans.fetch_add(1, Ordering::SeqCst);
        self.inner.key_live(key_id).await
    }
    async fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> RecordStoreResult<(Vec<MeteringRow>, Seen)> {
        self.inner.metering(day, key_id).await
    }
    async fn usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, Seen)> {
        self.inner.usage(at).await
    }
    async fn commit(&self, candidate: &CorrectionCandidate<Seen>) -> RecordStoreResult<Commit> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        let churn = self
            .churns
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        if churn {
            book(&self.inner.book).put("c", &at(KEY, 0), LANE, WIDGETS, units(1));
        }
        self.inner.commit(candidate).await
    }
}

#[tokio::test]
async fn rows_that_change_on_every_re_read_end_at_plan_attempts_with_the_retryable_conflict() {
    // Port of money/FL's ledger_correction_cases
    // a_capacity_refusal_on_rows_that_change_on_every_re_read_answers_the_retryable_conflict:
    // the cold correction's rebuild bound (correction_candidate.rs `conflicts >= PLAN_ATTEMPTS`).
    let changes = delta(&[(WIDGETS, units(-6))]);

    // Every commit conflicts: exactly PLAN_ATTEMPTS plans and commits, then EXHAUSTED.
    let fx = fixture("a", units(10), units(10));
    let churning = Churning::new(
        NodeRows {
            book: fx.book.clone(),
            node: "b",
        },
        usize::MAX,
    );
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        correct(&churning, OpId::from_parts(9, 6), &changes, fx.now),
    )
    .await
    .expect("a view that keeps changing must end at its bound, not loop");
    match outcome {
        Err(error) => {
            assert!(
                error.to_string().contains("usage correction unresolved"),
                "the retryable conflict, got {error}"
            );
            assert_eq!(
                error.0, EXHAUSTED,
                "the bound's answer: its rows kept changing"
            );
        }
        Ok(answer) => panic!(
            "a view nobody could confirm must not be answered with a final answer: {answer:?}"
        ),
    }
    assert_eq!(
        churning.commits.load(Ordering::SeqCst),
        PLAN_ATTEMPTS,
        "one commit per plan, no attempt past the bound"
    );
    assert_eq!(
        churning.plans.load(Ordering::SeqCst),
        PLAN_ATTEMPTS,
        "no plan past the bound"
    );
    {
        let b = book(&fx.book);
        assert_eq!(b.applied, 0, "nothing applied");
        assert!(
            b.receipts.is_empty(),
            "no receipt: a retry with the same op is safe"
        );
        assert_eq!(b.node_count("b", &at(KEY, 0), LANE, WIDGETS), 0);
        assert_eq!(
            b.count(&at(KEY, 0), LANE, WIDGETS),
            units(10) + units(1) * i128::try_from(PLAN_ATTEMPTS).unwrap(),
            "only the churn landed"
        );
    }

    // One conflict fewer than the bound: the last attempt allowed commits from a fresh read.
    let fx = fixture("a", units(10), units(10));
    let churning = Churning::new(
        NodeRows {
            book: fx.book.clone(),
            node: "b",
        },
        PLAN_ATTEMPTS - 1,
    );
    let outcome = correct(&churning, OpId::from_parts(9, 7), &changes, fx.now).await;
    assert!(
        matches!(&outcome, Ok(Ok(CorrectionOutcome::Applied(deltas))) if deltas.iter().any(|d| d.address == at(KEY, 0) && d.unit == WIDGETS && d.micros == units(-6))),
        "{outcome:?}"
    );
    assert_eq!(churning.commits.load(Ordering::SeqCst), PLAN_ATTEMPTS);
    assert_eq!(churning.plans.load(Ordering::SeqCst), PLAN_ATTEMPTS);
    let b = book(&fx.book);
    assert_eq!(b.applied, 1, "applied once");
    assert_eq!(b.node_count("b", &at(KEY, 0), LANE, WIDGETS), units(-6));
    assert_eq!(
        b.count(&at(KEY, 0), LANE, WIDGETS),
        units(10) + units(1) * i128::try_from(PLAN_ATTEMPTS - 1).unwrap() - units(6),
        "the debit against the last fresh read"
    );
}

#[tokio::test]
async fn the_same_op_id_with_another_intent_is_refused_and_writes_nothing() {
    let fx = fixture(SHARED, units(10), units(10));
    let cells = SharedCell(fx.book.clone());
    let op = OpId::from_parts(9, 5);
    assert!(applied(
        correct(&cells, op, &delta(&[(WIDGETS, units(-1))]), fx.now).await
    ));
    assert!(correct(&cells, op, &delta(&[(WIDGETS, units(-2))]), fx.now)
        .await
        .is_err());
    let b = book(&fx.book);
    assert_eq!(
        (b.applied, b.count(&at(KEY, 0), LANE, WIDGETS)),
        (1, units(9))
    );
}

#[test]
fn an_admin_action_id_names_one_operation() {
    assert_eq!(
        correction_op_id(Some("act-1")),
        correction_op_id(Some("act-1"))
    );
    assert_ne!(
        correction_op_id(Some("act-1")),
        correction_op_id(Some("act-2"))
    );
    assert_ne!(correction_op_id(None), correction_op_id(None));
}

// ---- a table of cases, both layouts, each against its own written-out answer ----
//
// THE SWITCH (D4) retired today's shared-row path this table was compared against: every case now
// states what it must end in (CH4), so the table needs no second implementation.

/// One case: historical and dated widgets on the key's bucket, metered widgets on the day, the
/// delta, and what it must end in.
struct Case {
    historical: i128,
    dated: i128,
    metered: i128,
    changes: &'static [(&'static str, i128)],
    expected: Expected,
}

/// What one case must end in.
enum Expected {
    /// Applied: the historical and dated segments per unit afterwards; the audit rows hold the
    /// changes (a credit on `adjust:usage+`, a debit's magnitude on `adjust:usage-`).
    Applied {
        historical: &'static [(&'static str, i128)],
        dated: &'static [(&'static str, i128)],
    },
    /// Exceeds on the bucket, which held this many widgets.
    ExceedsBucket(i128),
    /// Exceeds on the day's metering, which held this many widgets.
    ExceedsMetering(i128),
    /// Unplaced: the window holds no segment of the lane.
    Unplaced,
    /// Empty: the delta moves nothing.
    Empty,
}

const CASES: &[Case] = &[
    // A debit drains the dated day first.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-2))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, units(1))],
        },
    },
    // The dated day to zero, the remainder from the historical segment.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-5))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(5))],
            dated: &[],
        },
    },
    // A credit lands on the dated day.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(4))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, units(7))],
        },
    },
    // Exceeds on the bucket.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(20),
        changes: &[(WIDGETS, units(-11))],
        expected: Expected::ExceedsBucket(units(10)),
    },
    // Exceeds on the day's metering.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(5),
        changes: &[(WIDGETS, units(-6))],
        expected: Expected::ExceedsMetering(units(5)),
    },
    // Fractional, two classes, one never seen before.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, -2_500_000), (GADGETS, 1_500_000)],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, 500_000), (GADGETS, 1_500_000)],
        },
    },
    // Unplaced: the window holds no segment of the lane.
    Case {
        historical: 0,
        dated: 0,
        metered: units(5),
        changes: &[(WIDGETS, units(-1))],
        expected: Expected::Unplaced,
    },
    // Empty.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, 0)],
        expected: Expected::Empty,
    },
];

fn canonical(mut row: UsageLedger) -> UsageLedger {
    canonical_ledger(&mut row).expect("a canonical row");
    row
}

/// A row entry: (row, lane, unit, signed micro-units).
type Entry = (UsageAddress, String, String, i128);

/// The usage rows of the key's bucket `id` (window 0) holding `historical` on the historical
/// segment of `raw` and `dated` on its segment dated `now`: the plain row and the dated row.
fn case_rows(
    id: &str,
    raw: RawRateEra,
    now: u64,
    historical: &[(&str, i128)],
    dated: &[(&str, i128)],
) -> Vec<Entry> {
    let mut rows = Vec::new();
    for (segment, counts) in [
        (BudgetEra::from(raw), historical),
        (BudgetEra::at(raw, now), dated),
    ] {
        for (unit, micros) in counts.iter().filter(|(_, micros)| *micros != 0) {
            rows.push((at(id, 0), LANE.to_owned(), (*unit).to_owned(), *micros));
            rows.push((
                at(&era_bucket(id), 0),
                cohort_lane(segment, LANE),
                (*unit).to_owned(),
                *micros,
            ));
        }
    }
    rows
}

impl Case {
    /// The rows seeded before the correction.
    fn seeded(&self, id: &str, raw: RawRateEra, now: u64) -> Vec<Entry> {
        case_rows(
            id,
            raw,
            now,
            &[(WIDGETS, self.historical)],
            &[(WIDGETS, self.dated)],
        )
    }

    /// Every row the correction reads, as it must read afterwards: refused, as seeded with no
    /// audit row; applied, the stated segments and the changes on the day's audit rows.
    fn after(&self, id: &str, raw: RawRateEra, now: u64) -> Vec<Entry> {
        let Expected::Applied { historical, dated } = &self.expected else {
            return self.seeded(id, raw, now);
        };
        let day = metering_bucket(now);
        let slot = adjustment_slot(id, LANE, raw);
        let mut rows = case_rows(id, raw, now, historical, dated);
        for (unit, micros) in self.changes {
            let bucket = if *micros > 0 {
                ADJUST_UP_BUCKET
            } else {
                ADJUST_DOWN_BUCKET
            };
            rows.push((
                at(bucket, day),
                slot.clone(),
                (*unit).to_owned(),
                micros.abs(),
            ));
        }
        rows
    }

    /// The refusal the case must answer (`None`: applied), on the key's bucket `bucket`.
    fn refusal(&self, bucket: &str, day: u64) -> Option<AdjustRefused> {
        let widgets = self
            .changes
            .iter()
            .find(|(unit, _)| *unit == WIDGETS)
            .map_or(0, |(_, micros)| *micros);
        let exceeds = |bucket: String, count: i128| AdjustRefused::Exceeds {
            bucket,
            class: WIDGETS.to_owned(),
            count: Count::from_micros(count),
            delta: Count::from_micros(widgets),
        };
        match self.expected {
            Expected::Applied { .. } => None,
            Expected::ExceedsBucket(count) => Some(exceeds(bucket.to_owned(), count)),
            Expected::ExceedsMetering(count) => Some(exceeds(format!("metering@{day}"), count)),
            Expected::Unplaced => Some(AdjustRefused::Unplaced {
                bucket: bucket.to_owned(),
                window: 0,
                class: WIDGETS.to_owned(),
            }),
            Expected::Empty => Some(AdjustRefused::Empty),
        }
    }
}

/// C1 over both layouts (today's shared cell; per-node rows seeded on node `a`, corrected from
/// node `b`) answers every case of the table as written out: the same outcome, and every row it
/// reads (plain, dated, both audit rows) summed as a fresh reader sees it.
#[tokio::test]
async fn the_candidate_answers_a_table_of_cases_on_both_layouts() {
    let raw = RawRateEra::entry(0, EntryId([91; 12]));
    for (index, case) in CASES.iter().enumerate() {
        let id = format!("vk_c1_eq_{index}");
        let now = crate::store::now();
        let day = metering_bucket(now);
        let metering = MeteringRow {
            pricing_version: EntryId([91; 12]).metering_version(),
            ..metering_row(&id, case.metered)
        };
        let shared: Shared = Arc::new(Mutex::new(Book::default()));
        let nodes: Shared = Arc::new(Mutex::new(Book::default()));
        for (target, node) in [(&shared, SHARED), (&nodes, "a")] {
            let mut b = book(target);
            b.keys.insert(id.clone(), true);
            b.metering.insert(day, vec![metering.clone()]);
            for (row, lane, unit, micros) in case.seeded(&id, raw, now) {
                b.put(node, &row, &lane, &unit, micros);
            }
        }
        let mut expected = Book::default();
        for (row, lane, unit, micros) in case.after(&id, raw, now) {
            expected.put(SHARED, &row, &lane, &unit, micros);
        }
        let changes = delta(case.changes);
        let adjustment = Adjustment {
            key_id: &id,
            set: "",
            lane: LANE,
            entry_era: raw.effective_from,
            entry_id: raw.entry_id,
            rate_card_epoch_ms: now * 1_000,
            delta: &changes,
            now,
        };
        let targets = vec![(id.clone(), 0)];
        let op = OpId::from_parts(10, u64::try_from(index).expect("a small index"));
        let on_shared = apply_correction_candidate(
            &SharedCell(shared.clone()),
            op,
            &adjustment,
            &targets,
            None,
            crate::store::now_ms(),
        )
        .await
        .expect("the shared layout reads");
        let on_nodes = apply_correction_candidate(
            &NodeRows {
                book: nodes.clone(),
                node: "b",
            },
            op,
            &adjustment,
            &targets,
            None,
            crate::store::now_ms(),
        )
        .await
        .expect("the per-node layout reads");
        for (name, outcome) in [("shared", &on_shared), ("per-node", &on_nodes)] {
            match (case.refusal(&id, day), outcome) {
                (None, Ok(CorrectionOutcome::Applied(_))) => {}
                (Some(want), Err(got)) => {
                    assert_eq!(&want, got, "case {index}, {name}: the refusal")
                }
                (want, got) => panic!("case {index}, {name}: want {want:?}, got {got:?}"),
            }
        }
        for address in [
            at(&id, 0),
            at(&era_bucket(&id), 0),
            at(ADJUST_UP_BUCKET, day),
            at(ADJUST_DOWN_BUCKET, day),
        ] {
            let want = canonical(expected.total(&address));
            assert_eq!(
                canonical(book(&shared).total(&address)),
                want,
                "case {index}, shared, {address:?}"
            );
            assert_eq!(
                canonical(book(&nodes).total(&address)),
                want,
                "case {index}, per-node, {address:?}"
            );
        }
    }
}

/// THE SWITCH (SW-CORR) against the FL race (money/FL, ledger_correction.rs): the FL test
/// `minimum_signed_delta_and_full_unsigned_downward_net_keep_their_magnitudes` corrects counts
/// served a moment ago while the flusher runs. A correction of counts this node holds in memory
/// reads the committed rows, THEN the node's memory (`NodeCorrectionCells::usage`). The money
/// writer's commit and the acknowledgement of it landing between the two leaves neither the stale
/// rows nor the memory (its debt is acknowledged) holding the counts: a valid correction must not
/// be refused (Unplaced, Exceeds) on a view the store no longer holds.
mod flush_race {
    use super::*;
    use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
    use crate::governance::batch::seam;
    use crate::governance::state::ledger_adjust::KERNEL_TEST_NODE;
    use crate::off_path::governance::correction_cells::{NodeCorrectionCells, RowsSeen};
    use busbar_contract::persistence::{
        BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Page,
        PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
    };
    use std::sync::atomic::AtomicI64;
    use std::time::Duration;

    const FR_LANE: &str = "widget-lane";
    const FR_GROUP: &str = "widgets";
    const FR_POOL: &str = "widget-pool";
    const FR_KEY: &str = "vk_widgets_race";

    type Hook = Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>;

    /// The actual store, counting the reads and scans that complete and running a one-shot hook
    /// right after the N-th of them counted from the moment it is armed.
    struct Raced {
        inner: Arc<dyn PersistenceBackend>,
        counted: AtomicUsize,
        remaining: AtomicI64,
        hook: Mutex<Option<Hook>>,
    }
    impl Raced {
        async fn after(&self) {
            self.counted.fetch_add(1, Ordering::SeqCst);
            if self.remaining.load(Ordering::SeqCst) > 0
                && self.remaining.fetch_sub(1, Ordering::SeqCst) == 1
            {
                let hook = self.hook.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook().await;
                }
            }
        }
    }
    impl PersistenceBackend for Raced {
        fn info(&self) -> BackendInfo {
            self.inner.info()
        }
        fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
            Box::pin(async move {
                let result = self.inner.read(request).await;
                self.after().await;
                result
            })
        }
        fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
            Box::pin(async move {
                let result = self.inner.scan(request).await;
                self.after().await;
                result
            })
        }
        fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
            self.inner.clock(dataset)
        }
        fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
            self.inner.commit(prepared, key)
        }
    }

    /// The node's cells, arming the hook at the first usage row the plan reads: it runs after the
    /// last committed-rows read of that row's cell and before the node's memory is read.
    struct RacedCells<'a> {
        inner: NodeCorrectionCells<'a>,
        backend: Arc<Raced>,
        reads_of_one_cell: i64,
        armed: AtomicBool,
    }
    impl CorrectionCells for RacedCells<'_> {
        type Guard = RowsSeen;
        async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
            self.inner.receipt(op).await
        }
        async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, RowsSeen)> {
            self.inner.key_live(key_id).await
        }
        async fn metering(
            &self,
            day: u64,
            key_id: &str,
        ) -> RecordStoreResult<(Vec<MeteringRow>, RowsSeen)> {
            self.inner.metering(day, key_id).await
        }
        async fn usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, RowsSeen)> {
            if self.armed.swap(false, Ordering::SeqCst) {
                self.backend
                    .remaining
                    .store(self.reads_of_one_cell, Ordering::SeqCst);
            }
            let read = self.inner.usage(at).await;
            self.backend.remaining.store(0, Ordering::SeqCst);
            read
        }
        async fn commit(
            &self,
            candidate: &CorrectionCandidate<RowsSeen>,
        ) -> RecordStoreResult<Commit> {
            self.inner.commit(candidate).await
        }
        async fn settle(
            &self,
            candidate: Option<&CorrectionCandidate<RowsSeen>>,
        ) -> RecordStoreResult<bool> {
            self.inner.settle(candidate).await
        }
    }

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

    #[tokio::test]
    async fn a_flush_landing_between_the_read_and_the_memory_does_not_refuse_a_valid_correction() {
        let groups = BTreeMap::from([
            (
                FR_POOL.to_string(),
                GroupCfg {
                    parent: None,
                    enabled: true,
                    limits: per_day(1_000_000),
                    ..Default::default()
                },
            ),
            (
                FR_GROUP.to_string(),
                GroupCfg {
                    parent: Some(FR_POOL.into()),
                    enabled: true,
                    limits: per_day(1_000_000),
                    ..Default::default()
                },
            ),
        ]);
        let cost = Arc::new(CostBasis::resolve_parts(None, 0, &groups));
        let key = Arc::new(VirtualKey {
            id: FR_KEY.into(),
            generation_hash: format!("h:{FR_KEY}"),
            name: FR_KEY.into(),
            enabled: true,
            group: Some(FR_GROUP.into()),
            revision: 1,
            ..Default::default()
        });
        let backend = Arc::new(Raced {
            inner: crate::real_store::native_backend().await,
            counted: AtomicUsize::new(0),
            remaining: AtomicI64::new(0),
            hook: Mutex::new(None),
        });
        let store = crate::real_store::core_over(backend.clone()).await;
        let gov = Arc::new(
            GovState::new_with_core(Arc::clone(&store), None, None)
                .await
                .expect("native Store constructs"),
        );
        store.identity().put_key(&key).await.expect("the key");
        let capture = seam::capture();
        let now = crate::store::now();
        let era = crate::rate_apply::effective_from_at(crate::store::now_ms());
        gov.try_admit(&cost, &key, "", now).expect("admitted");
        gov.record_counts_served_in_era(
            &cost,
            &key,
            "",
            FR_LANE,
            None,
            &BTreeMap::from([("widgets".to_string(), Count::from(100u64))]),
            now,
            RawRateEra::legacy(era),
        )
        .expect("accrued, in memory only");
        store
            .ledger()
            .add_metering(&MeteringDelta {
                pricing: None,
                scale: 0,
                key_id: FR_KEY.into(),
                bucket: metering_bucket(now),
                lane: FR_LANE.into(),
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
        let built: Vec<(TailId, crate::governance::batch::MoneyTail)> = capture
            .take()
            .into_iter()
            .enumerate()
            .map(|(at, built)| {
                (
                    TailId(u64::try_from(at).expect("a few tails")),
                    built.tail.expect("the tail was built"),
                )
            })
            .collect();
        assert!(!built.is_empty(), "the counts left in money tails");
        let writer = MoneyWriter::open(
            Arc::clone(&store),
            KERNEL_TEST_NODE,
            MoneyLatch::new(
                Duration::from_millis(100),
                1_000_000,
                tokio::time::Instant::now(),
            ),
        )
        .await
        .expect("a fresh node opens");
        let targets = correction_targets(&cost, &key, "", now);
        assert!(!targets.is_empty(), "the key's chain");
        // How many reads and scans one cell's committed-rows read takes: the hook runs after the
        // last of them, so the rows are those of before the flush and the memory is read after.
        let first = at(&targets[0].0, targets[0].1);
        backend.counted.store(0, Ordering::SeqCst);
        NodeCorrectionCells::with_memory(Arc::clone(&store), KERNEL_TEST_NODE, &gov)
            .usage(&first)
            .await
            .expect("a probe read of the first target");
        let reads_of_one_cell = i64::try_from(backend.counted.load(Ordering::SeqCst)).unwrap();
        assert!(reads_of_one_cell > 0, "a row read reads the store");
        // The flush: the money writer commits the tails, and its commit is acknowledged to the
        // cells (the release pass), as the money flusher does on each tick.
        let flushing = Arc::clone(&gov);
        *backend.hook.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                let mut writer = writer;
                writer.tick(built).await;
                seam::mark_committed(seam::generation().saturating_add(1));
                flushing.release_tailed_budgets();
            })
        }));
        let cells = RacedCells {
            inner: NodeCorrectionCells::with_memory(Arc::clone(&store), KERNEL_TEST_NODE, &gov),
            backend: Arc::clone(&backend),
            reads_of_one_cell,
            armed: AtomicBool::new(true),
        };
        let delta = BTreeMap::from([("widgets".to_string(), Count::from_micros(-60_000_000))]);
        let adj = Adjustment {
            key_id: FR_KEY,
            set: "",
            lane: FR_LANE,
            entry_era: era,
            entry_id: None,
            rate_card_epoch_ms: now * 1_000,
            delta: &delta,
            now,
        };
        let history = crate::rate_apply::dated_history();
        let outcome = apply_correction_candidate(
            &cells,
            correction_op_id(None),
            &adj,
            &targets,
            history.as_deref(),
            crate::store::now_ms(),
        )
        .await
        .expect("the correction reads");
        assert!(
            backend.hook.lock().unwrap().is_none(),
            "the flush landed between the read and the judgement"
        );
        match outcome {
            Err(refused @ (AdjustRefused::Unplaced { .. } | AdjustRefused::Exceeds { .. })) => {
                panic!(
                    "a valid correction was refused for good on a view the store no longer \
                     holds: {refused:?}"
                )
            }
            other => assert!(
                matches!(other, Ok(CorrectionOutcome::Applied(_))),
                "the correction is applied on the rows the store holds: {other:?}"
            ),
        }
        drop(capture);
    }
}
