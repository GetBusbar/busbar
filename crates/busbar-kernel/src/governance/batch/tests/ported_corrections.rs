// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from the correction suites deleted at D4: governance/tests/ledger_correction_cases.rs,
//! ledger_correction_tests.rs, exact_debt_recovery_math_tests.rs (dated cover), and
//! unit_checkpoint_laneless.rs:191 (designer CHANGE 14:25 groups B3 and B8, and F).
//!
//! Every case runs the cold path's correction (C1 `apply_correction_candidate`) over the M10
//! per-node layout: counts accrued by node `a`, the correction written by node `b` as signed
//! deltas on its own rows, every reader summing across nodes. The in-memory book is the C1
//! suite's per-node layout (copied; C2X holds correction_candidate_tests.rs), plus a counter of
//! commit attempts and a racing writer that really writes.
//!
//! - :179: a correction naming a same-timestamp SIBLING entry is refused Unplaced; the owning
//!   entry corrects;
//! - :603: a future epoch is refused for both signs and every row is unchanged;
//! - :497, :560: a correction racing new usage, a refund and a window roll keeps all of them;
//! - :666, :845: a foreign write between read and commit rebuilds ONCE from a fresh read;
//! - :326, :356: counts above i64 stay exact through a correction;
//! - ledger_correction_tests:7: an overflowing correction is refused whole, nothing written;
//! - laneless.rs:191: a correction leaves no unnamed-lane row;
//! - exact_debt_recovery_math:188, :232 (B8): two dated debits of two days never use one
//!   historical cover twice, and a lane-unit's cover is never another unit's;
//! - F: the C1 equivalence table's expected rows FROZEN (designer ruling 5): the per-node candidate
//!   must produce exactly these rows; while today's path exists, correction_candidate_tests'
//!   `the_candidate_matches_todays_path_for_a_table_of_cases` proves the candidate equals today's
//!   path, so together today's path equals the frozen rows; at D4 this table alone remains.
//!
//! Not verified (nothing compiled): the exact refusal each corner case answers is the source's;
//! where the cold path answers another variant, CI says so.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::governance::state::ledger_adjust::{
    AdjustRefused, Adjustment, ADJUST_DOWN_BUCKET, ADJUST_UP_BUCKET,
};
use crate::governance::{cohort_lane, era_bucket, metering_bucket, BudgetEra, MeteringRow};
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, Commit, CorrectionCandidate, CorrectionCells, CorrectionOutcome,
    REDRIVES,
};
use crate::off_path::governance::ledger::adjustment_slot;
use busbar_contract::count::{Count, COUNT_SCALE};
use busbar_contract::records::correction::UsageAddress;
use busbar_contract::records::{
    LaneTokens, OpId, RecordStoreError, RecordStoreResult, UsageLedger,
};
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

const LANE: &str = "m";
const WIDGETS: &str = "widgets";
const GADGETS: &str = "gadgets";
const KEY: &str = "vk_del_corrections";

const fn units(n: i128) -> i128 {
    n * 1_000_000
}

fn at(bucket: &str, window: u64) -> UsageAddress {
    UsageAddress {
        bucket_id: bucket.into(),
        window_start: window,
    }
}

// ---- the per-node layout over one in-memory book (the C1 suite's, with counters) ----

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
    /// (row, node) -> (requests, billable requests): the fee dimension, signed per node.
    fees: BTreeMap<(UsageAddress, String), (i64, i64)>,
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

    fn put_fee(&mut self, node: &str, at: &UsageAddress, requests: i64, billable: i64) {
        let slot = self.fees.entry((at.clone(), node.to_owned())).or_default();
        slot.0 += requests;
        slot.1 += billable;
    }

    /// The summed (requests, billable requests) of a row.
    fn fee_total(&self, at: &UsageAddress) -> (i64, i64) {
        self.fees
            .iter()
            .filter(|((address, _), _)| address == at)
            .fold((0, 0), |(r, b), (_, (dr, db))| (r + dr, b + db))
    }

    fn node_rows(&self, at: &UsageAddress) -> Vec<(String, Units)> {
        self.rows
            .iter()
            .filter(|((address, _), _)| address == at)
            .map(|((_, node), units)| (node.clone(), units.clone()))
            .collect()
    }

    fn count(&self, at: &UsageAddress, lane: &str, unit: &str) -> i128 {
        summed(&self.rows, at, lane, unit)
    }

    fn node_count(&self, node: &str, at: &UsageAddress, lane: &str, unit: &str) -> i128 {
        self.rows
            .get(&(at.clone(), node.to_owned()))
            .and_then(|units| units.get(&(lane.to_owned(), unit.to_owned())))
            .copied()
            .unwrap_or(0)
    }

    /// Every nonzero summed count, per (row, lane, unit): what a fresh reader sees.
    fn view(&self) -> BTreeMap<(UsageAddress, String, String), i128> {
        let mut out: BTreeMap<(UsageAddress, String, String), i128> = BTreeMap::new();
        for ((address, _), units) in &self.rows {
            for ((lane, unit), micros) in units {
                *out.entry((address.clone(), lane.clone(), unit.clone()))
                    .or_default() += *micros;
            }
        }
        out.retain(|_, micros| *micros != 0);
        out
    }

    fn total(&self, at: &UsageAddress) -> UsageLedger {
        let mut lanes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
        for (_, units) in self.node_rows(at) {
            for ((lane, unit), micros) in units {
                *lanes.entry(lane).or_default().entry(unit).or_default() += micros;
            }
        }
        let (requests, billable) = self.fee_total(at);
        UsageLedger {
            requests: u64::try_from(requests).expect("requests never below zero"),
            billable_requests: u64::try_from(billable).expect("billable never below zero"),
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
            let slot = next
                .entry((delta.address.clone(), node.to_owned()))
                .or_default()
                .entry((delta.lane.clone(), delta.unit.clone()))
                .or_default();
            *slot = slot
                .checked_add(delta.micros)
                .ok_or_else(|| RecordStoreError::fixed("a node row leaves the count range"))?;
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

/// What another writer does between this correction's read and its commit (once).
type Race = Box<dyn FnOnce(&mut Book) + Send>;

/// Node `node`'s per-node rows; a racing writer may land a real change before the first commit.
struct NodeRows {
    book: Shared,
    node: &'static str,
    race: Mutex<Option<Race>>,
    commits: AtomicUsize,
    /// How many of the next commits answer an error AFTER the book has answered them (their
    /// effect, if any, kept): a lost reply, of an applied commit or of a refused one alike.
    lost_replies: AtomicUsize,
}

impl NodeRows {
    fn new(book: &Shared, node: &'static str) -> Self {
        Self {
            book: Arc::clone(book),
            node,
            race: Mutex::new(None),
            commits: AtomicUsize::new(0),
            lost_replies: AtomicUsize::new(0),
        }
    }
    fn racing(
        book: &Shared,
        node: &'static str,
        race: impl FnOnce(&mut Book) + Send + 'static,
    ) -> Self {
        let rows = Self::new(book, node);
        *rows.race.lock().unwrap() = Some(Box::new(race));
        rows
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
        self.commits.fetch_add(1, Ordering::SeqCst);
        let race = self.race.lock().unwrap_or_else(|p| p.into_inner()).take();
        let mut held = book(&self.book);
        if let Some(race) = race {
            race(&mut *held);
        }
        let committed = held.commit(self.node, candidate)?;
        if self
            .lost_replies
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(RecordStoreError::fixed(
                "the commit was answered; its reply was lost",
            ));
        }
        Ok(committed)
    }
}

// ---- fixtures ----

fn metering_row(key_id: &str, version: &str, micros: i128) -> MeteringRow {
    MeteringRow {
        pricing: None,
        scale: COUNT_SCALE,
        key_id: key_id.into(),
        lane: LANE.into(),
        provider: String::new(),
        requests: 1,
        billable_requests: 1,
        key_group_at_use: String::new(),
        pricing_version: version.into(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([(WIDGETS.to_owned(), micros)]),
    }
}

/// `plain` widgets accrued by node `a` on the key's own all-time bucket, legacy era 0, and
/// `metered` widgets in today's metering.
fn legacy_book(plain: i128, metered: i128, now: u64) -> Shared {
    let mut b = Book::default();
    b.keys.insert(KEY.into(), true);
    if plain != 0 {
        b.put("a", &at(KEY, 0), LANE, WIDGETS, plain);
    }
    b.metering
        .insert(metering_bucket(now), vec![metering_row(KEY, "", metered)]);
    Arc::new(Mutex::new(b))
}

fn changes(pairs: &[(&str, i128)]) -> BTreeMap<String, Count> {
    pairs
        .iter()
        .map(|(unit, micros)| ((*unit).to_owned(), Count::from_micros(*micros)))
        .collect()
}

fn legacy(delta: &BTreeMap<String, Count>, now: u64) -> Adjustment<'_, Count> {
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

async fn correct(
    cells: &NodeRows,
    op: OpId,
    adj: &Adjustment<'_, Count>,
    targets: &[(String, u64)],
) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
    let history = crate::rate_apply::dated_history();
    apply_correction_candidate(
        cells,
        op,
        adj,
        targets,
        history.as_deref(),
        crate::store::now_ms(),
    )
    .await
}

fn own() -> Vec<(String, u64)> {
    vec![(KEY.to_owned(), 0)]
}

/// A snapshot of everything a reader or a retry could see.
fn facts(shared: &Shared) -> (BTreeMap<(UsageAddress, String, String), i128>, usize, usize) {
    let b = book(shared);
    (b.view(), b.receipts.len(), b.applied)
}

// ---- the cases ----

/// ledger_correction_cases:603.
#[tokio::test]
async fn a_future_epoch_is_refused_for_both_signs_and_every_row_is_unchanged() {
    let now = crate::store::now();
    for change in [units(-1), units(1)] {
        let shared = legacy_book(units(10), units(10), now);
        let before = facts(&shared);
        let delta = changes(&[(WIDGETS, change)]);
        let future = crate::store::now_ms() + 60_000;
        let adj = Adjustment {
            rate_card_epoch_ms: future,
            ..legacy(&delta, now)
        };
        let outcome = correct(
            &NodeRows::new(&shared, "b"),
            OpId::from_parts(31, 1),
            &adj,
            &own(),
        )
        .await;
        assert!(
            matches!(
                outcome,
                Ok(Err(AdjustRefused::FutureEpoch { at, now: judged }))
                    if at == future && judged < future
            ),
            "change {change}: {outcome:?}"
        );
        assert_eq!(facts(&shared), before, "change {change}: no fact changed");
    }
}

/// ledger_correction_cases:497, :560, :666, :845: between the correction's read and its commit
/// another writer lands new usage (+4), a refund (-1) and a new window's row. The commit fails
/// on its guard, the correction is rebuilt ONCE from a fresh read, and every one of them is kept.
#[tokio::test]
async fn a_correction_racing_usage_a_refund_and_a_window_roll_rebuilds_once_and_keeps_them_all() {
    let now = crate::store::now();
    let shared = legacy_book(units(10), units(10), now);
    // The fee dimension (ledger_correction_cases:714-747): one admitted, billable request.
    book(&shared).put_fee("a", &at(KEY, 0), 1, 1);
    let rolled = at(KEY, 86_400);
    let next = rolled.clone();
    let cells = NodeRows::racing(&shared, "b", move |b| {
        b.put("a", &at(KEY, 0), LANE, WIDGETS, units(4));
        b.put("a", &at(KEY, 0), LANE, WIDGETS, units(-1));
        // Foreign requests (another node) and the refund of the admitted request's fee.
        b.put_fee("c", &at(KEY, 0), 5, 0);
        b.put_fee("a", &at(KEY, 0), 0, -1);
        b.put("a", &next, LANE, WIDGETS, units(2));
    });
    let delta = changes(&[(WIDGETS, units(-3))]);
    let outcome = correct(
        &cells,
        OpId::from_parts(31, 2),
        &legacy(&delta, now),
        &own(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "{outcome:?}"
    );
    assert_eq!(
        cells.commits.load(Ordering::SeqCst),
        2,
        "one conflicted commit, one rebuilt from a fresh read"
    );
    let b = book(&shared);
    assert_eq!(b.applied, 1, "applied once");
    assert_eq!(
        b.count(&at(KEY, 0), LANE, WIDGETS),
        units(10 + 4 - 1 - 3),
        "the usage, the refund and the correction, each once"
    );
    assert_eq!(b.count(&rolled, LANE, WIDGETS), units(2), "the new window");
    assert_eq!(
        b.fee_total(&at(KEY, 0)),
        (1 + 5, 0),
        "the foreign requests and the fee refund are kept; the correction moves no request"
    );
    assert_eq!(
        b.node_count("a", &at(KEY, 0), LANE, WIDGETS),
        units(13),
        "the accruing node's own row is never written by the correction"
    );
}

/// ledger_correction_cases:326, :356: counts above i64 stay exact through a correction.
#[tokio::test]
async fn counts_above_i64_stay_exact_through_a_correction() {
    let now = crate::store::now();
    let big = 2 * i128::from(i64::MAX);
    let shared = legacy_book(big, big, now);
    let debit = i128::from(i64::MAX) + 1;
    let delta = changes(&[(WIDGETS, -debit)]);
    let outcome = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(31, 3),
        &legacy(&delta, now),
        &own(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "{outcome:?}"
    );
    let b = book(&shared);
    assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), big - debit, "exact");
    assert_eq!(
        b.node_count("b", &at(KEY, 0), LANE, WIDGETS),
        -debit,
        "the correcting node's signed row"
    );
}

/// [`legacy_book`] with a SECOND class: `gadgets` accrued by node `a` beside the widgets (the same
/// row), `metered_gadgets` in today's metering row, and one admitted, billable request on the
/// row's fee dimension. A correction moving both classes can then be refused WHOLE or not: the
/// source's candidates (ledger_correction_tests:7, :22) paired a valid part with the invalid one.
fn two_class_book(
    widgets: i128,
    gadgets: i128,
    metered_widgets: i128,
    metered_gadgets: i128,
    now: u64,
) -> Shared {
    let shared = legacy_book(widgets, metered_widgets, now);
    {
        let mut b = book(&shared);
        b.put("a", &at(KEY, 0), LANE, GADGETS, gadgets);
        b.put_fee("a", &at(KEY, 0), 1, 1);
        for row in b
            .metering
            .get_mut(&metering_bucket(now))
            .into_iter()
            .flatten()
        {
            row.usage_units.insert(GADGETS.to_owned(), metered_gadgets);
        }
    }
    shared
}

/// The source's "refused whole" needs a part that is valid ON ITS OWN in the same state: the
/// gadgets debit of `delta`'s pair, run alone over a fresh copy of the same book, applies.
async fn the_valid_part_alone_applies(shared: Shared, op: OpId, now: u64) {
    let alone = changes(&[(GADGETS, units(-1))]);
    let outcome = correct(
        &NodeRows::new(&shared, "b"),
        op,
        &legacy(&alone, now),
        &own(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "the gadgets debit alone is valid: {outcome:?}"
    );
    assert_eq!(
        book(&shared).count(&at(KEY, 0), LANE, GADGETS),
        units(4),
        "the gadgets debit alone moves its count"
    );
}

/// ledger_correction_tests:7: a correction whose result leaves the count range is refused WHOLE.
/// Its candidate pairs a valid part (a debit of 1 gadget of the 5 held, metered 10) with the
/// overflowing one (+2 micro-widgets on a count at i128::MAX - 1), the gadgets first in class
/// order, as the source paired a valid request with the overflowing unit: nothing of either is
/// written, no commit is even sent, and the fee dimension is untouched. The gadgets debit alone,
/// over the same state, applies (so the whole-refusal is not trivial).
#[tokio::test]
async fn an_overflowing_correction_is_refused_whole_and_writes_nothing() {
    let now = crate::store::now();
    let fixture = || two_class_book(i128::MAX - 1, units(5), i128::MAX - 1, units(10), now);
    let shared = fixture();
    let before = facts(&shared);
    let delta = changes(&[(GADGETS, units(-1)), (WIDGETS, 2)]);
    let cells = NodeRows::new(&shared, "b");
    let outcome = correct(
        &cells,
        OpId::from_parts(31, 4),
        &legacy(&delta, now),
        &own(),
    )
    .await;
    assert!(
        !matches!(outcome, Ok(Ok(_))),
        "an overflowing correction is never applied: {outcome:?}"
    );
    assert_eq!(facts(&shared), before, "nothing written");
    assert_eq!(
        cells.commits.load(Ordering::SeqCst),
        0,
        "refused before any commit: not even the valid gadgets part is sent"
    );
    {
        let b = book(&shared);
        assert_eq!(
            b.count(&at(KEY, 0), LANE, GADGETS),
            units(5),
            "the valid part is not applied"
        );
        assert_eq!(b.fee_total(&at(KEY, 0)), (1, 1), "no request moved");
    }
    the_valid_part_alone_applies(fixture(), OpId::from_parts(31, 11), now).await;
}

/// unit_checkpoint_laneless:191: a correction leaves no unnamed-lane row.
#[tokio::test]
async fn a_correction_leaves_no_unnamed_lane_row() {
    let now = crate::store::now();
    let shared = legacy_book(units(10), units(10), now);
    let delta = changes(&[(WIDGETS, units(-6))]);
    let outcome = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(31, 5),
        &legacy(&delta, now),
        &own(),
    )
    .await;
    let Ok(Ok(CorrectionOutcome::Applied(deltas))) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(
        deltas.iter().all(|delta| !delta.lane.is_empty()),
        "{deltas:?}"
    );
    assert!(
        book(&shared)
            .view()
            .keys()
            .all(|(_, lane, _)| !lane.is_empty()),
        "no unnamed-lane row"
    );
}

/// The entry-era fixture: `historical` and `dated` widgets of `raw` on the key's dated row (and
/// their sum on the plain row), on node `a`; today's metering of the key under `versions`.
fn entry_book(
    raw: RawRateEra,
    historical: i128,
    dated: i128,
    metered: &[(&str, i128)],
    now: u64,
) -> Shared {
    let mut b = Book::default();
    b.keys.insert(KEY.into(), true);
    if historical + dated != 0 {
        b.put("a", &at(KEY, 0), LANE, WIDGETS, historical + dated);
        let era_row = at(&era_bucket(KEY), 0);
        b.put(
            "a",
            &era_row,
            &cohort_lane(BudgetEra::from(raw), LANE),
            WIDGETS,
            historical,
        );
        b.put(
            "a",
            &era_row,
            &cohort_lane(BudgetEra::at(raw, now), LANE),
            WIDGETS,
            dated,
        );
    }
    b.metering.insert(
        metering_bucket(now),
        metered
            .iter()
            .map(|(version, micros)| metering_row(KEY, version, *micros))
            .collect(),
    );
    Arc::new(Mutex::new(b))
}

fn entry(raw: RawRateEra, delta: &BTreeMap<String, Count>, now: u64) -> Adjustment<'_, Count> {
    Adjustment {
        entry_era: raw.effective_from,
        entry_id: raw.entry_id,
        ..legacy(delta, now)
    }
}

/// ledger_correction_cases:179: two entries with the same timestamp; the counts belong to the
/// first. A correction naming the SIBLING is refused Unplaced and writes nothing; naming the
/// owning entry, it applies.
#[tokio::test]
async fn a_correction_naming_a_same_timestamp_sibling_entry_is_refused_unplaced() {
    let now = crate::store::now();
    let first = RawRateEra::entry(0, EntryId([3; 12]));
    let second = RawRateEra::entry(0, EntryId([4; 12]));
    let (first_version, second_version) = (
        EntryId([3; 12]).metering_version(),
        EntryId([4; 12]).metering_version(),
    );
    let shared = entry_book(
        first,
        0,
        units(10),
        &[
            (first_version.as_str(), units(10)),
            (second_version.as_str(), units(10)),
        ],
        now,
    );
    let before = facts(&shared);
    let delta = changes(&[(WIDGETS, units(-4))]);
    let sibling = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(31, 6),
        &entry(second, &delta, now),
        &own(),
    )
    .await;
    assert!(
        matches!(sibling, Ok(Err(AdjustRefused::Unplaced { .. }))),
        "the sibling does not own the counts: {sibling:?}"
    );
    assert_eq!(facts(&shared), before, "nothing written");
    let owner = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(31, 7),
        &entry(first, &delta, now),
        &own(),
    )
    .await;
    assert!(
        matches!(owner, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "{owner:?}"
    );
    assert_eq!(book(&shared).count(&at(KEY, 0), LANE, WIDGETS), units(6));
}

/// exact_debt_recovery_math:188, :232 (B8), order stated (designer N6B: never an accident of key
/// order): a debit takes its OWN dated day first, then the same lane-unit's historical cohort;
/// successive debits share the historical cover and never use it twice; another unit's cover is
/// never taken. (The source's two days need two epochs on past days; here every debit is today's:
/// the second finds its own day already spent, which is the same rule.)
#[tokio::test]
async fn successive_dated_debits_never_use_one_historical_cover_twice() {
    let now = crate::store::now();
    let raw = RawRateEra::entry(0, EntryId([91; 12]));
    let version = EntryId([91; 12]).metering_version();
    let shared = entry_book(
        raw,
        units(5),
        units(1),
        &[(version.as_str(), units(100))],
        now,
    );
    // Another unit's historical cover on the same lane: never a widgets debit's.
    {
        let mut b = book(&shared);
        let era_row = at(&era_bucket(KEY), 0);
        b.put("a", &at(KEY, 0), LANE, GADGETS, units(10));
        b.put(
            "a",
            &era_row,
            &cohort_lane(BudgetEra::from(raw), LANE),
            GADGETS,
            units(10),
        );
    }
    let historical = cohort_lane(BudgetEra::from(raw), LANE);
    let today = cohort_lane(BudgetEra::at(raw, now), LANE);
    let era_row = at(&era_bucket(KEY), 0);

    // First debit: 3 = today's 1, then 2 of the historical cover.
    let first = changes(&[(WIDGETS, units(-3))]);
    let outcome = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(31, 8),
        &entry(raw, &first, now),
        &own(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "{outcome:?}"
    );
    {
        let b = book(&shared);
        assert_eq!(b.count(&era_row, &today, WIDGETS), 0, "its own day first");
        assert_eq!(
            b.count(&era_row, &historical, WIDGETS),
            units(3),
            "then the cover"
        );
    }

    // Second debit: 4 > the 3 of cover left (today's day is spent): refused, nothing taken twice.
    let second = changes(&[(WIDGETS, units(-4))]);
    let before = facts(&shared);
    let outcome = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(31, 9),
        &entry(raw, &second, now),
        &own(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Err(AdjustRefused::Exceeds { .. }))),
        "the cover already used is not used again, and gadgets never cover widgets: {outcome:?}"
    );
    assert_eq!(facts(&shared), before);

    // Third: exactly the cover left.
    let third = changes(&[(WIDGETS, units(-3))]);
    let outcome = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(31, 10),
        &entry(raw, &third, now),
        &own(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "{outcome:?}"
    );
    let b = book(&shared);
    assert_eq!(
        b.count(&era_row, &historical, WIDGETS),
        0,
        "the cover, used once in total"
    );
    assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), 0);
    assert_eq!(
        b.count(&era_row, &historical, GADGETS),
        units(10),
        "another unit's cover"
    );
}

/// ledger_correction_tests:22 (the refund floor): a correction that would take a count below zero
/// is refused WHOLE (the variant `Exceeds`). Its candidate pairs a valid part (a debit of 1 gadget
/// of the 5 held) with the one below the floor (2 widgets of the 1 held), the gadgets first in
/// class order, as the source paired a valid request refund with the unit below zero: nothing of
/// either is written, no commit is sent, and the fee dimension is untouched. The gadgets debit
/// alone, over the same state, applies (so the whole-refusal is not trivial).
#[tokio::test]
async fn a_correction_below_zero_is_refused_whole_and_writes_nothing() {
    let now = crate::store::now();
    let fixture = || two_class_book(units(1), units(5), units(10), units(10), now);
    let shared = fixture();
    let before = facts(&shared);
    let delta = changes(&[(GADGETS, units(-1)), (WIDGETS, units(-2))]);
    let cells = NodeRows::new(&shared, "b");
    let outcome = correct(
        &cells,
        OpId::from_parts(33, 1),
        &legacy(&delta, now),
        &own(),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Err(AdjustRefused::Exceeds { .. }))),
        "{outcome:?}"
    );
    assert_eq!(facts(&shared), before, "nothing written");
    assert_eq!(
        cells.commits.load(Ordering::SeqCst),
        0,
        "refused before any commit: not even the valid gadgets part is sent"
    );
    {
        let b = book(&shared);
        assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), units(1));
        assert_eq!(
            b.count(&at(KEY, 0), LANE, GADGETS),
            units(5),
            "the valid part is not applied"
        );
        assert_eq!(b.fee_total(&at(KEY, 0)), (1, 1), "no request moved");
    }
    the_valid_part_alone_applies(fixture(), OpId::from_parts(33, 11), now).await;
}

/// Two same-timestamp entries' counts on node `a`: `widgets_a` under entry `a`, `widgets_b` under
/// entry `b`, each with its own metering version today.
fn two_entry_book(
    a: RawRateEra,
    b: RawRateEra,
    widgets_a: i128,
    widgets_b: i128,
    now: u64,
) -> Shared {
    let mut book = Book::default();
    book.keys.insert(KEY.into(), true);
    book.put("a", &at(KEY, 0), LANE, WIDGETS, widgets_a + widgets_b);
    let era_row = at(&era_bucket(KEY), 0);
    for (raw, widgets) in [(a, widgets_a), (b, widgets_b)] {
        book.put(
            "a",
            &era_row,
            &cohort_lane(BudgetEra::at(raw, now), LANE),
            WIDGETS,
            widgets,
        );
    }
    let version = |raw: RawRateEra| raw.entry_id.expect("an entry").metering_version();
    book.metering.insert(
        metering_bucket(now),
        vec![
            metering_row(KEY, &version(a), widgets_a),
            metering_row(KEY, &version(b), widgets_b),
        ],
    );
    Arc::new(Mutex::new(book))
}

/// ledger_correction_cases:1427: an independent entry's refund posts while only the MATCHING
/// entry's negative is held back: a debit of entry `b` beyond its own counts is refused and moves
/// nothing, and the debit of entry `a` (same timestamp) applies on `a`'s cohort only.
#[tokio::test]
async fn an_independent_entry_s_refund_posts_while_only_the_matching_entry_s_negative_is_refused() {
    let now = crate::store::now();
    let a = RawRateEra::entry(0, EntryId([81; 12]));
    let b = RawRateEra::entry(0, EntryId([82; 12]));
    let shared = two_entry_book(a, b, units(3), units(1), now);
    let era_row = at(&era_bucket(KEY), 0);
    let (lane_a, lane_b) = (
        cohort_lane(BudgetEra::at(a, now), LANE),
        cohort_lane(BudgetEra::at(b, now), LANE),
    );
    let over = changes(&[(WIDGETS, units(-2))]);
    let before = facts(&shared);
    let refused = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(33, 2),
        &entry(b, &over, now),
        &own(),
    )
    .await;
    assert!(
        matches!(refused, Ok(Err(AdjustRefused::Exceeds { .. }))),
        "entry b holds 1: {refused:?}"
    );
    assert_eq!(
        facts(&shared),
        before,
        "the matching entry's negative moved nothing"
    );
    let refund = changes(&[(WIDGETS, units(-2))]);
    let posted = correct(
        &NodeRows::new(&shared, "b"),
        OpId::from_parts(33, 3),
        &entry(a, &refund, now),
        &own(),
    )
    .await;
    assert!(
        matches!(posted, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "{posted:?}"
    );
    let book = book(&shared);
    assert_eq!(
        book.count(&era_row, &lane_a, WIDGETS),
        units(1),
        "entry a: 3 - 2"
    );
    assert_eq!(
        book.count(&era_row, &lane_b, WIDGETS),
        units(1),
        "entry b untouched"
    );
    assert_eq!(book.count(&at(KEY, 0), LANE, WIDGETS), units(2));
}

/// ledger_correction_cases:1092: a correction that LANDED is not applied again by a restarted
/// process retrying the same operation, and the foreign basis written since is kept. The first
/// process's commit applies and EVERY reply of it is lost (the send and each of its [`REDRIVES`]
/// redrives of the identical candidate), so it answers an unknown outcome; then it dies. Another
/// node lands new usage, the restarted process (new cells) retries the operation: the receipt
/// answers AlreadyApplied and the restart sends NO commit (the source's "reboot never resubmits
/// the conditional request": one backend correction call in all). The restarted node's own later
/// usage adds on top.
#[tokio::test]
async fn a_landed_correction_retried_after_a_restart_keeps_the_foreign_basis_and_applies_once() {
    let now = crate::store::now();
    let shared = legacy_book(units(10), units(10), now);
    let op = OpId::from_parts(33, 4);
    let delta = changes(&[(WIDGETS, units(-4))]);
    let dying = NodeRows::new(&shared, "b");
    dying.lost_replies.store(REDRIVES + 1, Ordering::SeqCst);
    let first = correct(&dying, op, &legacy(&delta, now), &own()).await;
    assert!(
        first.is_err(),
        "every reply was lost: the first process cannot know the outcome: {first:?}"
    );
    assert_eq!(
        dying.commits.load(Ordering::SeqCst),
        REDRIVES + 1,
        "the send and its redrives, all of the identical candidate"
    );
    {
        let b = book(&shared);
        assert_eq!(
            b.applied, 1,
            "the first send applied; the redrives found its receipt"
        );
        assert_eq!(b.count(&at(KEY, 0), LANE, WIDGETS), units(6));
    }
    drop(dying);
    // Another node lands new usage; then the restarted process (new cells) retries the operation.
    book(&shared).put("c", &at(KEY, 0), LANE, WIDGETS, units(5));
    let restarted = NodeRows::new(&shared, "b");
    let retried = correct(&restarted, op, &legacy(&delta, now), &own()).await;
    assert!(
        matches!(retried, Ok(Ok(CorrectionOutcome::AlreadyApplied))),
        "{retried:?}"
    );
    assert_eq!(
        restarted.commits.load(Ordering::SeqCst),
        0,
        "the restart never resubmits the request"
    );
    // The restarted node's own later usage.
    book(&shared).put("b", &at(KEY, 0), LANE, WIDGETS, units(2));
    let book = book(&shared);
    assert_eq!(book.applied, 1, "applied once");
    assert_eq!(book.receipts.len(), 1);
    assert_eq!(
        book.count(&at(KEY, 0), LANE, WIDGETS),
        units(10 - 4 + 5 + 2),
        "the correction once, the foreign usage and the later usage kept"
    );
    assert_eq!(book.node_count("c", &at(KEY, 0), LANE, WIDGETS), units(5));
    assert_eq!(
        book.node_count("b", &at(KEY, 0), LANE, WIDGETS),
        units(-4 + 2),
        "the correcting node's row: the correction once, then its own usage"
    );
}

/// ledger_correction_cases:1186: the commit applies and its reply is lost. The cold path redrives
/// the IDENTICAL candidate within the call; the redrive is refused (the receipt is present) and
/// the receipt names this intent, so the call answers Applied, once (two sends, one effect). A
/// retry of the same operation then finds the receipt and sends nothing at all (the source's
/// "the definitive backend decision is retained": no backend replay, one effect).
#[tokio::test]
async fn a_correction_whose_reply_is_lost_is_found_by_its_receipt_and_applies_once() {
    let now = crate::store::now();
    let shared = legacy_book(units(10), units(10), now);
    let op = OpId::from_parts(33, 5);
    let delta = changes(&[(WIDGETS, units(-3))]);
    let cells = NodeRows::new(&shared, "b");
    cells.lost_replies.store(1, Ordering::SeqCst);
    let lost = correct(&cells, op, &legacy(&delta, now), &own()).await;
    assert!(
        matches!(lost, Ok(Ok(CorrectionOutcome::Applied(_)))),
        "the lost reply is resolved by the redrive and the receipt: {lost:?}"
    );
    assert_eq!(
        cells.commits.load(Ordering::SeqCst),
        2,
        "the send whose reply was lost, and one redrive"
    );
    assert_eq!(book(&shared).applied, 1, "it applied once");
    let retried = correct(&cells, op, &legacy(&delta, now), &own()).await;
    assert!(
        matches!(retried, Ok(Ok(CorrectionOutcome::AlreadyApplied))),
        "{retried:?}"
    );
    assert_eq!(
        cells.commits.load(Ordering::SeqCst),
        2,
        "the retry sends nothing: no backend replay"
    );
    let book = book(&shared);
    assert_eq!(book.applied, 1, "applied once");
    assert_eq!(book.receipts.len(), 1);
    assert_eq!(book.count(&at(KEY, 0), LANE, WIDGETS), units(7));
    assert_eq!(book.node_count("b", &at(KEY, 0), LANE, WIDGETS), units(-3));
}

// ---- B8, the cover rules themselves (exact_debt_recovery_math:188, :206, :232): the SAME kept
// function (`SegmentedUsage::take_negatives_with_undated_cover`, exact_debt.rs 1-539, which the
// deletion keeps), so these ports are the source's assertions verbatim. ----

mod cover {
    use crate::governance::exact_debt::{SegmentedUsage, UsageSegment};
    use crate::governance::{cohort_tag, BudgetEra, SECS_PER_DAY};
    use busbar_kernel_ledger::cost::RawRateEra;

    fn era(day: Option<u64>) -> Option<String> {
        day.map(|day| cohort_tag(BudgetEra::at(RawRateEra::legacy(0), day * SECS_PER_DAY)))
    }
    fn fee(day: Option<u64>) -> UsageSegment {
        UsageSegment::Fee(era(day))
    }
    fn units(lane: &str, unit: &str, day: Option<u64>) -> UsageSegment {
        UsageSegment::Unit {
            lane: lane.into(),
            unit: unit.into(),
            era: era(day),
        }
    }
    fn segments(rows: &[(UsageSegment, i128)]) -> SegmentedUsage {
        SegmentedUsage(rows.iter().cloned().collect())
    }
    fn at(usage: &SegmentedUsage, segment: &UsageSegment) -> i128 {
        usage.0.get(segment).copied().unwrap_or(0)
    }

    /// :188: two dated refunds of two days share one undated capacity, never using it twice.
    #[test]
    fn dated_refunds_of_two_days_share_one_undated_capacity_without_double_use() {
        let capacity = segments(&[(fee(None), 5)]);
        let mut refund = segments(&[(fee(Some(1)), -3), (fee(Some(2)), -4)]);
        let held = refund.take_negatives_with_undated_cover(&capacity);
        assert_eq!(at(&held, &fee(Some(1))) + at(&held, &fee(Some(2))), -5);
        assert_eq!(at(&held, &fee(Some(1))), -3);
        assert_eq!(at(&held, &fee(Some(2))), -2);
        assert_eq!(at(&held, &fee(None)), 0, "held debt keeps its own day");
        assert_eq!(at(&refund, &fee(Some(1))), 0);
        assert_eq!(at(&refund, &fee(Some(2))), -2, "the rest is released");
        assert_eq!(
            at(&capacity, &fee(None)),
            5,
            "the capacity itself is not changed"
        );
    }

    /// :206: a day's own capacity is used before the undated one, and never the reverse.
    #[test]
    fn dated_capacity_holds_its_own_day_before_undated_capacity_and_never_the_reverse() {
        let capacity = segments(&[(fee(Some(1)), 3), (fee(None), 2)]);
        let mut refund = segments(&[(fee(Some(1)), -3), (fee(None), -2)]);
        let held = refund.take_negatives_with_undated_cover(&capacity);
        assert_eq!(at(&held, &fee(Some(1))), -3);
        assert_eq!(at(&held, &fee(None)), -2);
        assert!(refund.is_zero());
        let capacity = segments(&[(fee(None), 2)]);
        let mut refund = segments(&[(fee(Some(1)), -2), (fee(None), -2)]);
        let held = refund.take_negatives_with_undated_cover(&capacity);
        assert_eq!(
            at(&held, &fee(None)),
            -2,
            "the undated negative is served first"
        );
        assert_eq!(at(&held, &fee(Some(1))), 0);
        assert_eq!(at(&refund, &fee(Some(1))), -2);
        let capacity = segments(&[(fee(Some(1)), 5)]);
        let mut refund = segments(&[(fee(None), -2), (fee(Some(2)), -2)]);
        assert!(
            refund
                .take_negatives_with_undated_cover(&capacity)
                .is_zero(),
            "dated capacity never holds an undated negative, nor another day's"
        );
        assert_eq!(at(&refund, &fee(None)), -2);
        assert_eq!(at(&refund, &fee(Some(2))), -2);
    }

    /// :232: a dated unit refund falls back only to the undated capacity of the SAME lane and unit
    /// (another lane's, another unit's and the fee's capacity are never used).
    #[test]
    fn dated_unit_refund_falls_back_only_to_undated_capacity_of_the_same_lane_and_unit() {
        let capacity = segments(&[
            (units("widget-lane", "widgets", Some(1)), 1),
            (units("widget-lane", "widgets", None), 3),
            (units("widget-lane", "gadgets", None), 10),
            (units("other-lane", "widgets", None), 10),
            (fee(None), 10),
        ]);
        let mut refund = segments(&[(units("widget-lane", "widgets", Some(1)), -6)]);
        let held = refund.take_negatives_with_undated_cover(&capacity);
        assert_eq!(at(&held, &units("widget-lane", "widgets", Some(1))), -4);
        assert_eq!(at(&refund, &units("widget-lane", "widgets", Some(1))), -2);
        let mut exact = segments(&[(units("widget-lane", "widgets", Some(1)), -6)]);
        assert_eq!(
            at(
                &exact.take_negatives(Some(&capacity)),
                &units("widget-lane", "widgets", Some(1))
            ),
            -1,
            "without cover the segments stay disjoint"
        );
    }

    /// :256 (DAYORDER, designer 1A-reds ruling d1): the short undated cover serves the oldest
    /// day first, by the day number, not the tag text.
    #[test]
    fn undated_cover_holds_the_oldest_day_first_in_numeric_not_text_order() {
        // Day tags are text: day 2 (":172800:") sorts before day 1 (":86400:"), and day 10
        // (":864000:") between them. The short undated cover must serve the OLDEST day first, after
        // the undated refund itself, whatever order the tags sort in.
        let capacity = segments(&[(fee(None), 6), (units("model", "input", None), 4)]);
        let mut refund = segments(&[
            (fee(None), -1),
            (fee(Some(10)), -2),
            (fee(Some(2)), -4),
            (fee(Some(1)), -3),
            (units("model", "input", Some(2)), -3),
            (units("model", "input", Some(1)), -3),
        ]);
        let held = refund.take_negatives_with_undated_cover(&capacity);
        assert_eq!(
            at(&held, &fee(None)),
            -1,
            "the undated refund is served first"
        );
        assert_eq!(at(&held, &fee(Some(1))), -3, "then the oldest day, in full");
        assert_eq!(
            at(&held, &fee(Some(2))),
            -2,
            "then the next day, from what is left"
        );
        assert_eq!(
            at(&held, &fee(Some(10))),
            0,
            "the newest day finds no cover"
        );
        assert_eq!(at(&held, &units("model", "input", Some(1))), -3);
        assert_eq!(at(&held, &units("model", "input", Some(2))), -1);
        assert_eq!(at(&refund, &fee(Some(1))), 0);
        assert_eq!(at(&refund, &fee(Some(2))), -2);
        assert_eq!(at(&refund, &fee(Some(10))), -2);
        assert_eq!(at(&refund, &units("model", "input", Some(1))), 0);
        assert_eq!(at(&refund, &units("model", "input", Some(2))), -2);
    }
}

// ---- F: the C1 equivalence table, its OUTPUT frozen (rows, refusal variant, metering) ----

struct Case {
    historical: i128,
    dated: i128,
    metered: i128,
    changes: &'static [(&'static str, i128)],
    /// The frozen answer: `None` = applied; else the refusal variant.
    refused: Option<Refused>,
    /// The frozen rows after the correction: (row, lane, unit) -> micros, as named by `Row`.
    rows: &'static [(Row, &'static str, i128)],
}

/// The refusal variants the table's cases answer (the source cases' comments name each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    Exceeds,
    Unplaced,
    Empty,
}

impl Refused {
    fn of(refusal: &AdjustRefused) -> Option<Self> {
        match refusal {
            AdjustRefused::Exceeds { .. } => Some(Self::Exceeds),
            AdjustRefused::Unplaced { .. } => Some(Self::Unplaced),
            AdjustRefused::Empty => Some(Self::Empty),
            _ => None,
        }
    }
}

/// The rows a case names (resolved per key at run time).
#[derive(Clone, Copy)]
enum Row {
    /// The plain row, lane `m`.
    Plain,
    /// The dated row, the historical cohort lane.
    Historical,
    /// The dated row, today's cohort lane.
    Today,
    /// Today's adjustment-down row, the key's slot.
    Down,
    /// Today's adjustment-up row, the key's slot.
    Up,
}

/// correction_candidate_tests.rs `CASES` (same order, same inputs; each comment is the source
/// case's), with the rows after each, the answer (applied, or the refusal VARIANT), and the day's
/// metering (unchanged by every case: a correction writes adjustment rows, never metering). A
/// refused case keeps its seeded rows. `todays_path_produces_the_frozen_table` holds today's path
/// to exactly these while it exists; `the_c1_table_s_rows_are_frozen` holds the cold path to them
/// forever.
const CASES: &[Case] = &[
    // A debit drains the dated day first.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-2))],
        refused: None,
        rows: &[
            (Row::Plain, WIDGETS, units(8)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(1)),
            (Row::Down, WIDGETS, units(2)),
        ],
    },
    // The dated day to zero, the remainder from the historical segment.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-5))],
        refused: None,
        rows: &[
            (Row::Plain, WIDGETS, units(5)),
            (Row::Historical, WIDGETS, units(5)),
            (Row::Down, WIDGETS, units(5)),
        ],
    },
    // A credit lands on the dated day.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(4))],
        refused: None,
        rows: &[
            (Row::Plain, WIDGETS, units(14)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(7)),
            (Row::Up, WIDGETS, units(4)),
        ],
    },
    // Exceeds on the bucket.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(20),
        changes: &[(WIDGETS, units(-11))],
        refused: Some(Refused::Exceeds),
        rows: &[
            (Row::Plain, WIDGETS, units(10)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(3)),
        ],
    },
    // Exceeds on the day's metering.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(5),
        changes: &[(WIDGETS, units(-6))],
        refused: Some(Refused::Exceeds),
        rows: &[
            (Row::Plain, WIDGETS, units(10)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(3)),
        ],
    },
    // Fractional, two classes, one never seen before.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, -2_500_000), (GADGETS, 1_500_000)],
        refused: None,
        rows: &[
            (Row::Plain, WIDGETS, 7_500_000),
            (Row::Plain, GADGETS, 1_500_000),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, 500_000),
            (Row::Today, GADGETS, 1_500_000),
            (Row::Down, WIDGETS, 2_500_000),
            (Row::Up, GADGETS, 1_500_000),
        ],
    },
    // Unplaced: the window holds no segment of the lane.
    Case {
        historical: 0,
        dated: 0,
        metered: units(5),
        changes: &[(WIDGETS, units(-1))],
        refused: Some(Refused::Unplaced),
        rows: &[],
    },
    // Empty.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, 0)],
        refused: Some(Refused::Empty),
        rows: &[
            (Row::Plain, WIDGETS, units(10)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(3)),
        ],
    },
];

/// The table's entry era.
fn table_era() -> RawRateEra {
    RawRateEra::entry(0, EntryId([91; 12]))
}

/// The frozen rows of `case`, by (address, lane, unit), resolved for `now`.
fn frozen_rows(case: &Case, now: u64) -> BTreeMap<(UsageAddress, String, String), i128> {
    let raw = table_era();
    let day = metering_bucket(now);
    let slot = adjustment_slot(KEY, LANE, raw);
    let name = |row: Row| -> (UsageAddress, String) {
        match row {
            Row::Plain => (at(KEY, 0), LANE.to_owned()),
            Row::Historical => (
                at(&era_bucket(KEY), 0),
                cohort_lane(BudgetEra::from(raw), LANE),
            ),
            Row::Today => (
                at(&era_bucket(KEY), 0),
                cohort_lane(BudgetEra::at(raw, now), LANE),
            ),
            Row::Down => (at(ADJUST_DOWN_BUCKET, day), slot.clone()),
            Row::Up => (at(ADJUST_UP_BUCKET, day), slot.clone()),
        }
    };
    case.rows
        .iter()
        .map(|(row, unit, micros)| {
            let (address, lane) = name(*row);
            ((address, lane, (*unit).to_owned()), *micros)
        })
        .collect()
}

/// The answer as the table freezes it.
fn answered(outcome: &Result<(), AdjustRefused>) -> Result<(), Option<Refused>> {
    match outcome {
        Ok(()) => Ok(()),
        Err(refusal) => Err(Refused::of(refusal)),
    }
}

/// The frozen answer of `case`.
fn frozen_answer(case: &Case) -> Result<(), Option<Refused>> {
    match case.refused {
        None => Ok(()),
        Some(refused) => Err(Some(refused)),
    }
}

/// THE COLD PATH holds the table forever: the per-node candidate's rows, refusal variant and the
/// day's metering are exactly the frozen ones.
#[tokio::test]
async fn the_c1_table_s_rows_are_frozen() {
    let raw = table_era();
    let version = EntryId([91; 12]).metering_version();
    for (index, case) in CASES.iter().enumerate() {
        let now = crate::store::now();
        let day = metering_bucket(now);
        let shared = entry_book(
            raw,
            case.historical,
            case.dated,
            &[(version.as_str(), case.metered)],
            now,
        );
        let delta = changes(case.changes);
        let outcome = correct(
            &NodeRows::new(&shared, "b"),
            OpId::from_parts(32, u64::try_from(index).expect("a small index")),
            &entry(raw, &delta, now),
            &own(),
        )
        .await
        .expect("the per-node layout reads");
        let outcome = outcome.map(|applied| {
            assert!(
                matches!(applied, CorrectionOutcome::Applied(_)),
                "case {index}: {applied:?}"
            );
        });
        assert_eq!(
            answered(&outcome),
            frozen_answer(case),
            "case {index}: the frozen answer ({outcome:?})"
        );
        assert_eq!(
            book(&shared).view(),
            frozen_rows(case, now),
            "case {index}: the frozen rows"
        );
        assert_eq!(
            book(&shared).metering_of(day, KEY),
            vec![metering_row(KEY, &version, case.metered)],
            "case {index}: the day's metering, unchanged"
        );
    }
}
