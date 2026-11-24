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
}

impl NodeRows {
    fn new(book: &Shared, node: &'static str) -> Self {
        Self {
            book: Arc::clone(book),
            node,
            race: Mutex::new(None),
            commits: AtomicUsize::new(0),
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
        held.commit(self.node, candidate)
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
            matches!(outcome, Ok(Err(AdjustRefused::FutureEpoch { at, .. })) if at == future),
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
    let rolled = at(KEY, 86_400);
    let next = rolled.clone();
    let cells = NodeRows::racing(&shared, "b", move |b| {
        b.put("a", &at(KEY, 0), LANE, WIDGETS, units(4));
        b.put("a", &at(KEY, 0), LANE, WIDGETS, units(-1));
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

/// ledger_correction_tests:7: a correction whose result leaves the count range is refused whole.
#[tokio::test]
async fn an_overflowing_correction_is_refused_whole_and_writes_nothing() {
    let now = crate::store::now();
    let shared = legacy_book(i128::MAX - 1, i128::MAX - 1, now);
    let before = facts(&shared);
    let delta = changes(&[(WIDGETS, 2)]);
    let outcome = correct(
        &NodeRows::new(&shared, "b"),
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
        matches!(outcome, Ok(Err(_))),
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

// ---- F: the C1 equivalence table, its expected rows FROZEN ----

struct Case {
    historical: i128,
    dated: i128,
    metered: i128,
    changes: &'static [(&'static str, i128)],
    /// The frozen rows after the correction: (row, lane, unit) -> micros, as named by `Row`.
    rows: &'static [(Row, &'static str, i128)],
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

/// correction_candidate_tests.rs `CASES` (same order, same inputs), with today's path's rows
/// after each, frozen. A refused case keeps its seeded rows.
const CASES: &[Case] = &[
    // A debit drains the dated day first.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-2))],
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
        rows: &[
            (Row::Plain, WIDGETS, units(14)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(7)),
            (Row::Up, WIDGETS, units(4)),
        ],
    },
    // Exceeds on the bucket: unchanged.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(20),
        changes: &[(WIDGETS, units(-11))],
        rows: &[
            (Row::Plain, WIDGETS, units(10)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(3)),
        ],
    },
    // Exceeds on the day's metering: unchanged.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(5),
        changes: &[(WIDGETS, units(-6))],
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
    // Unplaced: the window holds no segment of the lane: nothing.
    Case {
        historical: 0,
        dated: 0,
        metered: units(5),
        changes: &[(WIDGETS, units(-1))],
        rows: &[],
    },
    // Empty: unchanged.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, 0)],
        rows: &[
            (Row::Plain, WIDGETS, units(10)),
            (Row::Historical, WIDGETS, units(7)),
            (Row::Today, WIDGETS, units(3)),
        ],
    },
];

#[tokio::test]
async fn the_c1_table_s_rows_are_frozen() {
    let raw = RawRateEra::entry(0, EntryId([91; 12]));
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
        let _ = correct(
            &NodeRows::new(&shared, "b"),
            OpId::from_parts(32, u64::try_from(index).expect("a small index")),
            &entry(raw, &delta, now),
            &own(),
        )
        .await;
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
        let frozen: BTreeMap<(UsageAddress, String, String), i128> = case
            .rows
            .iter()
            .map(|(row, unit, micros)| {
                let (address, lane) = name(*row);
                ((address, lane, (*unit).to_owned()), *micros)
            })
            .collect();
        assert_eq!(
            book(&shared).view(),
            frozen,
            "case {index}: the frozen rows"
        );
    }
}
