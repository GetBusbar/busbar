// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 cold path, step C2: C1's correction cells over the per-node correction rows
//! (`correction_rows`). Test-only until a caller wires an operator correction to
//! `apply_correction_candidate` with these cells (C1 is test-only until then too).
//!
//! [`NodeCorrectionCells`] reads through THE ONE READER (`correction_rows::read_ledger_cell`) and
//! maps C1's deltas (the shared rows' shape: the plain row and the dated `era_bucket` row) to
//! this node's per-era correction cells at commit: a dated lane `tag<SEP>lane` is that era's row,
//! what the plain row moves beyond its dated eras is the undated era (`""`). The audit rows
//! (`adjust:usage+` / `adjust:usage-`) are [`NODE_ADJUSTMENT`] rows ([`AdjustmentCell`]; a
//! reserved bucket is not a usage cell, so they cannot share the correction family without
//! breaking its compaction: SW compacts only `[NODE_USAGE, NODE_CORRECTION]`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::count::Count;
use busbar_contract::count::COUNT_SCALE;
use busbar_contract::persistence::{
    Address, ExpectedValue, Mutation, NamespaceId, Predicate, PreparedCandidate,
};
use busbar_contract::records::correction::{self, UsageAddress};
use busbar_contract::records::{
    LaneTokens, MeteringRow, OpId, RecordStoreError, RecordStoreResult, UsageLedger,
};

use crate::governance::batch::final_flush::commit::stall_limit;
use crate::governance::batch::hydrate::{
    shift_own_corrections, with_node_sums, Deficits, OwnTotals,
};
use crate::governance::batch::seam;
use crate::governance::state::durable_cell;
use crate::governance::{cohort_tag, era_bucket, BudgetEra, GovState, LaneCell, ERA_LANE_SEP};
use crate::off_path::governance::correction_candidate::{
    CellDelta, Commit, CorrectionCandidate, PLAN_ATTEMPTS,
};
use crate::off_path::governance::correction_rows::{
    access, add, changing, corrupt, decided, failure, generation, predicates, prepare,
    read_ledger_cell, read_points, time_partition, usage_of, Expect, Landed, LedgerCell,
    NODE_CORRECTION,
};
use crate::off_path::governance::persistence::ledger as shared;
use crate::off_path::governance::persistence::node_cells::{
    self, Counter, NodeCell, UsageCell, NODE_METERING,
};
use crate::persistence::facade::{CoreStore, PendingId};

/// Per-node correction audit rows (`adjust:usage+` / `adjust:usage-`), signed.
pub(crate) const NODE_ADJUSTMENT: NamespaceId = NamespaceId(*b"busbar.nodeadj1\0");

/// One correction audit cell: (reserved bucket, UTC day, adjustment slot, unit).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct AdjustmentCell {
    /// `adjust:usage+` or `adjust:usage-`.
    pub(crate) bucket: String,
    /// The UTC-day bucket of the corrected epoch.
    pub(crate) day: u64,
    /// The adjustment slot (`adjustment_slot(key, lane, era)`).
    pub(crate) slot: String,
    /// Always `Counter::Unit` (exact micro-units).
    pub(crate) counter: Counter,
}
impl NodeCell for AdjustmentCell {
    const FAMILY: NamespaceId = NODE_ADJUSTMENT;
    fn time(&self) -> u64 {
        self.day
    }
    fn counter(&self) -> &Counter {
        &self.counter
    }
    fn parts(&self) -> Vec<Vec<u8>> {
        let unit = match &self.counter {
            Counter::Unit(unit) => unit.as_bytes().to_vec(),
            Counter::Requests | Counter::BillableRequests => Vec::new(),
        };
        vec![
            self.bucket.as_bytes().to_vec(),
            self.day.to_be_bytes().to_vec(),
            self.slot.as_bytes().to_vec(),
            unit,
        ]
    }
    fn from_parts(parts: &[&[u8]]) -> Option<Self> {
        let [bucket, day, slot, unit] = parts else {
            return None;
        };
        Some(Self {
            bucket: std::str::from_utf8(bucket).ok()?.to_owned(),
            day: <[u8; 8]>::try_from(*day).ok().map(u64::from_be_bytes)?,
            slot: std::str::from_utf8(slot).ok()?.to_owned(),
            counter: Counter::Unit(std::str::from_utf8(unit).ok()?.to_owned()),
        })
    }
    fn validate(&self) -> RecordStoreResult<()> {
        let unit_named = matches!(&self.counter, Counter::Unit(unit) if !unit.is_empty());
        if !correction::reserved_bucket(&self.bucket) || self.slot.is_empty() || !unit_named {
            return Err(RecordStoreError::fixed(
                "a correction audit row names a reserved bucket, a slot and a unit",
            ));
        }
        Ok(())
    }
}

/// What a read observed at one address: its bytes, or absent. A candidate predicates it.

fn same(a: &Expect, b: &Expect) -> bool {
    let seal = crate::seal::lend();
    match (&a.value, &b.value) {
        (None, None) => true,
        (Some(x), Some(y)) => x.expose(&seal) == y.expose(&seal),
        _ => false,
    }
}

/// Every expectation once per address; `None` when two reads of one address disagree (a row
/// moved between them: the plan is not of one observation).
fn merged(expects: impl IntoIterator<Item = Expect>) -> Option<Vec<Expect>> {
    let mut by_address: BTreeMap<Address, Expect> = BTreeMap::new();
    for expect in expects {
        match by_address.get(&expect.address) {
            Some(seen) if !same(seen, &expect) => return None,
            Some(_) => {}
            None => {
                by_address.insert(expect.address.clone(), expect);
            }
        }
    }
    Some(by_address.into_values().collect())
}

/// One reserved audit row (`adjust:usage+/-` at a day) as one observation: the frozen shared row
/// plus every node's adjustment rows.
struct AdjustmentRead {
    ledger: UsageLedger,
    own: BTreeMap<AdjustmentCell, i128>,
    expects: Vec<Expect>,
}

async fn read_adjustment(
    store: &CoreStore,
    node: u64,
    bucket: &str,
    day: u64,
) -> RecordStoreResult<AdjustmentRead> {
    for _ in 0..=store.limits().conflict_retries {
        let seen = generation(store, time_partition(NODE_ADJUSTMENT, day)).await?;
        let [base] = <[Expect; 1]>::try_from(
            read_points(store, vec![shared::usage_row_address(bucket, day)?]).await?,
        )
        .map_err(|_| corrupt())?;
        let rows: Vec<_> = node_cells::family_rows::<AdjustmentCell>(store, NODE_ADJUSTMENT, day)
            .await?
            .into_iter()
            .filter(|row| row.cell.bucket == bucket)
            .collect();
        let expects = vec![seen, base.clone()];
        if !store
            .guards_hold(&predicates(&expects))
            .await
            .map_err(failure)?
        {
            continue;
        }
        let mut units: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
        for lane in usage_of(&base)?.lanes {
            for (unit, micros) in lane.usage_units {
                add(
                    units
                        .entry(lane.lane.clone())
                        .or_default()
                        .entry(unit)
                        .or_default(),
                    micros,
                )?;
            }
        }
        let mut own = BTreeMap::new();
        for row in &rows {
            let Counter::Unit(unit) = &row.cell.counter else {
                return Err(corrupt());
            };
            add(
                units
                    .entry(row.cell.slot.clone())
                    .or_default()
                    .entry(unit.clone())
                    .or_default(),
                row.total,
            )?;
            if row.node == node {
                own.insert(row.cell.clone(), row.total);
            }
        }
        let lanes = units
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
            .collect();
        return Ok(AdjustmentRead {
            ledger: UsageLedger {
                requests: 0,
                billable_requests: 0,
                lanes,
            },
            own,
            expects,
        });
    }
    Err(changing())
}

/// THE ADMIN VIEW of the two reserved audit rows of `day` (`adjust:usage+`, `adjust:usage-`):
/// the frozen shared row plus every node's adjustment rows, both read at one generation of the
/// adjustment partition (SW-ADMIN NEEDS-1: the cold correction writes its audit rows as
/// NODE_ADJUSTMENT, never the shared rows). Node 0 names no node: no own rows are kept.
pub(crate) async fn adjustment_pair(
    store: &CoreStore,
    day: u64,
) -> RecordStoreResult<(UsageLedger, UsageLedger)> {
    for _ in 0..=store.limits().conflict_retries {
        let seen = generation(store, time_partition(NODE_ADJUSTMENT, day)).await?;
        let up = read_adjustment(store, 0, correction::ADJUST_UP_BUCKET, day).await?;
        let down = read_adjustment(store, 0, correction::ADJUST_DOWN_BUCKET, day).await?;
        let mut expects = vec![seen];
        expects.extend(up.expects);
        expects.extend(down.expects);
        if store
            .guards_hold(&predicates(&expects))
            .await
            .map_err(failure)?
        {
            return Ok((up.ledger, down.ledger));
        }
    }
    Err(changing())
}

/// What one read of a correction holds: its expectations and this node's own rows it read.
#[derive(Debug, Clone, Default)]
pub(crate) struct RowsSeen {
    expects: Vec<Expect>,
    corrections: Vec<(UsageCell, i128)>,
    adjustments: Vec<(AdjustmentCell, i128)>,
    /// (dated row name, its bucket) for each dated row read.
    dated: Vec<(String, String)>,
    /// THE SWITCH (SW-CORR): where this node's in-memory counts were added to the row read, the
    /// row as the Store alone holds it (its address and committed reading): what the row would
    /// hold if the candidate committed now.
    stored: Option<(UsageAddress, UsageLedger)>,
}

/// C1's correction cells over the per-node correction rows of one node (see the module doc).
/// One instance per correction call: it remembers the dated names it has read and the retained
/// attempt of an uncertain send (re-driven identically, ruling 4).
///
/// THE SWITCH (SW-CORR): with the node's in-memory budget cells ([`Self::with_memory`]) a row
/// reads as the committed rows PLUS this node's counts of that bucket-window still in memory and
/// not yet in its committed rows (`unsaved`), taken once under the cell's shard lock just before
/// the Store read, as one reading with it; a plain row and its dated row come from that one
/// reading.
/// No request path reads or waits on any of it: only the admin correction does.
pub(crate) struct NodeCorrectionCells<'a> {
    store: Arc<CoreStore>,
    node: u64,
    memory: Option<&'a GovState>,
    dated: Mutex<BTreeMap<String, String>>,
    /// The dated reading taken in the same read as its plain row, until the plan reads it.
    stash: Mutex<BTreeMap<UsageAddress, (UsageLedger, RowsSeen)>>,
    /// Whether the plan being built read counts still in memory (reset by its first read).
    held: AtomicBool,
    /// Whether the plan being built read a bucket-window whose in-memory cell rolled past it while
    /// still holding that window's unacknowledged counts, not yet waited past in this call (reset
    /// by the plan's first read).
    rolled: AtomicBool,
    /// The latest money generation (`seam::generation`) at which the plan being built read
    /// counts still in memory: every one of them is committed once the committed watermark
    /// (`seam::committed_before`) passes it (reset by the plan's first read).
    snapshot: Mutex<Option<u64>>,
    /// A refusal judged on counts was re-judged once already in this call.
    rejudged: AtomicBool,
    /// The waits for a money generation this call made (bounded by [`PLAN_ATTEMPTS`]).
    waits: AtomicUsize,
    /// The rolled bucket-windows whose uncommitted counts this call already waited past.
    rolled_waited: Mutex<BTreeSet<(String, u64)>>,
    /// This node's correction-row totals (absolute) of the candidate last prepared: what the
    /// applied candidate committed, for [`Self::apply_to_memory`].
    committed: Mutex<BTreeMap<UsageCell, i128>>,
    retained: Mutex<BTreeMap<[u8; 16], PendingId>>,
}

/// One snapshot of this node's in-memory cell of a bucket, taken under its shard lock.
#[derive(Default)]
struct Memory {
    /// The cell's lanes when it holds the window read (else none).
    lanes: Vec<LaneCell>,
    /// The cell rolled past the window read and still holds that window's unacknowledged counts.
    rolled: bool,
    /// The money generation read under the lock: every count the snapshot holds was stamped at or
    /// before it.
    generation: u64,
}

/// The refusal when this node's counts a correction leans on stay uncommitted past the stall limit.
const STALLED: &str = "usage correction refused: the counts it corrects are still in this \
     node's memory and the money writer did not commit them within the money stall limit; \
     nothing was applied, retry";

/// The refusal when a correction still leans on this node's uncommitted counts after
/// [`PLAN_ATTEMPTS`] money commits in one call (a busy key whose debit outruns its commits).
const LEANING: &str = "usage correction refused: the counts it corrects stayed in this node's \
     memory past every money commit it waited for (each wait bounded by the money stall limit); \
     nothing was applied, retry";

/// Wait until every change stamped at or before money generation `generation` is committed (the
/// committed watermark passed it), polling each flush interval (THE ONE flush interval). Past the
/// money stall limit: refused ([`STALLED`]), nothing applied.
async fn committed_past(generation: u64) -> RecordStoreResult<()> {
    let interval = crate::config::limits::flush_interval();
    let deadline = tokio::time::Instant::now() + stall_limit(interval);
    loop {
        if seam::committed_before() > generation {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(RecordStoreError::fixed(STALLED));
        }
        tokio::time::sleep(interval.min(deadline - now)).await;
    }
}

/// A dated lane's era as a per-node row names it: empty for the undated legacy-zero cohort.
fn era_tag(cohort: BudgetEra) -> String {
    if cohort == BudgetEra::from(0) {
        String::new()
    } else {
        cohort_tag(cohort)
    }
}

/// The exact micro-units of `unit` on `lane` of a summed row (0 when absent).
fn lane_count(row: &UsageLedger, lane: &str, unit: &str) -> RecordStoreResult<i128> {
    match row.lanes.iter().find(|entry| entry.lane == lane) {
        Some(entry) => Count::from_stored(
            entry.usage_units.get(unit).copied().unwrap_or(0),
            entry.scale,
        )
        .map(|count| count.micros())
        .map_err(|_| corrupt()),
        None => Ok(0),
    }
}

/// THIS NODE'S COUNTS STILL IN MEMORY (SW-CORR), per unit segment of one bucket-window: what the
/// in-memory cell `lanes` (one snapshot, the cell holding `window`) holds beyond the committed
/// rows `cell` read.
///
/// The cell holds the others' spend and this node's own correction totals as its cold read last
/// merged them (or the correction's early copy put them: `hydrate::shift_own_corrections`, the one
/// shift), both in its count AND its flushed watermarks, plus every count this node accrued
/// (`cur`); its flushed watermark also holds what was acknowledged committed, so `cur - flushed`
/// (the cell's own debt) bounds what is not yet committed. The committed rows are the Store's rows
/// summed per segment, SIGNED (base + every node's rows, corrections included; never clamped). Per
/// segment the counts still in memory are `cur - committed`, kept within
/// `[min(0, debt), max(0, debt)]`: exact while the cell holds what the rows hold of the others and
/// of this node's corrections (always on one node once its cold read merged). It is NOT a bound in
/// general: while the others' rows or this node's corrections moved and the cell has not merged
/// them yet, it can read more than is unsaved (a busy cell's counts committed but not yet
/// acknowledged read as debt). The safety net is the Store-only check
/// ([`NodeCorrectionCells::leans_on_memory`]): a debit the committed rows alone cannot hold is
/// never sent, so memory can make a correction wait or be refused, never over-refund.
fn unsaved(
    lanes: &[LaneCell],
    cell: &LedgerCell,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<BTreeMap<UsageCell, i128>> {
    if lanes.is_empty() {
        return Ok(BTreeMap::new());
    }
    // The committed rows per unit segment, SIGNED (never clamped: a total below zero while its
    // counts are in memory is the very case): the frozen base's segments plus every node's rows.
    let base = durable_cell(
        bucket,
        cell.base_plain.clone(),
        cell.base_dated.clone(),
        window,
    )?;
    let mut stored: BTreeMap<(String, String, String), i128> = BTreeMap::new();
    for lane in &base.lanes {
        for (unit, count) in &lane.cur {
            add(
                stored
                    .entry((lane.lane.to_string(), era_tag(lane.cohort()), unit.clone()))
                    .or_default(),
                count.micros(),
            )?;
        }
    }
    for (row, total) in cell.node_sums()? {
        if let Counter::Unit(unit) = &row.counter {
            add(
                stored
                    .entry((row.lane.clone(), row.era.clone(), unit.clone()))
                    .or_default(),
                total,
            )?;
        }
    }
    let mut out = BTreeMap::new();
    for lane in lanes {
        let era = era_tag(lane.cohort());
        let units: BTreeSet<&String> = lane.cur.keys().chain(lane.flushed.keys()).collect();
        for unit in units {
            let cur = lane.cur.get(unit).map_or(0, |count| count.micros());
            let flushed = lane.flushed.get(unit).map_or(0, |count| count.micros());
            let at = (lane.lane.to_string(), era.clone(), unit.clone());
            // Own corrections move `cur` and the watermarks together: never in the debt.
            let debt = cur.checked_sub(flushed).ok_or_else(corrupt)?;
            let beyond = cur
                .checked_sub(stored.get(&at).copied().unwrap_or(0))
                .ok_or_else(corrupt)?;
            let held = beyond.clamp(debt.min(0), debt.max(0));
            if held != 0 {
                let segment = UsageCell {
                    bucket: bucket.to_owned(),
                    window,
                    lane: at.0,
                    counter: Counter::Unit(at.2),
                    era: at.1,
                };
                add(out.entry(segment).or_default(), held)?;
            }
        }
    }
    Ok(out)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a candidate changes, per row of this node.
#[derive(Default)]
struct RowDeltas {
    corrections: BTreeMap<UsageCell, i128>,
    adjustments: BTreeMap<AdjustmentCell, i128>,
}

#[cfg(test)]
impl NodeCorrectionCells<'static> {
    /// Cells over the committed rows alone (no in-memory cell is read): a test's commit that no
    /// node's memory takes part in (every build corrects through [`Self::with_memory`]).
    pub(crate) fn new(store: Arc<CoreStore>, node: u64) -> Self {
        Self::of(store, node, None)
    }
}

impl<'a> NodeCorrectionCells<'a> {
    /// THE SWITCH (SW-CORR): cells over the committed rows plus the in-memory budget cells of
    /// `memory`, the GovState of the node `node` (see the type doc).
    pub(crate) fn with_memory(store: Arc<CoreStore>, node: u64, memory: &'a GovState) -> Self {
        Self::of(store, node, Some(memory))
    }

    fn of(store: Arc<CoreStore>, node: u64, memory: Option<&'a GovState>) -> Self {
        Self {
            store,
            node,
            memory,
            dated: Mutex::new(BTreeMap::new()),
            stash: Mutex::new(BTreeMap::new()),
            held: AtomicBool::new(false),
            rolled: AtomicBool::new(false),
            snapshot: Mutex::new(None),
            rejudged: AtomicBool::new(false),
            waits: AtomicUsize::new(0),
            rolled_waited: Mutex::new(BTreeSet::new()),
            committed: Mutex::new(BTreeMap::new()),
            retained: Mutex::new(BTreeMap::new()),
        }
    }

    /// The in-memory cell of `bucket` as it holds `window`, one snapshot under its shard lock: its
    /// lanes when it holds that window, whether it rolled past it still holding that window's
    /// unacknowledged counts, and the money generation read under the same lock (nothing without
    /// a memory; no lanes without a cell or when the cell holds another window).
    fn memory(&self, bucket: &str, window: u64) -> Memory {
        let Some(gov) = self.memory else {
            return Memory::default();
        };
        let cells = gov.budget.shard_at(gov.budget.shard_index(bucket)).read();
        let generation = seam::generation();
        match cells.get(bucket) {
            Some(held) if held.window_start == window => Memory {
                lanes: held.lanes.clone(),
                rolled: false,
                generation,
            },
            Some(held) if held.window_start > window => Memory {
                lanes: Vec::new(),
                rolled: held
                    .rolled
                    .iter()
                    .chain(&held.rolled_eras)
                    .any(|(at, _)| *at == window),
                generation,
            },
            _ => Memory {
                generation,
                ..Memory::default()
            },
        }
    }

    /// The plan being built read memory as of money generation `generation`.
    fn read_at(&self, generation: u64) {
        let mut snapshot = lock(&self.snapshot);
        *snapshot = Some(snapshot.map_or(generation, |seen| seen.max(generation)));
    }

    /// Whether `candidate` debits a segment below zero on the committed rows alone: it leans on
    /// counts this node still holds in memory. Every segment is judged (CH4): each dated era on
    /// its dated row, and the undated segment, which no row names: what the plain row holds
    /// beyond its dated eras, moved by what the plain delta moves beyond the dated deltas. The
    /// plain row alone is not enough: another era's counts can cover it while the undated segment
    /// is debited past what it holds, and the below-zero repair would then erase the correction.
    fn leans_on_memory(candidate: &CorrectionCandidate<RowsSeen>) -> RecordStoreResult<bool> {
        // The row at `address` as the Store alone holds it, when the plan read memory into it.
        fn stored<'c>(
            candidate: &'c CorrectionCandidate<RowsSeen>,
            address: &UsageAddress,
        ) -> Option<&'c UsageLedger> {
            candidate.guards.iter().find_map(|seen| {
                seen.stored
                    .as_ref()
                    .filter(|(at, _)| at == address)
                    .map(|(_, row)| row)
            })
        }
        // The lane a dated row's lane dates (`tag<SEP>lane`), none for its fee lanes.
        let dated_lane = |lane: &str| {
            lane.split_once(ERA_LANE_SEP)
                .map(|(_, lane)| lane.to_owned())
        };
        for delta in candidate.deltas.iter().filter(|delta| delta.micros < 0) {
            let Some(row) = stored(candidate, &delta.address) else {
                continue;
            };
            let held = lane_count(row, &delta.lane, &delta.unit)?;
            if held.checked_add(delta.micros).is_none_or(|left| left < 0) {
                return Ok(true);
            }
        }
        for delta in &candidate.deltas {
            let Some(plain) = stored(candidate, &delta.address) else {
                continue;
            };
            let dated_at = UsageAddress {
                bucket_id: era_bucket(&delta.address.bucket_id),
                window_start: delta.address.window_start,
            };
            // A row read with no dated row beside it is a dated row itself: judged above.
            let Some(dated) = stored(candidate, &dated_at) else {
                continue;
            };
            let mut moved = delta.micros;
            for era in candidate.deltas.iter().filter(|era| {
                era.address == dated_at
                    && era.unit == delta.unit
                    && dated_lane(&era.lane).as_deref() == Some(delta.lane.as_str())
            }) {
                moved = moved.checked_sub(era.micros).ok_or_else(corrupt)?;
            }
            if moved >= 0 {
                continue;
            }
            let mut held = lane_count(plain, &delta.lane, &delta.unit)?;
            for era in dated
                .lanes
                .iter()
                .filter(|era| dated_lane(&era.lane).as_deref() == Some(delta.lane.as_str()))
            {
                held = held
                    .checked_sub(lane_count(dated, &era.lane, &delta.unit)?)
                    .ok_or_else(corrupt)?;
            }
            if held.checked_add(moved).is_none_or(|left| left < 0) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// THE SWITCH (SW-CORR round 3): the correction THIS call applied reaches this node's
    /// in-memory cells at once, so admission is judged on the corrected count. It is the EARLY
    /// COPY of the one shift (`hydrate::shift_own_corrections`): each cell holding a window the
    /// applied candidate wrote this node's correction rows of takes the absolute totals those
    /// rows now hold, by the change from what it already holds, under its shard write lock (count
    /// and flushed watermarks together: a correction is never this node's debt). The next cold
    /// read finds them held and moves nothing; a cell holding another window, or none, is left to
    /// that read, which shifts the cell by the same totals (so does a correction whose reply was
    /// lost: AlreadyApplied moves nothing here). `deltas` are the applied candidate's.
    pub(crate) fn apply_to_memory(&self, deltas: &[CellDelta]) -> RecordStoreResult<()> {
        let Some(gov) = self.memory else {
            return Ok(());
        };
        let dated = lock(&self.dated).clone();
        let written = Self::row_deltas(deltas, &dated)?.corrections;
        let committed = std::mem::take(&mut *lock(&self.committed));
        let mut by_window: BTreeMap<(String, u64), BTreeMap<UsageCell, i128>> = BTreeMap::new();
        for row in written.into_keys() {
            let total = committed.get(&row).copied().ok_or_else(corrupt)?;
            by_window
                .entry((row.bucket.clone(), row.window))
                .or_default()
                .insert(row, total);
        }
        for ((bucket, window), rows) in by_window {
            let mut cells = gov.budget.write(&bucket);
            let Some(live) = cells
                .get_mut(bucket.as_str())
                .filter(|held| held.window_start == window)
            else {
                continue;
            };
            let mut cell = live.clone();
            let shifted = shift_own_corrections(&mut cell, OwnTotals::Committed(&rows))?;
            *live = cell;
            shifted.keep();
        }
        Ok(())
    }

    /// Map a candidate's deltas (shared rows' shape) to this node's per-era rows.
    fn row_deltas(
        deltas: &[CellDelta],
        dated: &BTreeMap<String, String>,
    ) -> RecordStoreResult<RowDeltas> {
        let mut rows = RowDeltas::default();
        // (bucket, window, lane, unit) -> plain delta minus the dated deltas: the undated era.
        let mut undated: BTreeMap<(String, u64, String, String), i128> = BTreeMap::new();
        for delta in deltas {
            let UsageAddress {
                bucket_id,
                window_start,
            } = &delta.address;
            if correction::reserved_bucket(bucket_id) {
                let cell = AdjustmentCell {
                    bucket: bucket_id.clone(),
                    day: *window_start,
                    slot: delta.lane.clone(),
                    counter: Counter::Unit(delta.unit.clone()),
                };
                add(rows.adjustments.entry(cell).or_default(), delta.micros)?;
            } else if let Some(bucket) = dated.get(bucket_id) {
                let (era, lane) = delta.lane.split_once(ERA_LANE_SEP).ok_or_else(corrupt)?;
                let cell = UsageCell {
                    bucket: bucket.clone(),
                    window: *window_start,
                    lane: lane.to_owned(),
                    counter: Counter::Unit(delta.unit.clone()),
                    era: era.to_owned(),
                };
                add(rows.corrections.entry(cell).or_default(), delta.micros)?;
                add(
                    undated
                        .entry((
                            bucket.clone(),
                            *window_start,
                            lane.to_owned(),
                            delta.unit.clone(),
                        ))
                        .or_default(),
                    -delta.micros,
                )?;
            } else {
                add(
                    undated
                        .entry((
                            bucket_id.clone(),
                            *window_start,
                            delta.lane.clone(),
                            delta.unit.clone(),
                        ))
                        .or_default(),
                    delta.micros,
                )?;
            }
        }
        for ((bucket, window, lane, unit), micros) in undated {
            let cell = UsageCell {
                bucket,
                window,
                lane,
                counter: Counter::Unit(unit),
                era: String::new(),
            };
            add(rows.corrections.entry(cell).or_default(), micros)?;
        }
        rows.corrections.retain(|_, micros| *micros != 0);
        rows.adjustments.retain(|_, micros| *micros != 0);
        Ok(rows)
    }

    /// The store candidate of `candidate`: receipt `Absent` and every expectation of its reads as
    /// predicates; this node's correction and audit rows at their new absolute totals, their
    /// partition indexes and the receipt as mutations. `None` when two reads of the plan disagree.
    pub(crate) fn prepared(
        &self,
        candidate: &CorrectionCandidate<RowsSeen>,
    ) -> RecordStoreResult<Option<PreparedCandidate>> {
        let Some(expects) = merged(
            candidate
                .guards
                .iter()
                .flat_map(|seen| seen.expects.iter().cloned()),
        ) else {
            return Ok(None);
        };
        let mut own_corrections = BTreeMap::new();
        let mut own_adjustments = BTreeMap::new();
        let mut dated = lock(&self.dated).clone();
        for seen in &candidate.guards {
            own_corrections.extend(seen.corrections.iter().cloned());
            own_adjustments.extend(seen.adjustments.iter().cloned());
            dated.extend(seen.dated.iter().cloned());
        }
        let rows = Self::row_deltas(&candidate.deltas, &dated)?;
        let receipt_at = shared::receipt_row_address(candidate.op)?;
        let mut predicates = vec![Predicate {
            address: receipt_at.clone(),
            expected: ExpectedValue::Absent,
        }];
        predicates.extend(expects.iter().map(Expect::predicate));
        let mut mutations = Vec::new();
        let mut windows = std::collections::BTreeSet::new();
        let mut committed = BTreeMap::new();
        for (cell, delta) in &rows.corrections {
            let mut total = own_corrections.get(cell).copied().unwrap_or(0);
            add(&mut total, *delta)?;
            mutations.push(node_cells::family_put(
                NODE_CORRECTION,
                cell,
                self.node,
                total,
            )?);
            committed.insert(cell.clone(), total);
            windows.insert(cell.window);
        }
        for window in windows {
            mutations.push(node_cells::family_index_put(NODE_CORRECTION, window)?);
        }
        let mut days = std::collections::BTreeSet::new();
        for (cell, delta) in &rows.adjustments {
            let mut total = own_adjustments.get(cell).copied().unwrap_or(0);
            add(&mut total, *delta)?;
            mutations.push(node_cells::family_put(
                NODE_ADJUSTMENT,
                cell,
                self.node,
                total,
            )?);
            days.insert(cell.day);
        }
        for day in days {
            mutations.push(node_cells::family_index_put(NODE_ADJUSTMENT, day)?);
        }
        mutations.push(Mutation::Put {
            address: receipt_at,
            value: shared::receipt_row(candidate.receipt, 0)?,
        });
        let prepared = prepare(&self.store, predicates, mutations)?;
        // What this candidate's rows hold once it lands: the early copy's totals.
        *lock(&self.committed) = committed;
        Ok(Some(prepared))
    }

    fn seen_of(&self, cell: &LedgerCell, dated: Vec<(String, String)>) -> RowsSeen {
        RowsSeen {
            expects: cell.expects.clone(),
            corrections: cell.own_corrections(self.node).into_iter().collect(),
            adjustments: Vec::new(),
            dated,
            stored: None,
        }
    }
}

/// The rows a correction reads and the one atomic write it makes (C1's
/// `apply_correction_candidate`).
impl NodeCorrectionCells<'_> {
    /// The receipt body stored under `op`, if any.
    pub(crate) async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
        let [seen] = <[Expect; 1]>::try_from(
            read_points(&self.store, vec![shared::receipt_row_address(op)?]).await?,
        )
        .map_err(|_| corrupt())?;
        let seal = crate::seal::lend();
        seen.value
            .as_ref()
            .map(|bytes| shared::receipt_digest(bytes.expose(&seal)))
            .transpose()
    }

    /// Whether the key exists and is not deleted.
    pub(crate) async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, RowsSeen)> {
        // A plan's first read: nothing of an earlier plan's reading is carried into it.
        lock(&self.stash).clear();
        self.held.store(false, Ordering::Release);
        self.rolled.store(false, Ordering::Release);
        *lock(&self.snapshot) = None;
        let at = crate::off_path::governance::persistence::identity::key_address(key_id)?;
        let [seen] = <[Expect; 1]>::try_from(read_points(&self.store, vec![at]).await?)
            .map_err(|_| corrupt())?;
        let live = match &seen.value {
            Some(bytes) => {
                let key = crate::off_path::governance::persistence::identity::decode_key(bytes)?;
                key.id == key_id && key.deleted_at.is_none()
            }
            None => false,
        };
        Ok((
            live,
            RowsSeen {
                expects: vec![seen],
                ..RowsSeen::default()
            },
        ))
    }

    /// The key's metering rows of the day (summed across nodes).
    pub(crate) async fn metering(
        &self,
        day: u64,
        key_id: &str,
    ) -> RecordStoreResult<(Vec<MeteringRow>, RowsSeen)> {
        let shared_seen = generation(&self.store, shared::metering_partition(day)).await?;
        let nodes_seen = generation(&self.store, time_partition(NODE_METERING, day)).await?;
        let mut rows = crate::governance::batch::hydrate::metering_totals(&self.store, day).await?;
        rows.retain(|row| row.key_id == key_id);
        Ok((
            rows,
            RowsSeen {
                expects: vec![shared_seen, nodes_seen],
                ..RowsSeen::default()
            },
        ))
    }

    /// The row a fresh reader sees at `at` (summed across nodes; never negative).
    pub(crate) async fn usage(
        &self,
        at: &UsageAddress,
    ) -> RecordStoreResult<(UsageLedger, RowsSeen)> {
        #[cfg(test)]
        usage_hook(true);
        let read = self.read_usage(at).await;
        #[cfg(test)]
        usage_hook(false);
        read
    }

    async fn read_usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, RowsSeen)> {
        let UsageAddress {
            bucket_id,
            window_start,
        } = at;
        if correction::reserved_bucket(bucket_id) {
            let read = read_adjustment(&self.store, self.node, bucket_id, *window_start).await?;
            return Ok((
                read.ledger,
                RowsSeen {
                    expects: read.expects,
                    adjustments: read.own.into_iter().collect(),
                    ..RowsSeen::default()
                },
            ));
        }
        // The dated row read with its plain row in this plan: the same reading.
        if let Some(read) = lock(&self.stash).remove(at) {
            return Ok(read);
        }
        let dated_of = lock(&self.dated).get(bucket_id).cloned();
        let (bucket, name) = match dated_of {
            Some(bucket) => (bucket, bucket_id.clone()),
            None => {
                let name = era_bucket(bucket_id);
                lock(&self.dated).insert(name.clone(), bucket_id.clone());
                (bucket_id.clone(), name)
            }
        };
        let window = *window_start;
        // THE SWITCH (SW-CORR): this node's counts of the bucket-window still in memory, read once
        // under the cell's shard lock BEFORE the Store read (FL-C1). A commit landing between the
        // two is in the rows read and still in the snapshot's debt, so `unsaved` (memory beyond
        // the rows) counts it once; read after, an acknowledged commit would leave neither the
        // stale rows nor the memory holding it, and a valid correction would be refused. Counts
        // accrued after the snapshot are in neither or in the rows only: never counted twice.
        let memory = self.memory(&bucket, window);
        let cell = read_ledger_cell(&self.store, &bucket, window).await?;
        let reading = cell.reading()?;
        // A cell that rolled past this window still holds its unacknowledged counts, which no
        // reading here shows (designer 1A-switch 16:09 CHANGE 3): the plan waits once, in this
        // call, for the money commit past this snapshot, then judges a fresh read.
        if memory.rolled && lock(&self.rolled_waited).insert((bucket.clone(), window)) {
            self.rolled.store(true, Ordering::Release);
            self.read_at(memory.generation);
        }
        let held = unsaved(&memory.lanes, &cell, &bucket, window)?;
        let plain_at = UsageAddress {
            bucket_id: bucket.clone(),
            window_start: window,
        };
        let dated_at = UsageAddress {
            bucket_id: name.clone(),
            window_start: window,
        };
        let mut plain_seen = self.seen_of(&cell, vec![(name.clone(), bucket.clone())]);
        let mut dated_seen = plain_seen.clone();
        let (plain, dated) = if held.is_empty() {
            (reading.plain, reading.dated)
        } else {
            self.held.store(true, Ordering::Release);
            self.read_at(memory.generation);
            let mut sums = cell.node_sums()?;
            for (segment, count) in held {
                add(sums.entry(segment).or_default(), count)?;
            }
            let mut deficits = Deficits::new();
            let (plain, dated) =
                with_node_sums(&cell.base_plain, &cell.base_dated, &sums, &mut deficits)?;
            plain_seen.stored = Some((plain_at.clone(), reading.plain));
            dated_seen.stored = Some((dated_at.clone(), reading.dated));
            (plain, dated)
        };
        // With memory, the plain and dated rows must be of one memory snapshot: the other half of
        // this reading waits for the plan's next read of it. Without, each is read on its own.
        let paired = self.memory.is_some();
        if *at == plain_at {
            if paired {
                lock(&self.stash).insert(dated_at, (dated, dated_seen));
            }
            Ok((plain, plain_seen))
        } else {
            if paired {
                lock(&self.stash).insert(plain_at, (plain, plain_seen));
            }
            Ok((dated, dated_seen))
        }
    }

    /// Wait for ONE committed money generation past what the plan read of memory, then answer
    /// `true` (rebuild from a fresh read), when: the candidate leans on memory (a debit the
    /// committed rows alone cannot hold: sent now it would take a stored total below zero, which
    /// the below-zero repair would then undo); or the plan read a cell that rolled past its window
    /// still holding that window's unacknowledged counts (once per bucket-window in a call); or,
    /// with no candidate, a refusal judged on counts was judged while counts were still in memory
    /// (re-judged ONCE: the fresh read's answer is then given, never STALLED on a busy key).
    /// Refused ([`STALLED`]) only when that generation did not commit within the money stall
    /// limit, or after [`PLAN_ATTEMPTS`] waits in one call. Nothing was sent either way.
    pub(crate) async fn settle(
        &self,
        candidate: Option<&CorrectionCandidate<RowsSeen>>,
    ) -> RecordStoreResult<bool> {
        let wait = self.rolled.load(Ordering::Acquire)
            || match candidate {
                Some(candidate) => Self::leans_on_memory(candidate)?,
                None => {
                    self.held.load(Ordering::Acquire) && !self.rejudged.swap(true, Ordering::AcqRel)
                }
            };
        if !wait {
            return Ok(false);
        }
        if self.waits.fetch_add(1, Ordering::AcqRel) >= PLAN_ATTEMPTS {
            return Err(RecordStoreError::fixed(LEANING));
        }
        let generation = (*lock(&self.snapshot)).unwrap_or_else(seam::generation);
        committed_past(generation).await?;
        Ok(true)
    }

    /// Commit `candidate` atomically. An `Err` is an uncertain outcome.
    pub(crate) async fn commit(
        &self,
        candidate: &CorrectionCandidate<RowsSeen>,
    ) -> RecordStoreResult<Commit> {
        let retained = lock(&self.retained).get(&candidate.op.0).copied();
        let submission = match retained {
            Some(id) => self.store.retry(id).await.map_err(access)?,
            None => {
                let Some(prepared) = self.prepared(candidate)? else {
                    return Ok(Commit::Conflict);
                };
                self.store.submit(prepared).await.map_err(access)?
            }
        };
        match decided(&submission.result) {
            Ok(Some(landed)) => {
                lock(&self.retained).remove(&candidate.op.0);
                Ok(match landed {
                    Landed::Applied => Commit::Applied,
                    Landed::Conflict => Commit::Conflict,
                })
            }
            Ok(None) => {
                lock(&self.retained).insert(candidate.op.0, submission.id);
                Err(RecordStoreError::fixed(
                    "correction rows outcome unknown; the attempt is retained",
                ))
            }
            Err(error) => {
                lock(&self.retained).remove(&candidate.op.0);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "../../governance/tests/correction_rows_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "../../governance/tests/correction_memory_tests.rs"]
mod memory_tests;

/// TEST ONLY (R11-TRAITS): what this thread runs as a plan's row read
/// ([`NodeCorrectionCells::usage`]) starts (`true`) and ends (`false`): the seam the flush-race
/// test arms its store hook through (`correction_candidate_tests::flush_race`). Not compiled in
/// production.
#[cfg(test)]
pub(crate) type UsageHook = Box<dyn FnMut(bool)>;

#[cfg(test)]
thread_local! {
    static USAGE_HOOK: std::cell::RefCell<Option<UsageHook>> =
        const { std::cell::RefCell::new(None) };
}

/// TEST ONLY (R11-TRAITS): set (or clear, `None`) this thread's row-read hook (see [`UsageHook`]).
#[cfg(test)]
pub(crate) fn on_usage(hook: Option<UsageHook>) {
    USAGE_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

#[cfg(test)]
fn usage_hook(starts: bool) {
    USAGE_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().as_mut() {
            hook(starts);
        }
    });
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "../../governance/tests/correction_store.rs"]
pub(crate) mod test_store;
