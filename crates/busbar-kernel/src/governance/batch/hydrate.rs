// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 money cold path, step B4 (the hydrate half): ONE reader facade over the new ledger layout,
//! the boot hydrate that seeds the in-memory budget cells from it, and the per-tick cold read that
//! merges other nodes' spend into those cells.
//!
//! DARK until the switch (SW): nothing in production calls this module. Today's readers
//! (`stored_cell_async`, `get_usage_pair`, `list_metering`, `hydrate_budgets_async`) are unchanged;
//! the SW points each of them at [`bucket_totals`] / [`metering_totals`] and calls
//! [`GovState::hydrate_node_budgets`] in place of `hydrate_budgets_async`.
//!
//! THE FACADE. A bucket-window's totals are the FROZEN SHARED BASE (today's `busbar.usage.v1`
//! plain row and its dated `era_bucket` row: after the switch nothing writes them again; a store
//! migrated from 1.5.5 keeps its totals there) PLUS the SUM of every node's own row
//! (`node_cells::read_bucket`). A node's own row is SIGNED (a correction of usage another node
//! accrued is a negative delta in the correcting node's own row): nodes are summed first, the sum
//! is added to the base, and only the result is checked (never below zero, never past the count
//! range). Eras are kept: a node row's era is its cohort tag, it adds to the plain row's lane (the
//! aggregate of every era) and, when dated, to the dated row's `cohort_lane` (units) or
//! `cohort_tag` lane (the fee base, as `billable_requests` micro-units), exactly the shape today's
//! flush writes. The dormant observation store shares the usage namespace and every reader today
//! adds its total; the facade returns it beside the cell, read as today, so that sum is unchanged
//! (it is zero in production; the deletion step removes it with the store). Metering the same:
//! today's shared rows plus every node's rows per identity.
//!
//! BOOT ORDER (the SW wires it; `crates/busbar/src/root/boot.rs` `BookPreparation::run`):
//! 1. owner claim: `take_node` (AllocateNode) registers this process as a FRESH journal node and
//!    fences its predecessor's writer, so no commit of a previous process can land after step 4;
//! 2. journal open: `RuntimeJournal::open(core, node, ..)` (OpenJournal), the same node id;
//! 3. leftover custody: `leftover_custody` (BUSBAR-9029) runs INSIDE
//!    [`GovState::hydrate_node_budgets`] before any cell is read or installed: a pre-release store's
//!    unsettled units are not in the cells, so hydrating it would understate spend;
//! 4. hydrate: [`GovState::hydrate_node_budgets`] at the Hydrate phase (today boot.rs:1895, before
//!    Ready); it reads only COMMITTED rows (a store read never returns an uncommitted candidate,
//!    this process has none yet, and the predecessor is fenced by step 1);
//! 5. fleet leases: opened lazily by the first admission that needs credit
//!    (`fleet_cap.rs` top-up), so after hydrate: a lease's `base` is the hydrated cell's figures;
//! 6. first tick: the core flusher (`main.rs` `run_core_flusher`, spawned after the book is Ready)
//!    and the governance tick (`run_budget_flusher`), which calls [`GovState::cold_read_tick`] with
//!    the [`ColdReads`] hydrate returned;
//! 7. admission: the listeners bind only after the book is Ready (`main.rs` takes the Ready book
//!    from `BootApp::take`, then serves). That is today's gate: hydrate runs inside the book's
//!    preparation and an error refuses boot. Here an `Err` from hydrate is that refusal, and the
//!    [`ColdReads`] the tick needs exists only on `Ok`.
//!
//! THE COLD READ (soft budgets; hard fleet caps are the fleet ledger's grants, B5). Each tick, per
//! tracked budgeted bucket at its CURRENT window, at most one facade read, and only when the
//! bucket-window (a) has not been read in this window yet, (b) was touched by this node since its
//! last read (an admission or an accrual stamps `last_touch`), (c) is near its cap (the caller's
//! predicate), or (d) was last read `refresh_ticks` ticks ago. Work per tick is O(tracked buckets)
//! store reads at most, never O(requests). The read's OTHERS (the base plus every node's rows but
//! this node's) replace the others the cell already holds: the difference is added to the cell's
//! counts AND to its flushed watermarks, so this node's own counts (live or committed) are never
//! counted twice and others' spend never becomes this node's debt.
//!
//! STALENESS BOUND. Let `I` be the flush interval (`advanced.usage_flush_interval_ms`) and `L` one
//! commit plus one read. For a bucket read every tick, the spend of another node j that this node
//! does not yet see is at most what j admits in `I + L` when the nodes' ticks are aligned (each
//! reads right after its own commit), and in `2I + L` when misaligned (j's uncommitted interval
//! plus this node's interval since its read); while j's store is stalled add up to 2 s of j's spend
//! (then j refuses billable work). A dead node adds nothing (its rows are final). A bucket read only
//! by rule (d) is stale by at most `refresh_ticks * I + I + L`, and only while it was below the
//! near-cap threshold at its last read and this node admitted nothing to it (its first admission
//! makes it due on the next tick). A soft budget can therefore be overshot fleet-wide by at most
//! the sum over other nodes of that unseen spend.
use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::count::Count;
use busbar_contract::kinds::StoreError;
use busbar_contract::records::{
    LaneTokens, MeteringRow, RecordStoreError, RecordStoreResult, UsageLedger,
};
use busbar_contract::COUNT_SCALE;
use busbar_kernel_ledger::usage::FeeEras;

use super::Segment;
use crate::governance::persistence::custody_leftover::{leftover_custody, CustodyLeftover};
use crate::governance::state::durable_cell;
use crate::governance::{
    budget_window, cohort_tag, era_bucket, parse_cohort_tag, BudgetCell, BudgetEra, GovState,
    LaneCell, ERA_FEE_UNIT, ERA_LANE_SEP,
};
use crate::off_path::governance::persistence::node_cells::{
    self, checked_total, Counter, MeterCell, NodeRows, UsageCell,
};
use crate::persistence::facade::CoreStore;
use crate::persistence::observations::{BudgetTotal, ObservationStore};

fn overflow() -> RecordStoreError {
    RecordStoreError::fixed("a bucket's summed count leaves the exact count range")
}
fn negative() -> RecordStoreError {
    RecordStoreError::fixed("a bucket's summed count is negative")
}
fn corrupt_era() -> RecordStoreError {
    RecordStoreError::fixed("a per-node row names an era that is not a canonical dated cohort")
}
fn observation_error(error: impl std::fmt::Display) -> RecordStoreError {
    RecordStoreError::from(format!("observation read: {error}"))
}

/// One bucket-window as every reader sees it: the shared rows' shapes with every node's rows
/// added, and the dormant observation store's total beside them (today's readers add it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketTotals {
    /// The aggregate row (every era summed), in the shape `Ledger::get_usage_pair` returns.
    pub plain: UsageLedger,
    /// The dated row (`era_bucket`), in the shape `Ledger::get_usage_pair` returns.
    pub dated: UsageLedger,
    /// The observation store's total for the bucket-window (zero when it keeps no accounting).
    pub observed: BudgetTotal,
}

/// THE reader facade of one bucket-window: frozen shared base + the sum of every node's rows,
/// exact, signed-aware, era-preserving; plus the observation total, read as today. On a store
/// holding only shared cells it returns exactly what today's reader reads.
pub async fn bucket_totals(
    store: &Arc<CoreStore>,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<BucketTotals> {
    let read = BucketRead::of(store, bucket, window).await?;
    let (plain, dated) = read.with(&read.rows.node_sums()?)?;
    let observed = match observation_store(store).await? {
        Some(observations) => observations
            .budget(&crate::plane_driver::observation_budget_id(bucket, window))
            .await
            .map_err(observation_error)?,
        None => BudgetTotal::default(),
    };
    Ok(BucketTotals {
        plain,
        dated,
        observed,
    })
}

/// The metering facade of one UTC day: today's shared rows (`Ledger::list_metering`) plus every
/// node's rows, summed per identity, in `list_metering`'s order. On a store holding only shared
/// rows it returns exactly what `list_metering` returns. A node row of a selected accounting role
/// is refused: its fee evidence (`MeteringPricingV1`) has no slot in the per-node layout yet.
pub async fn metering_totals(store: &CoreStore, day: u64) -> RecordStoreResult<Vec<MeteringRow>> {
    let shared = store.ledger().list_metering(day).await?;
    let nodes = node_cells::read_metering(store, day).await?.node_sums()?;
    with_meters(shared, &nodes)
}

/// The observation store when it keeps accounting (as today's readers decide), else `None`.
async fn observation_store(store: &Arc<CoreStore>) -> RecordStoreResult<Option<ObservationStore>> {
    if !ObservationStore::supports(store) {
        return Ok(None);
    }
    let observations = ObservationStore::open(store.clone()).map_err(observation_error)?;
    if !observations
        .has_accounting()
        .await
        .map_err(observation_error)?
    {
        return Ok(None);
    }
    Ok(Some(observations))
}

/// One read of a bucket-window: the frozen shared rows and every node's rows, not yet summed.
/// The two are separate reads: after the switch the base is never written, so they are coherent.
struct BucketRead {
    plain: UsageLedger,
    dated: UsageLedger,
    rows: NodeRows<UsageCell>,
}

impl BucketRead {
    async fn of(store: &CoreStore, bucket: &str, window: u64) -> RecordStoreResult<Self> {
        let (plain, dated) = store
            .ledger()
            .get_usage_pair(bucket, &era_bucket(bucket), window)
            .await?;
        let rows = node_cells::read_bucket(store, bucket, window).await?;
        Ok(Self { plain, dated, rows })
    }

    /// The base with `sums` (node rows already summed across the nodes wanted) added.
    fn with(
        &self,
        sums: &BTreeMap<UsageCell, i128>,
    ) -> RecordStoreResult<(UsageLedger, UsageLedger)> {
        with_node_sums(&self.plain, &self.dated, sums)
    }
}

/// A node row's era: `None` for the undated legacy-zero cohort (the empty tag), else the tag,
/// which must be a canonical dated cohort exactly as `cohort_tag` renders it.
fn node_era(tag: &str) -> RecordStoreResult<Option<&str>> {
    if tag.is_empty() {
        return Ok(None);
    }
    match parse_cohort_tag(tag) {
        Ok(Some(cohort)) if cohort != BudgetEra::from(0) && cohort_tag(cohort) == tag => {
            Ok(Some(tag))
        }
        _ => Err(corrupt_era()),
    }
}

/// Micro-unit counts per lane, in the order the lanes were first seen (the base's order, then new
/// lanes as node rows name them). Each count is kept as its ADDENDS (the frozen base's count, then
/// every node sum added to it) and totalled once, by [`checked_total`], in [`Lanes::checked`].
struct Lanes(Vec<(LaneTokens, BTreeMap<String, Vec<i128>>)>);

impl Lanes {
    fn of(base: &[LaneTokens]) -> Self {
        Self(
            base.iter()
                .map(|row| (row.clone(), BTreeMap::new()))
                .collect(),
        )
    }

    fn add(&mut self, lane: &str, unit: &str, count: i128) -> RecordStoreResult<()> {
        if count == 0 {
            return Ok(());
        }
        let at = match self.0.iter().position(|(row, _)| row.lane == lane) {
            Some(at) => at,
            None => {
                self.0.push((
                    LaneTokens {
                        scale: COUNT_SCALE,
                        lane: lane.to_owned(),
                        usage_units: BTreeMap::new(),
                    },
                    BTreeMap::new(),
                ));
                self.0.len() - 1
            }
        };
        let (row, added) = &mut self.0[at];
        if row.scale != COUNT_SCALE {
            row.normalize_scale6()
                .map_err(|error| RecordStoreError::from(format!("usage row scale: {error}")))?;
        }
        added.entry(unit.to_owned()).or_default().push(count);
        Ok(())
    }

    /// Every count's total (base first, then its added node sums), each checked once.
    fn checked(self) -> RecordStoreResult<Vec<LaneTokens>> {
        let mut lanes = Vec::with_capacity(self.0.len());
        for (mut row, mut added) in self.0 {
            for (unit, count) in &mut row.usage_units {
                let mut addends = vec![*count];
                addends.extend(added.remove(unit).unwrap_or_default());
                *count = checked_total(&addends)?;
            }
            for (unit, addends) in added {
                row.usage_units.insert(unit, checked_total(&addends)?);
            }
            lanes.push(row);
        }
        Ok(lanes)
    }
}

/// A whole counter's reader total: the frozen base and its node addends, summed and checked once
/// ([`checked_total`]).
fn whole_total(base: u64, addends: &[i128]) -> RecordStoreResult<u64> {
    let mut all = Vec::with_capacity(addends.len() + 1);
    all.push(i128::from(base));
    all.extend_from_slice(addends);
    u64::try_from(checked_total(&all)?).map_err(|_| overflow())
}

fn whole(base: u64, add: i128) -> RecordStoreResult<u64> {
    let total = i128::from(base).checked_add(add).ok_or_else(overflow)?;
    if total < 0 {
        return Err(negative());
    }
    u64::try_from(total).map_err(|_| overflow())
}

/// The shared rows' shapes with summed node rows added: the plain row gains every era, the dated
/// row gains the dated ones under their stored lane names. Nothing is added when no node row
/// exists, so a shared-only store reads back byte for byte. Only the result is checked.
fn with_node_sums(
    plain: &UsageLedger,
    dated: &UsageLedger,
    sums: &BTreeMap<UsageCell, i128>,
) -> RecordStoreResult<(UsageLedger, UsageLedger)> {
    if sums.is_empty() {
        return Ok((plain.clone(), dated.clone()));
    }
    let (mut requests, mut billable) = (Vec::new(), Vec::new());
    let mut lanes = Lanes::of(&plain.lanes);
    let mut eras = Lanes::of(&dated.lanes);
    for (cell, total) in sums {
        let total = *total;
        let era = node_era(&cell.era)?;
        match &cell.counter {
            Counter::Requests => requests.push(total),
            Counter::BillableRequests => {
                billable.push(total);
                if let Some(tag) = era {
                    let micros = total
                        .checked_mul(Count::ONE.micros())
                        .ok_or_else(overflow)?;
                    eras.add(tag, ERA_FEE_UNIT, micros)?;
                }
            }
            Counter::Unit(unit) => {
                lanes.add(&cell.lane, unit, total)?;
                if let Some(tag) = era {
                    let name = format!("{tag}{ERA_LANE_SEP}{}", cell.lane);
                    eras.add(&name, unit, total)?;
                }
            }
        }
    }
    let plain = UsageLedger {
        requests: whole_total(plain.requests, &requests)?,
        billable_requests: whole_total(plain.billable_requests, &billable)?,
        lanes: lanes.checked()?,
    };
    let dated = UsageLedger {
        requests: dated.requests,
        billable_requests: dated.billable_requests,
        lanes: eras.checked()?,
    };
    Ok((plain, dated))
}

/// One metering identity's summed node counters.
#[derive(Default)]
struct MeterSum {
    requests: i128,
    billable: i128,
    units: BTreeMap<String, i128>,
}

type MeterId = (String, String, String, u64, String, String);

fn with_meters(
    mut rows: Vec<MeteringRow>,
    nodes: &BTreeMap<MeterCell, i128>,
) -> RecordStoreResult<Vec<MeteringRow>> {
    if nodes.is_empty() {
        return Ok(rows);
    }
    let mut sums: BTreeMap<MeterId, MeterSum> = BTreeMap::new();
    for (cell, total) in nodes {
        if !cell.role.is_empty() {
            return Err(RecordStoreError::fixed(
                "a per-node metering row of a selected role has no fee-evidence slot",
            ));
        }
        let id = (
            cell.key_id.clone(),
            cell.lane.clone(),
            cell.provider.clone(),
            cell.priced_from_ms,
            cell.key_group_at_use.clone(),
            cell.pricing_version.clone(),
        );
        let sum = sums.entry(id).or_default();
        let slot = match &cell.counter {
            Counter::Requests => &mut sum.requests,
            Counter::BillableRequests => &mut sum.billable,
            Counter::Unit(unit) => sum.units.entry(unit.clone()).or_default(),
        };
        *slot = slot.checked_add(*total).ok_or_else(overflow)?;
    }
    for ((key_id, lane, provider, priced_from_ms, group, version), sum) in sums {
        let at = rows.iter().position(|row| {
            row.pricing.is_none()
                && row.key_id == key_id
                && row.lane == lane
                && row.provider == provider
                && row.priced_from_ms == priced_from_ms
                && row.key_group_at_use == group
                && row.pricing_version == version
        });
        let any = sum.requests != 0 || sum.billable != 0 || sum.units.values().any(|n| *n != 0);
        let row = match at {
            Some(at) => &mut rows[at],
            None if !any => continue,
            None => {
                rows.push(MeteringRow {
                    pricing: None,
                    scale: COUNT_SCALE,
                    key_id,
                    lane,
                    provider,
                    requests: 0,
                    billable_requests: 0,
                    key_group_at_use: group,
                    pricing_version: version,
                    priced_from_ms,
                    usage_units: BTreeMap::new(),
                });
                let last = rows.len() - 1;
                &mut rows[last]
            }
        };
        if row.scale != COUNT_SCALE {
            return Err(RecordStoreError::fixed(
                "metering row is not at the exact scale",
            ));
        }
        row.requests = whole_total(row.requests, &[sum.requests])?;
        row.billable_requests = whole_total(row.billable_requests, &[sum.billable])?;
        for (unit, count) in sum.units {
            if count == 0 {
                continue;
            }
            let slot = row.usage_units.entry(unit).or_default();
            *slot = checked_total(&[*slot, count])?;
        }
    }
    // `list_metering`'s order.
    rows.sort_by(|a, b| {
        (
            &a.key_id,
            &a.lane,
            &a.provider,
            a.priced_from_ms,
            &a.key_group_at_use,
            &a.pricing_version,
            a.pricing.as_ref().map(|pricing| pricing.identity()),
        )
            .cmp(&(
                &b.key_id,
                &b.lane,
                &b.provider,
                b.priced_from_ms,
                &b.key_group_at_use,
                &b.pricing_version,
                b.pricing.as_ref().map(|pricing| pricing.identity()),
            ))
    });
    Ok(rows)
}

/// Why boot hydration refused to open admission.
#[derive(Debug)]
pub enum HydrateRefusal {
    /// BUSBAR-9029: the store holds pre-release per-unit custody (`CustodyLeftover::refusal`).
    Custody(CustodyLeftover),
    /// The custody check could not read the store: refused, never passed.
    CustodyUnread(StoreError),
    /// The journal node is zero or already owns rows: a restart must be a fresh journal node,
    /// whose own totals start empty (everything stored counts as another node's).
    NodeNotFresh(u64),
    /// A read or a stored row refused hydration (today's "budget hydration failed").
    Store(RecordStoreError),
}

impl std::fmt::Display for HydrateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Custody(leftover) => write!(
                f,
                "the store holds pre-release custody in {} (BUSBAR-9029)",
                leftover.namespace
            ),
            Self::CustodyUnread(error) => {
                write!(
                    f,
                    "the pre-release custody check could not read the store: {error:?}"
                )
            }
            Self::NodeNotFresh(node) => write!(
                f,
                "journal node {node} is not a fresh node: a restart must start empty"
            ),
            Self::Store(error) => write!(f, "budget hydration: {error}"),
        }
    }
}

impl From<RecordStoreError> for HydrateRefusal {
    fn from(error: RecordStoreError) -> Self {
        Self::Store(error)
    }
}

/// The cold-read selection policy. `refresh_ticks` bounds the staleness of a bucket no other rule
/// makes due (rule (d) of the module doc); zero is read as one (every tick).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColdReadPolicy {
    pub refresh_ticks: u64,
}

impl Default for ColdReadPolicy {
    /// One second at the default 100 ms interval.
    fn default() -> Self {
        Self { refresh_ticks: 10 }
    }
}

/// What one cold-read tick did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ColdTick {
    /// Facade reads made (at most one per tracked bucket).
    pub read: usize,
    /// Cells whose counts the read changed.
    pub merged: usize,
    /// Tracked buckets not due this tick.
    pub skipped: usize,
    /// Buckets whose read or merge failed; each keeps its previous view and is retried.
    pub failed: Vec<String>,
}

/// The others' spend a cell already holds, as of the read that put it there.
struct Seen {
    window: u64,
    others: BTreeMap<Segment, i128>,
    tick: u64,
    at_secs: u64,
}

struct Tracked {
    period: String,
    seen: Option<Seen>,
}

/// This node's cold-read state: the budgeted buckets it tracks and, per bucket, the others'
/// spend its cell already holds. Built only by a successful [`GovState::hydrate_node_budgets`].
pub struct ColdReads {
    node: u64,
    tick: u64,
    buckets: BTreeMap<String, Tracked>,
}

impl ColdReads {
    /// The journal node whose own rows are excluded from "others".
    pub fn node(&self) -> u64 {
        self.node
    }

    /// The buckets tracked.
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }

    /// Track a bucket budgeted after boot (a new key or group), read at its next tick.
    pub fn track(&mut self, bucket: &str, period: &str) {
        self.buckets
            .entry(bucket.to_owned())
            .or_insert_with(|| Tracked {
                period: period.to_owned(),
                seen: None,
            });
    }

    /// Forget what a bucket's cell holds: call when its cell is dropped or rebuilt, so the next
    /// read installs the whole of the others' spend into the new cell.
    pub fn forget(&mut self, bucket: &str) {
        if let Some(tracked) = self.buckets.get_mut(bucket) {
            tracked.seen = None;
        }
    }
}

/// A cell's counts per segment (`cur`), or its flushed watermarks (`flushed`). The fee base's
/// undated remainder is the billable total less the dated eras, as `FeeEras::split` reads it.
fn segments(cell: &BudgetCell, flushed: bool) -> RecordStoreResult<BTreeMap<Segment, i128>> {
    let mut out: BTreeMap<Segment, i128> = BTreeMap::new();
    let mut put = |segment: Segment, count: i128| -> RecordStoreResult<()> {
        if count != 0 {
            let slot = out.entry(segment).or_default();
            *slot = slot.checked_add(count).ok_or_else(overflow)?;
        }
        Ok(())
    };
    let (requests, billable, fees) = if flushed {
        (
            cell.flushed_requests,
            cell.flushed_billable_requests,
            &cell.flushed_fee_eras,
        )
    } else {
        (cell.requests, cell.billable_requests, &cell.fee_eras)
    };
    put(Segment::Requests, i128::from(requests))?;
    let mut dated = 0i128;
    for &(cohort, n) in fees.dated() {
        dated = dated.checked_add(i128::from(n)).ok_or_else(overflow)?;
        put(
            Segment::Fee {
                era: Some(cohort_tag(cohort)),
            },
            i128::from(n),
        )?;
    }
    put(Segment::Fee { era: None }, i128::from(billable) - dated)?;
    for lane in &cell.lanes {
        let cohort = lane.cohort();
        let era = (cohort != BudgetEra::from(0)).then(|| cohort_tag(cohort));
        let counts = if flushed { &lane.flushed } else { &lane.cur };
        for (unit, count) in counts {
            put(
                Segment::Unit {
                    lane: lane.lane.to_string(),
                    unit: unit.clone(),
                    era: era.clone(),
                },
                count.micros(),
            )?;
        }
    }
    Ok(out)
}

/// `to - from`, non-zero entries only.
fn difference(
    from: &BTreeMap<Segment, i128>,
    to: &BTreeMap<Segment, i128>,
) -> RecordStoreResult<BTreeMap<Segment, i128>> {
    let mut out = BTreeMap::new();
    for (segment, count) in to {
        let change = count
            .checked_sub(from.get(segment).copied().unwrap_or(0))
            .ok_or_else(overflow)?;
        if change != 0 {
            out.insert(segment.clone(), change);
        }
    }
    for (segment, count) in from {
        if !to.contains_key(segment) && *count != 0 {
            out.insert(segment.clone(), count.checked_neg().ok_or_else(overflow)?);
        }
    }
    Ok(out)
}

fn cohort_of(era: Option<&String>) -> RecordStoreResult<BudgetEra> {
    match era {
        None => Ok(BudgetEra::from(0)),
        Some(tag) => match parse_cohort_tag(tag) {
            Ok(Some(cohort)) if cohort != BudgetEra::from(0) => Ok(cohort),
            _ => Err(corrupt_era()),
        },
    }
}

fn shift_count(
    counts: &mut BTreeMap<String, Count>,
    unit: &str,
    by: i128,
) -> RecordStoreResult<()> {
    let now = counts.get(unit).map_or(0, |count| count.micros());
    let next = now.checked_add(by).ok_or_else(overflow)?;
    if next < 0 {
        return Err(negative());
    }
    counts.insert(unit.to_owned(), Count::from_micros(next));
    Ok(())
}

fn shift_fee(
    eras: &FeeEras<BudgetEra>,
    cohort: BudgetEra,
    by: i128,
) -> RecordStoreResult<FeeEras<BudgetEra>> {
    let mut list = eras.dated().to_vec();
    match list.iter_mut().find(|(era, _)| *era == cohort) {
        Some((_, n)) => *n = whole(*n, by)?,
        None => list.push((cohort, whole(0, by)?)),
    }
    Ok(FeeEras::of(list))
}

/// Move one segment of a cell, its count and its flushed watermark together, so the cell's own
/// debt (`cur - flushed`) is unchanged.
fn shift(cell: &mut BudgetCell, segment: &Segment, by: i128) -> RecordStoreResult<()> {
    match segment {
        Segment::Requests => {
            cell.requests = whole(cell.requests, by)?;
            cell.flushed_requests = whole(cell.flushed_requests, by)?;
        }
        Segment::Fee { era } => {
            cell.billable_requests = whole(cell.billable_requests, by)?;
            cell.flushed_billable_requests = whole(cell.flushed_billable_requests, by)?;
            if era.is_some() {
                let cohort = cohort_of(era.as_ref())?;
                cell.fee_eras = shift_fee(&cell.fee_eras, cohort, by)?;
                cell.flushed_fee_eras = shift_fee(&cell.flushed_fee_eras, cohort, by)?;
            }
        }
        Segment::Unit { lane, unit, era } => {
            let cohort = cohort_of(era.as_ref())?;
            let at = cell
                .lanes
                .iter()
                .position(|row| *row.lane == **lane && row.cohort() == cohort);
            match at {
                Some(at) => {
                    let row = &mut cell.lanes[at];
                    shift_count(&mut row.cur, unit, by)?;
                    shift_count(&mut row.flushed, unit, by)?;
                    shift_count(&mut row.flushed_era, unit, by)?;
                }
                None => {
                    if by < 0 {
                        return Err(negative());
                    }
                    let counts = BTreeMap::from([(unit.clone(), Count::from_micros(by))]);
                    if let Some(row) = LaneCell::in_cohort(
                        Arc::from(lane.as_str()),
                        cohort,
                        counts.clone(),
                        counts.clone(),
                        counts,
                    ) {
                        cell.lanes.push(row);
                    }
                }
            }
        }
    }
    Ok(())
}

/// A node row's segment: the B1 cell segment its counter and era name.
fn segment_of(cell: &UsageCell) -> RecordStoreResult<Segment> {
    let era = node_era(&cell.era)?.map(str::to_owned);
    Ok(match &cell.counter {
        Counter::Requests => Segment::Requests,
        Counter::BillableRequests => Segment::Fee { era },
        Counter::Unit(unit) => Segment::Unit {
            lane: cell.lane.clone(),
            unit: unit.clone(),
            era,
        },
    })
}

/// One cold read of a bucket-window: the OTHERS' spend (the bucket-window's checked total less
/// `node`'s own committed rows: signed, since a node's own row may be negative) and the TOTAL,
/// each as a cell's segments.
async fn others_of(
    store: &CoreStore,
    bucket: &str,
    window: u64,
    node: u64,
) -> RecordStoreResult<(BTreeMap<Segment, i128>, BTreeMap<Segment, i128>)> {
    let read = BucketRead::of(store, bucket, window).await?;
    let (plain, dated) = read.with(&read.rows.node_sums()?)?;
    let total = segments(&durable_cell(bucket, plain, dated, window)?, false)?;
    let mut others = total.clone();
    for (cell, count) in read.rows.own(node) {
        let slot = others.entry(segment_of(&cell)?).or_default();
        *slot = slot.checked_sub(count).ok_or_else(overflow)?;
    }
    others.retain(|_, count| *count != 0);
    Ok((others, total))
}

/// Whether `cell` can still hold the others `from` describes. Hydrate and every merge put the
/// others' spend into the flushed watermarks, and after the switch nothing else moves them, so a
/// cell holding others has a non-empty flushed side; a cell dropped by the sweep and made again by
/// admission has an empty one and gets the whole of the others' spend. (A cell rebuilt some other
/// way must be reported with [`ColdReads::forget`].)
fn holds(cell: &BudgetCell, from: &BTreeMap<Segment, i128>) -> RecordStoreResult<bool> {
    Ok(from.is_empty() || !segments(cell, true)?.is_empty())
}

impl GovState {
    /// BOOT HYDRATE over the new layout (replaces `hydrate_budgets_async` at the switch). In order:
    /// the pre-release custody refusal (BUSBAR-9029, fail closed), then for each budgeted bucket at
    /// its current window the facade total (everything stored counts as others': `node` is a
    /// fresh journal node, so its own totals start empty) seeded into the in-memory cell exactly as
    /// today's hydrate seeds it. The `ColdReads` returned is the tick's state; on `Err` no cell
    /// was installed by the refusal and admission must not open.
    pub async fn hydrate_node_budgets(
        &self,
        cost: &crate::cost::CostBasis,
        node: u64,
        now: u64,
    ) -> Result<ColdReads, HydrateRefusal> {
        if node == 0 {
            return Err(HydrateRefusal::NodeNotFresh(node));
        }
        match leftover_custody(&self.core).await {
            Ok(None) => {}
            Ok(Some(leftover)) => return Err(HydrateRefusal::Custody(leftover)),
            Err(error) => return Err(HydrateRefusal::CustodyUnread(error)),
        }
        let keys = self.core_store()?.identity().list_keys().await?;
        let buckets = crate::off_path::governance::state::state_hydration_buckets(&keys, cost);
        let mut reads = ColdReads {
            node,
            tick: 0,
            buckets: BTreeMap::new(),
        };
        for (bucket_id, period, group) in buckets {
            let window = budget_window(period, now);
            let read = BucketRead::of(&self.core, &bucket_id, window).await?;
            if !read.rows.own(node).is_empty() {
                return Err(HydrateRefusal::NodeNotFresh(node));
            }
            let (plain, dated) = read.with(&read.rows.node_sums()?)?;
            self.observed_as_today(&bucket_id, window).await?;
            let mut cell = durable_cell(&bucket_id, plain, dated, window)?;
            reads.buckets.insert(
                bucket_id.clone(),
                Tracked {
                    period: period.to_owned(),
                    seen: Some(Seen {
                        window,
                        others: segments(&cell, false)?,
                        tick: 0,
                        at_secs: now,
                    }),
                },
            );
            if cell.requests == 0 && cell.lanes.is_empty() {
                continue;
            }
            cell.last_touch = now;
            let mut cells = self.budget.write(&bucket_id);
            if let Some(group) = group {
                cell.group_owners.insert(group);
            }
            if let Some(previous) = cells.get(bucket_id.as_str()) {
                if previous.correction.is_some() || previous.dirty || previous.flushing != 0 {
                    return Err(HydrateRefusal::Store(RecordStoreError(
                        "budget hydration has unresolved raw usage custody".into(),
                    )));
                }
                cell.group_owners
                    .extend(previous.group_owners.iter().cloned());
            }
            crate::governance::sharded::put(&mut cells, &bucket_id, cell);
        }
        Ok(reads)
    }

    /// Today's hydrate reads (and caches) each bucket's observation total under its claim; kept.
    async fn observed_as_today(&self, bucket: &str, window: u64) -> RecordStoreResult<BudgetTotal> {
        let Some(observations) = observation_store(&self.core).await? else {
            return Ok(BudgetTotal::default());
        };
        let id = crate::plane_driver::observation_budget_id(bucket, window);
        let _claim = self.observation_claims.claim_async(id.clone()).await;
        let total = observations.budget(&id).await.map_err(observation_error)?;
        self.cache_observation_total(bucket, window, total.clone());
        Ok(total)
    }

    /// THE PER-TICK COLD READ of other nodes' spend (soft budgets). Reads each tracked bucket's
    /// current window when it is due (module doc: unread this window, touched here since its last
    /// read, `near_cap(bucket, window)`, or `policy.refresh_ticks` old), at most once, and merges
    /// the others' spend into the cell without touching this node's own counts.
    pub async fn cold_read_tick(
        &self,
        reads: &mut ColdReads,
        policy: ColdReadPolicy,
        near_cap: impl Fn(&str, u64) -> bool,
        now: u64,
    ) -> ColdTick {
        reads.tick += 1;
        let (tick_no, node) = (reads.tick, reads.node);
        let mut tick = ColdTick::default();
        for (bucket, tracked) in &mut reads.buckets {
            let window = budget_window(&tracked.period, now);
            let touched = {
                let cells = self.budget.read(bucket);
                cells.get(bucket.as_str()).map(|cell| cell.last_touch)
            };
            let seen = tracked.seen.as_ref().filter(|seen| seen.window == window);
            let due = match seen {
                None => true,
                Some(seen) => {
                    touched.is_some_and(|touch| touch >= seen.at_secs)
                        || near_cap(bucket.as_str(), window)
                        || tick_no.saturating_sub(seen.tick) >= policy.refresh_ticks.max(1)
                }
            };
            if !due {
                tick.skipped += 1;
                continue;
            }
            tick.read += 1;
            let read = others_of(&self.core, bucket, window, node).await;
            let from = seen.map(|seen| &seen.others);
            let merged = read.and_then(|(others, total)| {
                let merged = self.merge_others(bucket, window, from, &others, &total, now)?;
                Ok((merged, others))
            });
            match merged {
                Ok((Some(changed), others)) => {
                    if changed {
                        tick.merged += 1;
                    }
                    tracked.seen = Some(Seen {
                        window,
                        others,
                        tick: tick_no,
                        at_secs: now,
                    });
                }
                // The cell is ahead of this tick's window: nothing merged, nothing remembered.
                Ok((None, _)) => {}
                Err(error) => {
                    tracing::warn!(%bucket, %error, "cold read: other nodes' spend not merged; retried next tick");
                    tick.failed.push(bucket.clone());
                }
            }
        }
        tick
    }

    /// Replace the others a cell holds (`from`, as last merged) by `to`. With no cell yet, the
    /// bucket-window's whole committed `total` is installed (this node's committed rows too, as
    /// hydrate installs them). `Ok(None)`: the cell is on a later window than `window`.
    /// `Ok(Some(changed))` otherwise. All or nothing.
    fn merge_others(
        &self,
        bucket: &str,
        window: u64,
        from: Option<&BTreeMap<Segment, i128>>,
        to: &BTreeMap<Segment, i128>,
        total: &BTreeMap<Segment, i128>,
        now: u64,
    ) -> RecordStoreResult<Option<bool>> {
        let none = BTreeMap::new();
        let mut cells = self.budget.write(bucket);
        if cells.get(bucket).is_none() {
            if total.is_empty() {
                return Ok(Some(false));
            }
            let mut cell = BudgetCell::fresh(window);
            for (segment, by) in total {
                shift(&mut cell, segment, *by)?;
            }
            if segments(&cell, false)?.values().any(|count| *count < 0) {
                return Err(negative());
            }
            cell.last_touch = now;
            crate::governance::sharded::put(&mut cells, bucket, cell);
            return Ok(Some(true));
        }
        let Some(live) = cells.get_mut(bucket) else {
            return Ok(Some(false));
        };
        if live.correction.is_some() {
            return Err(RecordStoreError::fixed(
                "a usage correction outcome is unresolved on this cell",
            ));
        }
        if live.window_start > window {
            return Ok(None);
        }
        let mut cell = live.clone();
        if cell.window_start < window {
            cell.roll(window);
        }
        // A rolled cell holds nothing of this window yet; a remade cell holds none of `from`.
        let kept = match from {
            Some(from) if cell.window_start == live.window_start => holds(&cell, from)?,
            _ => false,
        };
        let from = match from {
            Some(from) if kept => from,
            _ => &none,
        };
        let change = difference(from, to)?;
        for (segment, by) in &change {
            shift(&mut cell, segment, *by)?;
        }
        if segments(&cell, false)?.values().any(|count| *count < 0) {
            return Err(negative());
        }
        let changed = !change.is_empty() || cell.window_start != live.window_start;
        *live = cell;
        Ok(Some(changed))
    }
}

#[cfg(test)]
#[path = "tests/hydrate_tests.rs"]
mod tests;
