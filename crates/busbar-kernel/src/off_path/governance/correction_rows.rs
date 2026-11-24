// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 cold path, step C2 (dark: test-only until the SWITCH wires the admin verb and the readers).
//!
//! CORRECTIONS ARE THEIR OWN SIGNED ROW KIND (designer M10-CORRECTION-ROWS, option 1; CN4 hole 1).
//! A node's line batch writes its own usage rows as blind Puts of absolute totals, so a correction
//! written into that same row is erased by the next batch built before it (or by the identical
//! re-drive of an in-doubt one). A correction therefore writes rows the batch NEVER writes:
//! - [`NODE_CORRECTION`]: the per-node usage key layout (`node_cells` grammar, `UsageCell` parts)
//!   in a sibling family, one SIGNED row per (bucket, window, lane, counter, era, node). Only the
//!   correcting node's own writer writes its node's rows, so the compaction death proof covers
//!   them and `Compactor::compact_usage(&[NODE_USAGE, NODE_CORRECTION])` folds them.
//! - [`NODE_ADJUSTMENT`]: the `adjust:usage+` / `adjust:usage-` audit rows of a correction, per
//!   node, in their own family ([`AdjustmentCell`]; a reserved bucket is not a usage cell, so these
//!   rows cannot share the correction family without breaking its compaction).
//!
//! THE ONE READER ([`read_ledger_cell`], designer points 1, 4, 5): a bucket-window's totals are
//! the frozen shared base (`busbar.usage.v1` plain + dated rows) + every node's usage rows + every
//! node's correction rows, read as ONE observation: the correction partition's generation is taken
//! first, then the base rows, the usage rows and the correction rows are read, and the read is
//! linearized by `CoreStore::guards_hold` on the generation and on every base and usage row it
//! summed; a correction committed in between makes the read retry, so it is seen whole or not at
//! all. [`LedgerCell::reading`] sums PER CELL, and a cell that sums below zero reads as zero with
//! its deficit beside it (designer M10-REFUND-AFTER-CORRECTION point 2): no reader refuses.
//!
//! A deficit is repaired once by [`repair_below_zero`] (point 3): one signed +d correction row on
//! the detecting node, in a candidate guarded by every row it summed, so two detectors land one
//! repair. Its caller (the cold tick, step J3) reports BUSBAR-8033 once per cell and window.
//!
//! [`NodeCorrectionCells`] is the store implementation of C1's `CorrectionCells` over these rows:
//! the correction candidate is unchanged; its deltas (in the shared rows' shape: the plain row and
//! the dated `era_bucket` row) are mapped to per-era correction cells at commit.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Failure, Mutation, NamespaceId, Predicate,
    PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::records::correction::{self, UsageAddress};
use busbar_contract::records::{
    LaneTokens, MeteringRow, OpId, RecordStoreError, RecordStoreResult, UsageLedger,
};
use busbar_contract::{Secret, COUNT_SCALE};

use crate::governance::{era_bucket, ERA_FEE_UNIT, ERA_LANE_SEP};
use crate::off_path::governance::correction_candidate::{
    Commit, CorrectionCandidate, CorrectionCells,
};
use crate::off_path::governance::persistence::ledger as shared;
use crate::off_path::governance::persistence::node_cells::{
    self, Counter, NodeCell, StoredRow, UsageCell, NODE_METERING, NODE_USAGE,
};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::{CoreStore, PendingId};
use crate::persistence::fences::scan_guard;
use crate::persistence::partition;

/// Per-node correction rows: the usage key layout in a sibling family (signed).
pub(crate) const NODE_CORRECTION: NamespaceId = NamespaceId(*b"busbar.nodecor1\0");
/// Per-node correction audit rows (`adjust:usage+` / `adjust:usage-`), signed.
pub(crate) const NODE_ADJUSTMENT: NamespaceId = NamespaceId(*b"busbar.nodeadj1\0");

/// Re-drives of the identical repair candidate after an uncertain outcome.
const REDRIVES: usize = 3;
/// A whole request in micro-units (the dated fee lane stores the fee base this way).
const MICROS: i128 = 1_000_000;
/// A prefix no row key of this layout starts with: a scan of it observes only the generation.
const NO_ROW: [u8; 1] = [0xFF];

fn corrupt() -> RecordStoreError {
    RecordStoreError::fixed("corrupt or unsupported per-node correction row")
}
fn overflow() -> RecordStoreError {
    RecordStoreError::fixed("a ledger cell's summed count leaves the exact count range")
}
fn changing() -> RecordStoreError {
    RecordStoreError::fixed("a ledger cell kept changing while it was read; retry")
}
fn failure(failure: Failure) -> RecordStoreError {
    RecordStoreError::from(format!("per-node correction store: {failure:?}"))
}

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
#[derive(Debug, Clone)]
pub(crate) struct Expect {
    address: Address,
    value: Option<Secret<Vec<u8>>>,
}
impl Expect {
    fn of(predicate: Predicate) -> Self {
        Self {
            address: predicate.address,
            value: match predicate.expected {
                ExpectedValue::Absent => None,
                ExpectedValue::Exact(value) => Some(value),
            },
        }
    }
    fn predicate(&self) -> Predicate {
        Predicate {
            address: self.address.clone(),
            expected: self
                .value
                .clone()
                .map_or(ExpectedValue::Absent, ExpectedValue::Exact),
        }
    }
    fn same(&self, other: &Self) -> bool {
        let seal = crate::seal::lend();
        match (&self.value, &other.value) {
            (None, None) => true,
            (Some(a), Some(b)) => a.expose(&seal) == b.expose(&seal),
            _ => false,
        }
    }
}

fn predicates(expects: &[Expect]) -> Vec<Predicate> {
    expects.iter().map(Expect::predicate).collect()
}

/// Every expectation once per address; `None` when two reads of one address disagree (a row
/// moved between them: the plan is not of one observation).
fn merged(expects: impl IntoIterator<Item = Expect>) -> Option<Vec<Expect>> {
    let mut by_address: BTreeMap<Address, Expect> = BTreeMap::new();
    for expect in expects {
        match by_address.get(&expect.address) {
            Some(seen) if !seen.same(&expect) => return None,
            Some(_) => {}
            None => {
                by_address.insert(expect.address.clone(), expect);
            }
        }
    }
    Some(by_address.into_values().collect())
}

fn time_partition(family: NamespaceId, time: u64) -> NamespaceId {
    partition::namespace(family, &[&time.to_be_bytes()])
}

/// The generation of `namespace` now, as a guard: a later write to it fails the guard.
async fn generation(store: &CoreStore, namespace: NamespaceId) -> RecordStoreResult<Expect> {
    let observed = store
        .scan(namespace, NO_ROW.to_vec(), None)
        .await
        .map_err(failure)?;
    Ok(Expect::of(scan_guard(namespace, observed.generation)))
}

/// One point read of `addresses`, each as an expectation.
async fn read_points(store: &CoreStore, addresses: Vec<Address>) -> RecordStoreResult<Vec<Expect>> {
    let request = Arc::new(Read {
        dataset: store.info().dataset,
        addresses,
        time: None,
    });
    let answer = store
        .backend()
        .read(request.clone())
        .await
        .map_err(failure)?;
    let ReadResult::Values { values, .. } = answer else {
        return Err(corrupt());
    };
    if values.len() != request.addresses.len() {
        return Err(corrupt());
    }
    Ok(request
        .addresses
        .iter()
        .cloned()
        .zip(values)
        .map(|(address, value)| Expect { address, value })
        .collect())
}

fn usage_of(expect: &Expect) -> RecordStoreResult<UsageLedger> {
    expect
        .value
        .as_ref()
        .map(shared::decode_usage_row)
        .transpose()
        .map(Option::unwrap_or_default)
}

fn add(slot: &mut i128, by: i128) -> RecordStoreResult<()> {
    *slot = slot.checked_add(by).ok_or_else(overflow)?;
    Ok(())
}

/// One bucket-window as ONE observation of its three sources (see the module doc).
pub(crate) struct LedgerCell {
    pub(crate) bucket: String,
    pub(crate) window: u64,
    /// The frozen shared plain row (`busbar.usage.v1`), scale 6.
    pub(crate) base_plain: UsageLedger,
    /// The frozen shared dated row (`era_bucket`), scale 6.
    pub(crate) base_dated: UsageLedger,
    /// Every node's usage row of the bucket-window.
    pub(crate) usage: Vec<StoredRow<UsageCell>>,
    /// Every node's correction row of the bucket-window.
    pub(crate) corrections: Vec<StoredRow<UsageCell>>,
    /// What the read observed: the correction partition's generation, the base rows, every usage
    /// row summed. A candidate built from this read predicates all of it.
    expects: Vec<Expect>,
}

/// A bucket-window's totals as every reader sees them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reading {
    /// The aggregate row (every era summed), in the shape `Ledger::get_usage_pair` returns.
    pub(crate) plain: UsageLedger,
    /// The dated row (`era_bucket`), in the shape `Ledger::get_usage_pair` returns.
    pub(crate) dated: UsageLedger,
    /// Per cell: base + node rows + correction rows, a cell below zero read as zero.
    pub(crate) totals: BTreeMap<UsageCell, i128>,
    /// Per cell that summed below zero: by how much (positive).
    pub(crate) deficits: BTreeMap<UsageCell, i128>,
}

/// THE ONE READER of a bucket-window (base + node usage rows + node correction rows), read as one
/// observation (see the module doc). Retried while the sources change under it.
pub(crate) async fn read_ledger_cell(
    store: &CoreStore,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<LedgerCell> {
    for _ in 0..=store.limits().conflict_retries {
        let corrections_seen = generation(store, time_partition(NODE_CORRECTION, window)).await?;
        let base = read_points(
            store,
            vec![
                shared::usage_row_address(bucket, window)?,
                shared::usage_row_address(&era_bucket(bucket), window)?,
            ],
        )
        .await?;
        let [plain_seen, dated_seen] = <[Expect; 2]>::try_from(base).map_err(|_| corrupt())?;
        let usage: Vec<_> = node_cells::family_rows::<UsageCell>(store, NODE_USAGE, window)
            .await?
            .into_iter()
            .filter(|row| row.cell.bucket == bucket)
            .collect();
        let corrections: Vec<_> =
            node_cells::family_rows::<UsageCell>(store, NODE_CORRECTION, window)
                .await?
                .into_iter()
                .filter(|row| row.cell.bucket == bucket)
                .collect();
        let mut expects = vec![corrections_seen, plain_seen.clone(), dated_seen.clone()];
        expects.extend(usage.iter().map(|row| Expect {
            address: row.address.clone(),
            value: Some(row.value.clone()),
        }));
        if !store
            .guards_hold(&predicates(&expects))
            .await
            .map_err(failure)?
        {
            continue;
        }
        return Ok(LedgerCell {
            bucket: bucket.to_owned(),
            window,
            base_plain: usage_of(&plain_seen)?,
            base_dated: usage_of(&dated_seen)?,
            usage,
            corrections,
            expects,
        });
    }
    Err(changing())
}

impl LedgerCell {
    /// The frozen base as per-era cells: a dated lane `tag<SEP>lane` is that era's units, the
    /// dated fee lane `tag` is that era's fee base, and what the plain row holds beyond its dated
    /// eras is the undated era (`""`), exactly the inverse of how readers shape node rows.
    fn base_cells(&self) -> RecordStoreResult<BTreeMap<UsageCell, i128>> {
        let cell = |lane: &str, counter: Counter, era: &str| UsageCell {
            bucket: self.bucket.clone(),
            window: self.window,
            lane: lane.to_owned(),
            counter,
            era: era.to_owned(),
        };
        let mut cells: BTreeMap<UsageCell, i128> = BTreeMap::new();
        let mut dated_units: BTreeMap<(String, String), i128> = BTreeMap::new();
        let mut dated_fees = 0i128;
        for row in &self.base_dated.lanes {
            if let Some((tag, lane)) = row.lane.split_once(ERA_LANE_SEP) {
                for (unit, micros) in &row.usage_units {
                    add(
                        cells
                            .entry(cell(lane, Counter::Unit(unit.clone()), tag))
                            .or_default(),
                        *micros,
                    )?;
                    add(
                        dated_units
                            .entry((lane.to_owned(), unit.clone()))
                            .or_default(),
                        *micros,
                    )?;
                }
                continue;
            }
            for (unit, micros) in &row.usage_units {
                if unit != ERA_FEE_UNIT || micros % MICROS != 0 {
                    return Err(corrupt());
                }
                let requests = micros / MICROS;
                add(
                    cells
                        .entry(cell("", Counter::BillableRequests, &row.lane))
                        .or_default(),
                    requests,
                )?;
                add(&mut dated_fees, requests)?;
            }
        }
        for row in &self.base_plain.lanes {
            for (unit, micros) in &row.usage_units {
                add(
                    dated_units
                        .entry((row.lane.clone(), unit.clone()))
                        .or_default(),
                    -*micros,
                )?;
            }
        }
        // `dated_units` now holds dated - plain per lane and unit: the undated era is its negation.
        for ((lane, unit), dated_minus_plain) in dated_units {
            add(
                cells
                    .entry(cell(&lane, Counter::Unit(unit), ""))
                    .or_default(),
                -dated_minus_plain,
            )?;
        }
        let billable = i128::from(self.base_plain.billable_requests);
        add(
            cells
                .entry(cell("", Counter::BillableRequests, ""))
                .or_default(),
            billable - dated_fees,
        )?;
        add(
            cells.entry(cell("", Counter::Requests, "")).or_default(),
            i128::from(self.base_plain.requests),
        )?;
        cells.retain(|_, count| *count != 0);
        Ok(cells)
    }

    /// This node's own correction rows, as read.
    pub(crate) fn own_corrections(&self, node: u64) -> BTreeMap<UsageCell, i128> {
        self.corrections
            .iter()
            .filter(|row| row.node == node)
            .map(|row| (row.cell.clone(), row.total))
            .collect()
    }

    /// The totals every reader sees (see [`Reading`]). A store holding only the frozen base reads
    /// back exactly its rows.
    pub(crate) fn reading(&self) -> RecordStoreResult<Reading> {
        let mut sums = self.base_cells()?;
        for row in self.usage.iter().chain(&self.corrections) {
            add(sums.entry(row.cell.clone()).or_default(), row.total)?;
        }
        let mut totals = BTreeMap::new();
        let mut deficits = BTreeMap::new();
        for (cell, sum) in sums {
            if sum < 0 {
                deficits.insert(cell, sum.checked_neg().ok_or_else(overflow)?);
            } else if sum > 0 {
                totals.insert(cell, sum);
            }
        }
        if self.usage.is_empty() && self.corrections.is_empty() {
            return Ok(Reading {
                plain: self.base_plain.clone(),
                dated: self.base_dated.clone(),
                totals,
                deficits,
            });
        }
        let (plain, dated) = self.shaped(&totals)?;
        Ok(Reading {
            plain,
            dated,
            totals,
            deficits,
        })
    }

    /// Per-era cell totals in the shared rows' shapes: the plain row gains every era, the dated
    /// row the dated ones under their stored lane names (hydrate's shape).
    fn shaped(
        &self,
        totals: &BTreeMap<UsageCell, i128>,
    ) -> RecordStoreResult<(UsageLedger, UsageLedger)> {
        let mut plain_lanes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
        let mut dated_lanes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
        let (mut requests, mut billable) = (0i128, 0i128);
        for (cell, total) in totals {
            match &cell.counter {
                Counter::Requests => add(&mut requests, *total)?,
                Counter::BillableRequests => {
                    add(&mut billable, *total)?;
                    if !cell.era.is_empty() {
                        let micros = total.checked_mul(MICROS).ok_or_else(overflow)?;
                        add(
                            dated_lanes
                                .entry(cell.era.clone())
                                .or_default()
                                .entry(ERA_FEE_UNIT.to_owned())
                                .or_default(),
                            micros,
                        )?;
                    }
                }
                Counter::Unit(unit) => {
                    add(
                        plain_lanes
                            .entry(cell.lane.clone())
                            .or_default()
                            .entry(unit.clone())
                            .or_default(),
                        *total,
                    )?;
                    if !cell.era.is_empty() {
                        let name = format!("{}{ERA_LANE_SEP}{}", cell.era, cell.lane);
                        add(
                            dated_lanes
                                .entry(name)
                                .or_default()
                                .entry(unit.clone())
                                .or_default(),
                            *total,
                        )?;
                    }
                }
            }
        }
        let lanes = |lanes: BTreeMap<String, BTreeMap<String, i128>>| -> Vec<LaneTokens> {
            lanes
                .into_iter()
                .map(|(lane, usage_units)| LaneTokens {
                    scale: COUNT_SCALE,
                    lane,
                    usage_units,
                })
                .collect()
        };
        let whole = |count: i128| u64::try_from(count).map_err(|_| overflow());
        Ok((
            UsageLedger {
                requests: whole(requests)?,
                billable_requests: whole(billable)?,
                lanes: lanes(plain_lanes),
            },
            UsageLedger {
                requests: self.base_dated.requests,
                billable_requests: self.base_dated.billable_requests,
                lanes: lanes(dated_lanes),
            },
        ))
    }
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

/// What one read of a correction holds: its expectations and this node's own rows it read.
#[derive(Debug, Clone, Default)]
pub(crate) struct RowsSeen {
    expects: Vec<Expect>,
    corrections: Vec<(UsageCell, i128)>,
    adjustments: Vec<(AdjustmentCell, i128)>,
    /// (dated row name, its bucket) for each dated row read.
    dated: Vec<(String, String)>,
}

/// C1's correction cells over the per-node correction rows of one node (see the module doc).
/// One instance per correction call: it remembers the dated names it has read and the retained
/// attempt of an uncertain send (re-driven identically, ruling 4).
pub(crate) struct NodeCorrectionCells {
    store: Arc<CoreStore>,
    node: u64,
    dated: Mutex<BTreeMap<String, String>>,
    retained: Mutex<BTreeMap<[u8; 16], PendingId>>,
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

impl NodeCorrectionCells {
    pub(crate) fn new(store: Arc<CoreStore>, node: u64) -> Self {
        Self {
            store,
            node,
            dated: Mutex::new(BTreeMap::new()),
            retained: Mutex::new(BTreeMap::new()),
        }
    }

    /// Map the candidate's deltas (shared rows' shape) to this node's per-era rows.
    fn row_deltas(
        candidate: &CorrectionCandidate<RowsSeen>,
        dated: &BTreeMap<String, String>,
    ) -> RecordStoreResult<RowDeltas> {
        let mut rows = RowDeltas::default();
        // (bucket, window, lane, unit) -> plain delta minus the dated deltas: the undated era.
        let mut undated: BTreeMap<(String, u64, String, String), i128> = BTreeMap::new();
        for delta in &candidate.deltas {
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
        let rows = Self::row_deltas(candidate, &dated)?;
        let receipt_at = shared::receipt_row_address(candidate.op)?;
        let mut predicates = vec![Predicate {
            address: receipt_at.clone(),
            expected: ExpectedValue::Absent,
        }];
        predicates.extend(expects.iter().map(Expect::predicate));
        let mut mutations = Vec::new();
        let mut windows = std::collections::BTreeSet::new();
        for (cell, delta) in &rows.corrections {
            let mut total = own_corrections.get(cell).copied().unwrap_or(0);
            add(&mut total, *delta)?;
            mutations.push(node_cells::family_put(
                NODE_CORRECTION,
                cell,
                self.node,
                total,
            )?);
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
        prepare(&self.store, predicates, mutations).map(Some)
    }

    fn seen_of(&self, cell: &LedgerCell, dated: Vec<(String, String)>) -> RowsSeen {
        RowsSeen {
            expects: cell.expects.clone(),
            corrections: cell.own_corrections(self.node).into_iter().collect(),
            adjustments: Vec::new(),
            dated,
        }
    }
}

fn prepare(
    store: &CoreStore,
    predicates: Vec<Predicate>,
    mutations: Vec<Mutation>,
) -> RecordStoreResult<PreparedCandidate> {
    let id = store
        .next_id()
        .map_err(|error| RecordStoreError::from(format!("correction rows access: {error:?}")))?;
    PreparedCandidate::new(Candidate {
        id,
        codec: CANDIDATE_VERSION,
        predicates,
        mutations,
        time: None,
        result: Secret::new(vec![0]),
    })
    .map_err(|_| corrupt())
}

/// A definitive answer, `Ok(None)` for an outcome still unknown (the attempt stays retained).
fn decided(result: &SubmitResult) -> RecordStoreResult<Option<Commit>> {
    match result {
        SubmitResult::Decided(decision) => match decision.as_ref() {
            Decision::Applied(_) => Ok(Some(Commit::Applied)),
            Decision::ConditionConflict => Ok(Some(Commit::Conflict)),
            other => Err(RecordStoreError::from(format!(
                "correction rows commit refused: {other:?}"
            ))),
        },
        SubmitResult::NoEffect(Failure::StaleScan) => Ok(Some(Commit::Conflict)),
        SubmitResult::NoEffect(other) => Err(RecordStoreError::from(format!(
            "correction rows commit: {other:?}"
        ))),
        SubmitResult::Uncertain | SubmitResult::Reconcile | SubmitResult::Busy => Ok(None),
    }
}

fn access(error: crate::persistence::facade::AccessError) -> RecordStoreError {
    RecordStoreError::from(format!("correction rows access: {error:?}"))
}

impl CorrectionCells for NodeCorrectionCells {
    type Guard = RowsSeen;

    async fn receipt(&self, op: OpId) -> RecordStoreResult<Option<[u8; 32]>> {
        let [seen] = <[Expect; 1]>::try_from(
            read_points(&self.store, vec![shared::receipt_row_address(op)?]).await?,
        )
        .map_err(|_| corrupt())?;
        seen.value.as_ref().map(shared::receipt_digest).transpose()
    }

    async fn key_live(&self, key_id: &str) -> RecordStoreResult<(bool, RowsSeen)> {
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

    async fn metering(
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

    async fn usage(&self, at: &UsageAddress) -> RecordStoreResult<(UsageLedger, RowsSeen)> {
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
        let dated_of = lock(&self.dated).get(bucket_id).cloned();
        if let Some(bucket) = dated_of {
            let cell = read_ledger_cell(&self.store, &bucket, *window_start).await?;
            let reading = cell.reading()?;
            let seen = self.seen_of(&cell, vec![(bucket_id.clone(), bucket)]);
            return Ok((reading.dated, seen));
        }
        let name = era_bucket(bucket_id);
        lock(&self.dated).insert(name.clone(), bucket_id.clone());
        let cell = read_ledger_cell(&self.store, bucket_id, *window_start).await?;
        let reading = cell.reading()?;
        let seen = self.seen_of(&cell, vec![(name, bucket_id.clone())]);
        Ok((reading.plain, seen))
    }

    async fn commit(&self, candidate: &CorrectionCandidate<RowsSeen>) -> RecordStoreResult<Commit> {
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
            Ok(Some(commit)) => {
                lock(&self.retained).remove(&candidate.op.0);
                Ok(commit)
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

/// One below-zero repair this call landed: `deficit` credited to `cell` on the repairing node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Repair {
    pub(crate) cell: UsageCell,
    pub(crate) deficit: i128,
}

/// REPAIR (designer M10-REFUND-AFTER-CORRECTION point 3): every cell of the bucket-window that
/// sums below zero gets ONE signed +deficit row in the correction family on `node`, in a candidate
/// guarded by every row the read summed (and the correction partition's generation), so two nodes
/// detecting at once land one repair: the loser re-reads and finds nothing to repair. Returns the
/// repairs THIS call landed; the caller reports each once (BUSBAR-8033, bucket and deficit) with
/// its audit line. An uncertain outcome re-drives the identical candidate; still unknown is `Err`.
pub(crate) async fn repair_below_zero(
    store: &CoreStore,
    node: u64,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<Vec<Repair>> {
    for _ in 0..=store.limits().conflict_retries {
        let cell = read_ledger_cell(store, bucket, window).await?;
        let deficits = cell.reading()?.deficits;
        if deficits.is_empty() {
            return Ok(Vec::new());
        }
        let own = cell.own_corrections(node);
        let mut mutations = Vec::new();
        let mut repairs = Vec::new();
        for (row, deficit) in deficits {
            let mut total = own.get(&row).copied().unwrap_or(0);
            add(&mut total, deficit)?;
            mutations.push(node_cells::family_put(NODE_CORRECTION, &row, node, total)?);
            repairs.push(Repair { cell: row, deficit });
        }
        mutations.push(node_cells::family_index_put(NODE_CORRECTION, window)?);
        let mut expects = cell.expects.clone();
        expects.extend(cell.corrections.iter().map(|row| Expect {
            address: row.address.clone(),
            value: Some(row.value.clone()),
        }));
        let prepared = prepare(store, predicates(&expects), mutations)?;
        let mut submission = store.submit(prepared).await.map_err(access)?;
        let mut sends = 0;
        loop {
            match decided(&submission.result)? {
                Some(Commit::Applied) => return Ok(repairs),
                Some(Commit::Conflict) => break,
                None if sends < REDRIVES => {
                    sends += 1;
                    submission = store.retry(submission.id).await.map_err(access)?;
                }
                None => {
                    return Err(RecordStoreError::fixed(
                        "below-zero repair outcome unknown; the attempt is retained",
                    ))
                }
            }
        }
    }
    Err(changing())
}

#[cfg(test)]
#[path = "../../governance/tests/correction_rows_tests.rs"]
mod tests;
