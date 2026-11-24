// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 cold path, step C2: C1's `CorrectionCells` over the per-node correction rows
//! (`correction_rows`). Test-only until the SWITCH wires `POST /admin/adjust` to
//! `apply_correction_candidate` with these cells (C1 is test-only until then too).
//!
//! [`NodeCorrectionCells`] reads through THE ONE READER (`correction_rows::read_ledger_cell`) and
//! maps C1's deltas (the shared rows' shape: the plain row and the dated `era_bucket` row) to
//! this node's per-era correction cells at commit: a dated lane `tag<SEP>lane` is that era's row,
//! what the plain row moves beyond its dated eras is the undated era (`""`). The audit rows
//! (`adjust:usage+` / `adjust:usage-`) are [`NODE_ADJUSTMENT`] rows ([`AdjustmentCell`]; a
//! reserved bucket is not a usage cell, so they cannot share the correction family without
//! breaking its compaction: SW compacts only `[NODE_USAGE, NODE_CORRECTION]`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use busbar_contract::persistence::{
    Address, ExpectedValue, Mutation, NamespaceId, Predicate, PreparedCandidate,
};
use busbar_contract::records::correction::{self, UsageAddress};
use busbar_contract::records::{
    LaneTokens, MeteringRow, OpId, RecordStoreError, RecordStoreResult, UsageLedger,
};
use busbar_contract::COUNT_SCALE;

use crate::governance::{era_bucket, ERA_LANE_SEP};
use crate::off_path::governance::correction_candidate::{
    Commit, CorrectionCandidate, CorrectionCells,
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
#[path = "../../governance/tests/correction_rows_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../../governance/tests/correction_memory_tests.rs"]
mod memory_tests;
