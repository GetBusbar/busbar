// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 cold path, step C2 (live: only the hydrate facade and cold tick call
//! it). CORRECTIONS ARE THEIR OWN SIGNED ROW KIND (designer M10-CORRECTION-ROWS, option 1; CN4
//! hole 1). A node's line batch writes its own usage rows as blind Puts of absolute totals, so a
//! correction written into that same row is erased by the next batch built before it (or by the
//! identical re-drive of an in-doubt one). A correction therefore writes rows the batch NEVER
//! writes: [`NODE_CORRECTION`], the per-node usage key layout (`node_cells` grammar, `UsageCell`
//! parts) in a sibling family, one SIGNED row per (bucket, window, lane, counter, era, node). Only
//! the correcting node's own writer writes its node's rows, so the compaction death proof covers
//! them and `Compactor::compact_usage(&[NODE_USAGE, NODE_CORRECTION])` folds them. The writer of
//! correction rows for an operator correction is `correction_cells` (C1's candidate, test-only
//! until SW); the writer of a below-zero repair is [`repair_below_zero`].
//!
//! THE ONE READER ([`read_ledger_cell`], designer points 1, 4, 5): a bucket-window's totals are
//! the frozen shared base (`busbar.usage.v1` plain + dated rows) + every node's usage rows + every
//! node's correction rows, read as ONE observation: the correction partition's generation and the
//! base partition's generation are taken first (the base's so a base rewritten to equal bytes
//! cannot pass), then the base rows, the usage rows and the correction rows are read, and the read is
//! linearized by `CoreStore::guards_hold` on both generations and on every base and usage row it
//! summed; a correction committed in between makes the read retry, so it is seen whole or not at
//! all. [`LedgerCell::reading`] shapes it with hydrate's one shaping (`hydrate::with_node_sums`,
//! correction rows being one more addend of each cell), so every reader (admin views, budgets,
//! the hard-limit cold read) sees corrections in the same read as usage, and a total below zero
//! reads as zero with its deficit (ruling M10-REFUND-AFTER-CORRECTION point 2): no reader refuses.
//!
//! REPAIR ([`repair_below_zero`], point 3): every deficit gets ONE signed row in the correction
//! family on the detecting node, in a candidate predicated on every row its read summed, so two
//! detectors land one repair. The caller (the cold tick) reports BUSBAR-8037 once per repair (8033
//! is retired, never reused).

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Failure, Mutation, NamespaceId, Predicate,
    PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::records::{RecordStoreError, RecordStoreResult, UsageLedger};
use busbar_contract::Secret;

use crate::governance::batch::hydrate::{with_node_sums, DeficitAt, Deficits};
use crate::governance::{era_bucket, ERA_FEE_UNIT, ERA_LANE_SEP};
use crate::off_path::governance::persistence::ledger as shared;
use crate::off_path::governance::persistence::node_cells::{
    self, Counter, StoredRow, UsageCell, NODE_USAGE,
};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::CoreStore;
use crate::persistence::fences::scan_guard;
use crate::persistence::partition;

/// Per-node correction rows: the usage key layout in a sibling family (signed).
pub(crate) const NODE_CORRECTION: NamespaceId = NamespaceId(*b"busbar.nodecor1\0");

/// Re-drives of the identical repair candidate after an uncertain outcome.
const REDRIVES: usize = 3;
/// A whole request in micro-units (the dated fee lane stores the fee base this way).
const MICROS: i128 = 1_000_000;
/// A prefix no row key of this layout starts with: a scan of it observes only the generation.
const NO_ROW: [u8; 1] = [0xFF];

pub(crate) fn corrupt() -> RecordStoreError {
    RecordStoreError::fixed("corrupt or unsupported per-node correction row")
}
fn overflow() -> RecordStoreError {
    RecordStoreError::fixed("a ledger cell's summed count leaves the exact count range")
}
fn twice() -> RecordStoreError {
    RecordStoreError::fixed("a ledger read named one bucket twice")
}
pub(crate) fn changing() -> RecordStoreError {
    RecordStoreError::fixed("a ledger cell kept changing while it was read; retry")
}
pub(crate) fn failure(failure: Failure) -> RecordStoreError {
    RecordStoreError::from(format!("per-node correction store: {failure:?}"))
}
pub(crate) fn access(error: crate::persistence::facade::AccessError) -> RecordStoreError {
    RecordStoreError::from(format!("correction rows access: {error:?}"))
}

/// What a read observed at one address: its bytes, or absent. A candidate predicates it.
#[derive(Debug, Clone)]
pub(crate) struct Expect {
    pub(crate) address: Address,
    pub(crate) value: Option<Secret<Vec<u8>>>,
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
    pub(crate) fn predicate(&self) -> Predicate {
        Predicate {
            address: self.address.clone(),
            expected: self
                .value
                .clone()
                .map_or(ExpectedValue::Absent, ExpectedValue::Exact),
        }
    }
}

pub(crate) fn predicates(expects: &[Expect]) -> Vec<Predicate> {
    expects.iter().map(Expect::predicate).collect()
}

pub(crate) fn time_partition(family: NamespaceId, time: u64) -> NamespaceId {
    partition::namespace(family, &[&time.to_be_bytes()])
}

/// The generation of `namespace` now, as a guard: a later write to it fails the guard.
pub(crate) async fn generation(
    store: &CoreStore,
    namespace: NamespaceId,
) -> RecordStoreResult<Expect> {
    let observed = store
        .scan(namespace, NO_ROW.to_vec(), None)
        .await
        .map_err(failure)?;
    Ok(Expect::of(scan_guard(namespace, observed.generation)))
}

/// One point read of `addresses`, each as an expectation.
pub(crate) async fn read_points(
    store: &CoreStore,
    addresses: Vec<Address>,
) -> RecordStoreResult<Vec<Expect>> {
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

pub(crate) fn usage_of(expect: &Expect) -> RecordStoreResult<UsageLedger> {
    expect
        .value
        .as_ref()
        .map(shared::decode_usage_row)
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(crate) fn add(slot: &mut i128, by: i128) -> RecordStoreResult<()> {
    *slot = slot.checked_add(by).ok_or_else(overflow)?;
    Ok(())
}

/// One bucket-window as ONE observation of its three sources (see the module doc).
pub(crate) struct LedgerCell {
    /// The frozen shared plain row (`busbar.usage.v1`), scale 6.
    pub(crate) base_plain: UsageLedger,
    /// The frozen shared dated row (`era_bucket`), scale 6.
    pub(crate) base_dated: UsageLedger,
    /// Every node's usage row of the bucket-window.
    pub(crate) usage: Vec<StoredRow<UsageCell>>,
    /// Every node's correction row of the bucket-window.
    pub(crate) corrections: Vec<StoredRow<UsageCell>>,
    /// What the read observed: the correction and base partitions' generations, the base rows,
    /// every usage row summed. A candidate built from this read predicates all of it.
    pub(crate) expects: Vec<Expect>,
}

/// A bucket-window's totals as every reader sees them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reading {
    /// The aggregate row (every era summed), in the shape `Ledger::get_usage_pair` returns.
    pub(crate) plain: UsageLedger,
    /// The dated row (`era_bucket`), in the shape `Ledger::get_usage_pair` returns.
    pub(crate) dated: UsageLedger,
    /// Every total that read below zero (read as 0), with its deficit.
    pub(crate) deficits: Deficits,
}

/// Every row of one usage-layout `family` of each of `buckets` (distinct) at `window`, in
/// `buckets` order: ONE bucket-prefixed scan for one bucket, else ONE scan of the window's
/// partition split per bucket (a row of a bucket not asked for is not kept).
async fn bucket_rows(
    store: &CoreStore,
    family: NamespaceId,
    buckets: &[&str],
    window: u64,
) -> RecordStoreResult<Vec<Vec<StoredRow<UsageCell>>>> {
    if let [bucket] = buckets {
        return Ok(vec![
            node_cells::family_bucket_rows(store, family, bucket, window).await?,
        ]);
    }
    let mut by_bucket: BTreeMap<&str, Vec<StoredRow<UsageCell>>> = BTreeMap::new();
    for bucket in buckets {
        if by_bucket.insert(*bucket, Vec::new()).is_some() {
            return Err(twice());
        }
    }
    for row in node_cells::family_rows::<UsageCell>(store, family, window).await? {
        if let Some(rows) = by_bucket.get_mut(row.cell.bucket.as_str()) {
            rows.push(row);
        }
    }
    buckets
        .iter()
        .map(|bucket| by_bucket.remove(bucket).ok_or_else(twice))
        .collect()
}

/// THE ONE READER of a bucket-window (base + node usage rows + node correction rows), read as one
/// observation (see the module doc). Retried while the sources change under it.
pub(crate) async fn read_ledger_cell(
    store: &CoreStore,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<LedgerCell> {
    read_ledger_cells(store, &[bucket], window)
        .await?
        .pop()
        .ok_or_else(corrupt)
}

/// THE ONE READER of many distinct buckets of one window (the /metrics scrape), each cell exactly
/// as [`read_ledger_cell`] reads it alone: both generations are pinned once, the base rows are read
/// in point reads of at most `scan_items` addresses, each node-row family is one scan of the
/// window's partition (all buckets at once), and [`guards_hold_by_bucket`] proves the read
/// unchanged in guard reads of at most `scan_items` addresses (designer 1A CHANGE c-b: a store
/// bounds a point read by its scan limit). Each guard read carries both generations and whole
/// buckets, so every bucket is still ONE observation (its guard read's), exactly as alone; buckets
/// of different guard reads are not one observation together (the /metrics scrape, not money).
/// Retried while the sources change under it.
pub(crate) async fn read_ledger_cells(
    store: &CoreStore,
    buckets: &[&str],
    window: u64,
) -> RecordStoreResult<Vec<LedgerCell>> {
    if buckets.is_empty() {
        return Ok(Vec::new());
    }
    let mut addresses = Vec::with_capacity(buckets.len() * 2);
    for bucket in buckets {
        addresses.push(shared::usage_row_address(bucket, window)?);
        addresses.push(shared::usage_row_address(&era_bucket(bucket), window)?);
    }
    for _ in 0..=store.limits().conflict_retries {
        let corrections_seen = generation(store, time_partition(NODE_CORRECTION, window)).await?;
        // The base partition's generation (join3 designer 1A BINDING): a value re-check alone
        // passes a base rewritten to the same bytes while the node rows moved under it.
        let base_seen = generation(store, time_partition(shared::USAGE, window)).await?;
        let mut base = Vec::with_capacity(addresses.len());
        for chunk in addresses.chunks(store.limits().scan_items.max(1)) {
            base.extend(read_points(store, chunk.to_vec()).await?);
        }
        if base.len() != addresses.len() {
            return Err(corrupt());
        }
        let usage = bucket_rows(store, NODE_USAGE, buckets, window).await?;
        let corrections = bucket_rows(store, NODE_CORRECTION, buckets, window).await?;
        let mut cells = Vec::with_capacity(buckets.len());
        for ((pair, usage), corrections) in base.chunks(2).zip(usage).zip(corrections) {
            let [plain_seen, dated_seen] =
                <[Expect; 2]>::try_from(pair.to_vec()).map_err(|_| corrupt())?;
            let mut expects = vec![
                corrections_seen.clone(),
                base_seen.clone(),
                plain_seen.clone(),
                dated_seen.clone(),
            ];
            expects.extend(usage.iter().map(|row| Expect {
                address: row.address.clone(),
                value: Some(row.value.clone()),
            }));
            cells.push(LedgerCell {
                base_plain: usage_of(&plain_seen)?,
                base_dated: usage_of(&dated_seen)?,
                usage,
                corrections,
                expects,
            });
        }
        if cells.len() != buckets.len() {
            return Err(corrupt());
        }
        let generations = [corrections_seen.clone(), base_seen.clone()];
        if !guards_hold_by_bucket(store, &generations, &cells).await? {
            continue;
        }
        return Ok(cells);
    }
    Err(changing())
}

/// Whether every guard of `cells` still holds, in guard reads of at most `scan_items` addresses.
/// Every read carries both `generations` (pinned before any row was read) and the guards of whole
/// buckets only (its base rows and node rows, `expects[2..]`), so a held read proves both
/// partitions unchanged from the pin to it and its buckets' rows equal at it: its buckets are one
/// observation at that read. One bucket (whatever its size) is one read, the single-key read's
/// exact guard set and order, so [`read_ledger_cell`] reads exactly as it always has.
async fn guards_hold_by_bucket(
    store: &CoreStore,
    generations: &[Expect],
    cells: &[LedgerCell],
) -> RecordStoreResult<bool> {
    let bound = store.limits().scan_items.max(1);
    let mut guards = predicates(generations);
    for cell in cells {
        let own = predicates(cell.expects.get(2..).ok_or_else(corrupt)?);
        if guards.len() > generations.len() && guards.len() + own.len() > bound {
            if !store.guards_hold(&guards).await.map_err(failure)? {
                return Ok(false);
            }
            guards.truncate(generations.len());
        }
        guards.extend(own);
    }
    store.guards_hold(&guards).await.map_err(failure)
}

fn summed<'a>(
    rows: impl Iterator<Item = &'a StoredRow<UsageCell>>,
) -> RecordStoreResult<BTreeMap<UsageCell, i128>> {
    let mut sums: BTreeMap<UsageCell, i128> = BTreeMap::new();
    for row in rows {
        add(sums.entry(row.cell.clone()).or_default(), row.total)?;
    }
    Ok(sums)
}

impl LedgerCell {
    /// Every node's usage and correction rows, summed per cell (signed: one addend of each total).
    pub(crate) fn node_sums(&self) -> RecordStoreResult<BTreeMap<UsageCell, i128>> {
        summed(self.usage.iter().chain(&self.corrections))
    }

    /// `node`'s own usage and correction rows, summed per cell (its own committed counts: what a
    /// cold read takes out of the total to leave the others').
    pub(crate) fn own(&self, node: u64) -> RecordStoreResult<BTreeMap<UsageCell, i128>> {
        summed(
            self.usage
                .iter()
                .chain(&self.corrections)
                .filter(|row| row.node == node),
        )
    }

    /// Whether `node` holds any row of the bucket-window (usage or correction).
    pub(crate) fn holds_rows_of(&self, node: u64) -> bool {
        self.usage
            .iter()
            .chain(&self.corrections)
            .any(|row| row.node == node)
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
        let mut deficits = Deficits::new();
        let (plain, dated) = with_node_sums(
            &self.base_plain,
            &self.base_dated,
            &self.node_sums()?,
            &mut deficits,
        )?;
        Ok(Reading {
            plain,
            dated,
            deficits,
        })
    }
}

pub(crate) fn prepare(
    store: &CoreStore,
    predicates: Vec<Predicate>,
    mutations: Vec<Mutation>,
) -> RecordStoreResult<PreparedCandidate> {
    let id = store.next_id().map_err(access)?;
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

/// A definitive store answer to one correction-row candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Landed {
    Applied,
    /// A predicate failed: nothing was written.
    Conflict,
}

/// A definitive answer, `Ok(None)` for an outcome still unknown (the attempt stays retained).
pub(crate) fn decided(result: &SubmitResult) -> RecordStoreResult<Option<Landed>> {
    match result {
        SubmitResult::Decided(decision) => match decision.as_ref() {
            Decision::Applied(_) => Ok(Some(Landed::Applied)),
            Decision::ConditionConflict => Ok(Some(Landed::Conflict)),
            other => Err(RecordStoreError::from(format!(
                "correction rows commit refused: {other:?}"
            ))),
        },
        SubmitResult::NoEffect(Failure::StaleScan) => Ok(Some(Landed::Conflict)),
        SubmitResult::NoEffect(other) => Err(RecordStoreError::from(format!(
            "correction rows commit: {other:?}"
        ))),
        SubmitResult::Uncertain | SubmitResult::Reconcile | SubmitResult::Busy => Ok(None),
    }
}

/// The correction cells one repair credits for `deficits` (hydrate's deficits of one
/// bucket-window). Every deficit is ONE SEGMENT of the cell (hydrate's one clamp,
/// `hydrate::segment_totals`; join3 designer 1A BLOCKER 2), so each is credited to exactly that
/// segment's correction cell, by exactly its deficit: the segment then sums to zero, which is what
/// the clamp already read, so a repair never raises any total above what every reader reads. A
/// dated fee era's deficit is in micro-units (its dated lane's unit) and credits whole requests.
/// A metering deficit has no correction family and is not repaired here.
fn repair_cells(
    bucket: &str,
    window: u64,
    deficits: &Deficits,
) -> RecordStoreResult<BTreeMap<UsageCell, i128>> {
    let cell = |lane: &str, counter: Counter, era: &str| UsageCell {
        bucket: bucket.to_owned(),
        window,
        lane: lane.to_owned(),
        counter,
        era: era.to_owned(),
    };
    let mut cells: BTreeMap<UsageCell, i128> = BTreeMap::new();
    for (at, deficit) in deficits {
        let DeficitAt::Usage {
            dated,
            lane,
            counter,
        } = at
        else {
            continue;
        };
        let (row, by) = match (dated, counter) {
            (false, Counter::Requests | Counter::BillableRequests) if lane.is_empty() => {
                (cell("", counter.clone(), ""), *deficit)
            }
            (false, Counter::Unit(_)) => (cell(lane, counter.clone(), ""), *deficit),
            (true, Counter::Unit(unit)) => match lane.split_once(ERA_LANE_SEP) {
                Some((era, lane)) => (cell(lane, counter.clone(), era), *deficit),
                None if unit == ERA_FEE_UNIT && deficit % MICROS == 0 => {
                    (cell("", Counter::BillableRequests, lane), deficit / MICROS)
                }
                None => return Err(corrupt()),
            },
            _ => return Err(corrupt()),
        };
        add(cells.entry(row).or_default(), by)?;
    }
    cells.retain(|_, by| *by != 0);
    Ok(cells)
}

/// REPAIR (designer M10-REFUND-AFTER-CORRECTION point 3): every total of the bucket-window that
/// reads below zero gets ONE signed +deficit row in the correction family on `node` (reason:
/// below-zero repair), in a candidate predicated on every row its read summed and on the
/// correction partition's generation, so two nodes detecting at once land one repair: the loser
/// re-reads and finds nothing to repair. Returns the deficits THIS call repaired (empty when there
/// were none or another node repaired them first); the caller reports each once (BUSBAR-8037).
/// An uncertain outcome re-drives the identical candidate; still unknown is `Err`.
pub(crate) async fn repair_below_zero(
    store: &CoreStore,
    node: u64,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<Deficits> {
    for _ in 0..=store.limits().conflict_retries {
        let cell = read_ledger_cell(store, bucket, window).await?;
        let deficits = cell.reading()?.deficits;
        let credits = repair_cells(bucket, window, &deficits)?;
        if credits.is_empty() {
            return Ok(Deficits::new());
        }
        let own = cell.own_corrections(node);
        let mut mutations = Vec::new();
        // The receipt of each credited row: a row this node did not hold is expected ABSENT (a
        // row it held is expected at its read bytes, below), so the candidate lands only on the
        // state the deficits were read from.
        let mut receipts = Vec::new();
        for (row, by) in &credits {
            let mut total = own.get(row).copied().unwrap_or(0);
            add(&mut total, *by)?;
            let put = node_cells::family_put(NODE_CORRECTION, row, node, total)?;
            if !own.contains_key(row) {
                if let Mutation::Put { address, .. } = &put {
                    receipts.push(Expect {
                        address: address.clone(),
                        value: None,
                    });
                }
            }
            mutations.push(put);
        }
        mutations.push(node_cells::family_index_put(NODE_CORRECTION, window)?);
        let mut expects = cell.expects.clone();
        expects.extend(cell.corrections.iter().map(|row| Expect {
            address: row.address.clone(),
            value: Some(row.value.clone()),
        }));
        expects.extend(receipts);
        let candidate = prepare(store, predicates(&expects), mutations)?;
        let mut submission = store.submit(candidate).await.map_err(access)?;
        let mut sends = 0;
        loop {
            match decided(&submission.result)? {
                Some(Landed::Applied) => return Ok(deficits),
                Some(Landed::Conflict) => break,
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
#[cfg(not(busbar_loom_models))]
#[path = "tests/correction_rows_chunk_tests.rs"]
mod chunk_tests;
