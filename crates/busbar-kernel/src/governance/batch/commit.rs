// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 MW: MONEY'S OWN PER-NODE CANDIDATE PER TICK, decoupled from audit (AUDIT-FEATURE 4d, owner
//! rule AUDIT-FINAL). Audit may be off; a slow audit destination never stalls billing: nothing
//! here reads, waits on or attaches to the audit journal candidate.
//!
//! ONE CANDIDATE PER TICK (per chunk). Each tick the node folds the money tails it holds (B1
//! [`fold`](super::super::fold)) into its OWN signed per-node rows (PN `node_cell_puts`, usage and
//! metering) plus ONE per-node money watermark row `W` (key = the node id; value = sequence +
//! digest of the batch). The only data predicate is `W`: `Exact(previous W)`, `Absent` for a fresh
//! node. A node only ever writes its own rows and its own `W`, so no other node can make the
//! candidate's predicate false (designer review: per-node rows, no cross-node predicate). The
//! store's WRITER FENCE (dataset root at the writer epoch and the writer's epoch row at its
//! execution epoch, `busbar_contract::persistence::control::fences`) is carried by the
//! candidate's `AttemptId` (`CoreStore::next_id`): a zombie or a taken-over writer is fenced by
//! the store, never by this module.
//!
//! EXACTLY ONCE (build plan review ruling 4, the retained-attempt rule):
//! - Applied: the batch's totals become this node's own totals and `W` advances, never before.
//! - Lost ack / uncertain: the IDENTICAL retained candidate is re-driven (`CoreStore::retry`, same
//!   attempt id and commit key). The store answers Applied as an equal-sequence replay, or the
//!   `W` predicate fails.
//! - A decided refusal (condition conflict): `W` is read. Equal to this batch's target: an earlier
//!   send applied and its reply was lost: applied. Anything else: refused (sticky) and paged.
//! - Applied nothing (`NoEffect`): a REBUILT candidate (same rows, a NEW attempt id) is sent only
//!   after `W` was read unchanged, and never in the same tick as the send that applied nothing.
//! - Fenced: sticky; nothing more is ever sent by this writer.
//!
//! CHUNKING. A tick larger than the store's one request bound (`CoreStore::request_bound()`, the
//! store's declared `max_commit_bytes`, lowered by M16's `within_commit_bound` exactly as the
//! journal sizes its commits: rows <= the lowered `scan_items`, row bytes <= the lowered
//! `scan_bytes`) is committed as consecutive candidates, each its own atomic batch advancing `W`
//! by one and folding from the totals the previous one committed.
//!
//! RESTART = A FRESH NODE. [`MoneyWriter::open`] refuses a node that already has a `W`: a new
//! process takes a new node id (`BootIdentity::take_node`) and never resends what an earlier
//! process may have committed. What the earlier process had not committed is lost (at most its
//! unflushed tails: the published contract).
//!
//! No selected money (decision (a)): a tail carrying a selected role or selected-fee evidence is
//! refused, never written.
//!
//! DARK: no production caller until the switch. The items are `pub` on the lib seam (as B1's fold,
//! B6's final flush and the public `node_cells`), so the dark code needs no `dead_code` escape.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use busbar_contract::digest::sha256;
use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, Mutation, NamespaceId, Predicate,
    PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::records::{MeteringPricingV1, RecordStoreError};
use busbar_contract::Secret;

use super::Pass;
use crate::governance::batch::{CellKey, FoldError, MeterDelta, MoneyBatch, MoneyTail, Segment};
use crate::governance::persistence::node_cells::{node_cell_puts, Counter, MeterCell, UsageCell};
use crate::governance::MeterIdentity;
use crate::persistence::commit::{NoEffectCause, SubmitResult};
use crate::persistence::facade::{AccessError, CoreStore, PendingId};
use crate::persistence::journal::runtime::within_commit_bound;
use crate::persistence::keys;

/// The per-node money watermark rows: one row per node id, written only by that node.
pub const MONEY_WATERMARK: NamespaceId = NamespaceId(*b"busbar.moneywm1\0");
const WATERMARK_TAG: u8 = b'W';
const WATERMARK_VERSION: u8 = 1;
/// version | node be8 | seq be8 | digest 32.
const WATERMARK_BYTES: usize = 1 + 8 + 8 + 32;

/// Encoded-size estimate of one row beyond its variable bytes: its mutation framing, its fixed key
/// parts and an 18-byte value (B3's reserve; it over-counts every row). The candidate's fixed part
/// (attempt head, fences, result) is M16's `COMMIT_FIXED_HEADROOM`, already taken off the bound.
pub const ROW_RESERVE: usize = 256;

/// One node's committed money watermark: how many batches it committed and the digest of the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watermark {
    pub seq: u64,
    pub digest: [u8; 32],
}

impl Watermark {
    /// The row value: version, the owning node, the sequence, the digest.
    pub fn encode(&self, node: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(WATERMARK_BYTES);
        bytes.push(WATERMARK_VERSION);
        bytes.extend_from_slice(&node.to_be_bytes());
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.extend_from_slice(&self.digest);
        bytes
    }

    /// `None` unless `bytes` is a canonical watermark of `node` with a sequence of at least 1.
    pub fn decode(node: u64, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != WATERMARK_BYTES || bytes.first() != Some(&WATERMARK_VERSION) {
            return None;
        }
        let owner = u64::from_be_bytes(bytes.get(1..9)?.try_into().ok()?);
        let seq = u64::from_be_bytes(bytes.get(9..17)?.try_into().ok()?);
        let digest: [u8; 32] = bytes.get(17..WATERMARK_BYTES)?.try_into().ok()?;
        (owner == node && seq != 0).then_some(Self { seq, digest })
    }
}

/// The address of `node`'s watermark row.
pub fn watermark_address(node: u64) -> Result<Address, MoneyCommitError> {
    let key = keys::framed(WATERMARK_TAG, &[&node.to_be_bytes()])
        .map_err(|_| MoneyCommitError::Corrupt)?;
    Ok(Address {
        namespace: MONEY_WATERMARK.0,
        key,
    })
}

/// One point read of `node`'s watermark row (`None` = absent).
pub async fn read_watermark(
    store: &CoreStore,
    node: u64,
) -> Result<Option<Watermark>, MoneyCommitError> {
    let address = watermark_address(node)?;
    let observed = store
        .backend()
        .read(Arc::new(Read {
            dataset: store.info().dataset,
            addresses: vec![address],
            time: None,
        }))
        .await
        .map_err(|failure| MoneyCommitError::Read(format!("{failure:?}")))?;
    let ReadResult::Values { mut values, .. } = observed else {
        return Err(MoneyCommitError::Read(
            "the watermark read answered no values".into(),
        ));
    };
    if values.len() != 1 {
        return Err(MoneyCommitError::Corrupt);
    }
    match values.pop().flatten() {
        None => Ok(None),
        Some(bytes) => Watermark::decode(node, bytes.expose(&crate::seal::lend()))
            .map(Some)
            .ok_or(MoneyCommitError::Corrupt),
    }
}

/// This node's own committed totals, per own row: the absolute (signed) values its rows hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnTotals {
    pub usage: BTreeMap<UsageCell, i128>,
    pub meters: BTreeMap<MeterCell, i128>,
}

impl OwnTotals {
    fn adopt(&mut self, written: &Self) {
        self.usage.extend(
            written
                .usage
                .iter()
                .map(|(cell, total)| (cell.clone(), *total)),
        );
        self.meters.extend(
            written
                .meters
                .iter()
                .map(|(cell, total)| (cell.clone(), *total)),
        );
    }
}

/// Why a writer could not open, or a batch could not be built. Nothing is written for either.
#[derive(Debug)]
pub enum MoneyCommitError {
    /// Per-node rows need a journal node id (never zero).
    NodeZero,
    /// The node already has a watermark: a restart must take a FRESH node id.
    NotFresh,
    /// The watermark row could not be read.
    Read(String),
    /// A watermark row or key that is not canonical.
    Corrupt,
    /// The fold of a tail left the exact range.
    Fold(FoldError),
    /// A row was refused (an invalid cell, or a total leaving the exact range).
    Rows(RecordStoreError),
    /// A tail carries selected money (a selected role or selected-fee evidence): decision (a).
    Selected,
    /// The row writer produced something other than a Put.
    NotPut,
    /// The node's watermark sequence is exhausted.
    Exhausted,
}

impl std::fmt::Display for MoneyCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NodeZero => f.write_str("per-node money rows need a node id (never zero)"),
            Self::NotFresh => f.write_str(
                "the node already has a money watermark: a restart takes a fresh node id",
            ),
            Self::Read(error) => write!(f, "the money watermark cannot be read: {error}"),
            Self::Corrupt => f.write_str("corrupt or unsupported money watermark row"),
            Self::Fold(error) => write!(f, "money fold refused: {error}"),
            Self::Rows(error) => write!(f, "money rows refused: {error}"),
            Self::Selected => f.write_str("a money tail carries selected money (refused)"),
            Self::NotPut => f.write_str("the per-node row writer produced a non-Put mutation"),
            Self::Exhausted => f.write_str("the node's money watermark sequence is exhausted"),
        }
    }
}

/// How one tick ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickEnd {
    /// Every tail the writer held is committed (also when it held none).
    Applied,
    /// The store fenced this writer: nothing more is ever sent (sticky).
    Fenced(String),
    /// Not decided applied (store down, refused before write, lost reply, busy): the batch in
    /// flight is retained and the next tick drives it first.
    Uncertain(String),
    /// A watermark that is not this node's own target, or an outcome the store cannot decide:
    /// refused and paged; nothing more is sent (sticky).
    Refused(String),
}

/// What one tick did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickOutcome {
    /// Batches (chunks) applied by this tick, each advancing `W` by one.
    pub chunks: u32,
    /// Tails those chunks committed.
    pub tails: usize,
    pub end: TickEnd,
    /// The committed watermark after the tick.
    pub watermark: Option<Watermark>,
}

impl TickOutcome {
    /// The B6 final-flush classification of this tick ([`Pass`]): applied / fenced / uncertain
    /// (a refused writer is unavailable: its batch never applies).
    pub fn pass(&self) -> Pass {
        match &self.end {
            TickEnd::Applied => Pass::Applied,
            TickEnd::Fenced(reason) => Pass::Fenced(reason.clone()),
            TickEnd::Uncertain(reason) | TickEnd::Refused(reason) => {
                Pass::Unavailable(reason.clone())
            }
        }
    }
}

/// Counters of one writer (tests and the flip's metrics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MoneyStats {
    /// Candidates handed to the store (first sends, re-drives and rebuilds).
    pub sends: u64,
    /// Decided refusals (condition conflicts and the like).
    pub conflicts: u64,
    /// Watermark reads (only after doubt or a refusal; never on the happy path).
    pub watermark_reads: u64,
}

/// What became of a batch's candidate.
#[derive(Clone, Copy, Debug)]
enum Sent {
    /// Never handed to the store under any attempt: send under a new attempt id.
    Never,
    /// Retained by the store facade (uncertain or busy): re-drive the identical attempt.
    Retained(PendingId),
    /// Its attempt is gone and applied nothing, or its outcome must be read: `W` is read first.
    Dropped,
}

/// One batch (chunk) pinned on the front `taken` tails: the identical rows every send carries.
struct Chunk {
    taken: usize,
    previous: Option<Watermark>,
    target: Watermark,
    watermark_at: Address,
    /// The node's own rows, then the `W` Put last.
    puts: Vec<(Address, Secret<Vec<u8>>)>,
    totals: OwnTotals,
    sent: Sent,
}

enum Prepare {
    Access(AccessError),
    Invalid(String),
}

impl Chunk {
    fn prepare(&self, store: &CoreStore, node: u64) -> Result<PreparedCandidate, Prepare> {
        let id = store.next_id().map_err(Prepare::Access)?;
        let expected = match &self.previous {
            None => ExpectedValue::Absent,
            Some(previous) => ExpectedValue::Exact(Secret::new(previous.encode(node))),
        };
        let mutations = self
            .puts
            .iter()
            .map(|(address, value)| Mutation::Put {
                address: address.clone(),
                value: value.clone(),
            })
            .collect();
        PreparedCandidate::new(Candidate {
            id,
            codec: CANDIDATE_VERSION,
            predicates: vec![Predicate {
                address: self.watermark_at.clone(),
                expected,
            }],
            mutations,
            time: None,
            result: Secret::new(Vec::new()),
        })
        .map_err(|invalid| Prepare::Invalid(format!("{invalid:?}")))
    }
}

/// What one drive of the batch in flight decided.
enum Step {
    Applied,
    Stop(TickEnd),
    Fence(String),
    Refuse(String),
}

/// MONEY'S OWN WRITER for one node: the tails it holds, its own totals and watermark, and the batch
/// in flight. One per node per process; the tick driver owns it (`&mut`).
pub struct MoneyWriter {
    store: Arc<CoreStore>,
    node: u64,
    own: OwnTotals,
    watermark: Option<Watermark>,
    queue: VecDeque<MoneyTail>,
    chunk: Option<Chunk>,
    stuck: Option<TickEnd>,
    stats: MoneyStats,
}

impl MoneyWriter {
    /// Open the writer of a FRESH node: refused for node zero and for a node that already has a
    /// watermark (a restart takes a new node id, the boot's `BootIdentity::take_node` id, and never
    /// resends). Batches are sized to `store`'s one request bound (`CoreStore::request_bound`).
    pub async fn open(store: Arc<CoreStore>, node: u64) -> Result<Self, MoneyCommitError> {
        if node == 0 {
            return Err(MoneyCommitError::NodeZero);
        }
        if read_watermark(&store, node).await?.is_some() && node == u64::MAX {
            return Err(MoneyCommitError::NotFresh);
        }
        Ok(Self {
            store,
            node,
            own: OwnTotals::default(),
            watermark: None,
            queue: VecDeque::new(),
            chunk: None,
            stuck: None,
            stats: MoneyStats::default(),
        })
    }

    pub fn node(&self) -> u64 {
        self.node
    }

    /// The committed watermark (`None` until the first batch applies).
    pub fn watermark(&self) -> Option<Watermark> {
        self.watermark
    }

    /// This node's own committed totals.
    pub fn own(&self) -> &OwnTotals {
        &self.own
    }

    /// Tails held and not yet committed (including those of the batch in flight).
    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    pub fn stats(&self) -> MoneyStats {
        self.stats
    }

    /// ONE TICK: take `tails` (finished units' money, by value), then commit everything held as
    /// consecutive batches until all applied or one is not decided applied. The batch in flight
    /// from an earlier tick is driven first, identical.
    pub async fn tick(&mut self, tails: impl IntoIterator<Item = MoneyTail>) -> TickOutcome {
        self.queue
            .extend(tails.into_iter().filter(|tail| !tail.is_empty()));
        // RED: the stub commits nothing (the green commit drives the batches).
        if self.stuck.is_none() {
            return TickOutcome {
                chunks: 0,
                tails: 0,
                end: TickEnd::Applied,
                watermark: self.watermark,
            };
        }
        let (mut chunks, mut taken) = (0u32, 0usize);
        let end = loop {
            if let Some(stuck) = &self.stuck {
                break stuck.clone();
            }
            if self.chunk.is_none() {
                if self.queue.is_empty() {
                    break TickEnd::Applied;
                }
                match self.next_chunk() {
                    Ok(chunk) => self.chunk = Some(chunk),
                    Err(error) => {
                        self.refuse(format!("the money batch cannot be built: {error}"));
                        continue;
                    }
                }
            }
            match self.drive().await {
                Step::Applied => {
                    taken = taken.saturating_add(self.adopt());
                    chunks = chunks.saturating_add(1);
                }
                Step::Stop(end) => break end,
                Step::Fence(reason) => self.stuck = Some(TickEnd::Fenced(reason)),
                Step::Refuse(reason) => self.refuse(reason),
            }
        };
        TickOutcome {
            chunks,
            tails: taken,
            end,
            watermark: self.watermark,
        }
    }

    fn refuse(&mut self, reason: String) {
        tracing::error!(
            node = self.node,
            reason = %reason,
            "the node's money batch is refused; nothing more is written (paged)"
        );
        self.stuck = Some(TickEnd::Refused(reason));
    }

    fn adopt(&mut self) -> usize {
        let Some(chunk) = self.chunk.take() else {
            return 0;
        };
        self.own.adopt(&chunk.totals);
        self.watermark = Some(chunk.target);
        self.queue.drain(..chunk.taken.min(self.queue.len()));
        chunk.taken
    }

    /// Drive the batch in flight once.
    async fn drive(&mut self) -> Step {
        let node = self.node;
        let store = Arc::clone(&self.store);
        let Some(chunk) = self.chunk.as_mut() else {
            return Step::Stop(TickEnd::Applied);
        };
        if matches!(chunk.sent, Sent::Dropped) {
            self.stats.watermark_reads = self.stats.watermark_reads.saturating_add(1);
            match read_watermark(&store, node).await {
                Err(error) => return Step::Stop(TickEnd::Uncertain(error.to_string())),
                Ok(seen) if seen == Some(chunk.target) => return Step::Applied,
                Ok(seen) if seen == chunk.previous => chunk.sent = Sent::Never,
                Ok(seen) => {
                    return Step::Refuse(format!(
                        "the money watermark reads {seen:?}, neither this batch's previous nor \
                         its target"
                    ))
                }
            }
        }
        let was = chunk.sent;
        let result = match was {
            Sent::Retained(id) => store.retry(id).await.map(|submission| (submission, None)),
            Sent::Never => match chunk.prepare(&store, node) {
                Ok(prepared) => store.submit_traced(prepared).await,
                Err(Prepare::Access(error)) => Err(error),
                Err(Prepare::Invalid(reason)) => {
                    return Step::Refuse(format!("the money candidate is invalid: {reason}"))
                }
            },
            Sent::Dropped => return Step::Stop(TickEnd::Uncertain("unreachable".into())),
        };
        self.stats.sends = self.stats.sends.saturating_add(1);
        let (submission, cause) = match result {
            Ok(answered) => answered,
            Err(AccessError::Authority) => {
                return Step::Fence("the store no longer admits this writer".into())
            }
            Err(error) => {
                if !matches!(was, Sent::Retained(_)) || error == AccessError::UnknownOperation {
                    chunk.sent = Sent::Dropped;
                }
                return Step::Stop(TickEnd::Uncertain(format!(
                    "the money batch was not admitted: {error:?}"
                )));
            }
        };
        match submission.result {
            SubmitResult::Decided(decision) => match &*decision {
                Decision::Applied(_) => Step::Applied,
                Decision::Fenced => Step::Fence("the store fenced this writer".into()),
                other => {
                    self.stats.conflicts = self.stats.conflicts.saturating_add(1);
                    chunk.sent = Sent::Dropped;
                    self.stats.watermark_reads = self.stats.watermark_reads.saturating_add(1);
                    match read_watermark(&store, node).await {
                        Ok(seen) if seen == Some(chunk.target) => Step::Applied,
                        Ok(seen) => Step::Refuse(format!(
                            "the money batch was refused ({other:?}) and the watermark reads \
                             {seen:?}, not this batch's target"
                        )),
                        Err(error) => Step::Stop(TickEnd::Uncertain(error.to_string())),
                    }
                }
            },
            SubmitResult::NoEffect(failure) => {
                if cause == Some(NoEffectCause::Fenced) {
                    Step::Fence("the store fenced this writer".into())
                } else {
                    chunk.sent = Sent::Dropped;
                    Step::Stop(TickEnd::Uncertain(format!(
                        "the store applied nothing: {failure:?}"
                    )))
                }
            }
            SubmitResult::Uncertain | SubmitResult::Busy => {
                chunk.sent = Sent::Retained(submission.id);
                Step::Stop(TickEnd::Uncertain(
                    "the money batch's outcome is not known yet; it is re-driven".into(),
                ))
            }
            SubmitResult::Reconcile => {
                Step::Refuse("the store left the money batch for reconciliation".into())
            }
        }
    }

    /// The next batch: the longest front run of held tails whose estimated candidate stays within
    /// the bound and whose fold stays exact. The first tail is always taken (a single tail over the
    /// bound is sent and refused by the store, as a single oversized line is today).
    fn next_chunk(&self) -> Result<Chunk, MoneyCommitError> {
        // M16: the store's one bound, lowered exactly as the journal lowers it (fixed headroom and
        // per-record headroom off), so no money candidate is larger than a line group may be.
        let limits = within_commit_bound(self.store.limits(), self.store.request_bound());
        let (bound, max_rows) = (limits.scan_bytes, limits.scan_items);
        let watermark_at = watermark_address(self.node)?;
        let watermark_row = ROW_RESERVE
            .saturating_add(watermark_at.key.len())
            .saturating_add(WATERMARK_BYTES);
        // The W predicate and the W Put (one row).
        let mut size = watermark_row.saturating_mul(2);
        let mut rows = 1usize;
        let mut batch = MoneyBatch::default();
        let mut cells: BTreeSet<CellKey> = BTreeSet::new();
        let mut meters: BTreeSet<(MeterIdentity, Option<String>)> = BTreeSet::new();
        let mut times: BTreeSet<(bool, u64)> = BTreeSet::new();
        let mut taken = 0usize;
        for tail in &self.queue {
            if selected(tail) {
                if taken == 0 {
                    return Err(MoneyCommitError::Selected);
                }
                break;
            }
            let mut own = MoneyBatch::default();
            if let Err(error) = own.add_tail(tail) {
                if taken == 0 {
                    return Err(MoneyCommitError::Fold(error));
                }
                break;
            }
            let (mut next, mut next_rows) = (size, rows);
            let mut new_cells = Vec::new();
            let mut new_meters = Vec::new();
            let mut new_times = BTreeSet::new();
            for (key, _) in own.cells() {
                if !cells.contains(key) {
                    next = next.saturating_add(cell_bytes(key));
                    next_rows = next_rows.saturating_add(1);
                    new_cells.push(key.clone());
                }
                if !times.contains(&(false, key.window)) && new_times.insert((false, key.window)) {
                    next = next.saturating_add(ROW_RESERVE);
                    next_rows = next_rows.saturating_add(1);
                }
            }
            for (identity, delta) in own.meters() {
                for unit in meter_row_names(delta) {
                    let row = (identity.clone(), unit);
                    if !meters.contains(&row) {
                        // A request name writes two rows (requests, billable requests).
                        let count = if row.1.is_none() { 2 } else { 1 };
                        next = next.saturating_add(count * meter_bytes(identity, row.1.as_ref()));
                        next_rows = next_rows.saturating_add(count);
                        new_meters.push(row);
                    }
                }
                let day = identity.common.1;
                if !times.contains(&(true, day)) && new_times.insert((true, day)) {
                    next = next.saturating_add(ROW_RESERVE);
                    next_rows = next_rows.saturating_add(1);
                }
            }
            if taken > 0 && (next > bound || next_rows > max_rows) {
                break;
            }
            if let Err(error) = batch.merge(&own) {
                if taken == 0 {
                    return Err(MoneyCommitError::Fold(error));
                }
                break;
            }
            cells.extend(new_cells);
            meters.extend(new_meters);
            times.extend(new_times);
            (size, rows, taken) = (next, next_rows, taken + 1);
        }
        let (mut puts, totals) = own_rows(self.node, &batch, &self.own)?;
        let seq = match self.watermark {
            None => 1,
            Some(previous) => previous
                .seq
                .checked_add(1)
                .ok_or(MoneyCommitError::Exhausted)?,
        };
        let target = Watermark {
            seq,
            digest: batch_digest(self.node, self.watermark.as_ref(), seq, &puts),
        };
        puts.push((watermark_at.clone(), Secret::new(target.encode(self.node))));
        Ok(Chunk {
            taken,
            previous: self.watermark,
            target,
            watermark_at,
            puts,
            totals,
            sent: Sent::Never,
        })
    }
}

/// Whether a tail carries selected money (decision (a): refused, never written).
fn selected(tail: &MoneyTail) -> bool {
    tail.meters().any(|(identity, delta)| {
        identity.role.is_some()
            || delta
                .pricing
                .as_ref()
                .is_some_and(MeteringPricingV1::has_fee_evidence)
    })
}

/// The digest a watermark carries: the node, the sequence, the previous digest and every row the
/// batch writes, in order. Deterministic: the same batch over the same totals gives the same digest.
fn batch_digest(
    node: u64,
    previous: Option<&Watermark>,
    seq: u64,
    puts: &[(Address, Secret<Vec<u8>>)],
) -> [u8; 32] {
    let seal = crate::seal::lend();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MONEY_WATERMARK.0);
    bytes.extend_from_slice(&node.to_be_bytes());
    bytes.extend_from_slice(&seq.to_be_bytes());
    bytes.extend_from_slice(previous.map_or(&[0u8; 32], |watermark| &watermark.digest));
    for (address, value) in puts {
        bytes.extend_from_slice(&address.namespace);
        push_part(&mut bytes, &address.key);
        push_part(&mut bytes, value.expose(&seal));
    }
    sha256(&bytes)
}

fn push_part(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
    out.extend_from_slice(part);
}

/// The per-node usage cell of a folded cell key (PN's adapter, as B3's `usage_cell`).
pub fn usage_cell(key: &CellKey) -> UsageCell {
    let (lane, counter, era) = match &key.segment {
        Segment::Requests => (String::new(), Counter::Requests, String::new()),
        Segment::Fee { era } => (
            String::new(),
            Counter::BillableRequests,
            era.clone().unwrap_or_default(),
        ),
        Segment::Unit { lane, unit, era } => (
            lane.clone(),
            Counter::Unit(unit.clone()),
            era.clone().unwrap_or_default(),
        ),
    };
    UsageCell {
        bucket: key.bucket.clone(),
        window: key.window,
        lane,
        counter,
        era,
    }
}

fn meter_cell(identity: &MeterIdentity, counter: Counter) -> MeterCell {
    let (key_id, day, lane, provider, priced_from_ms, group, version) = &identity.common;
    MeterCell {
        day: *day,
        key_id: key_id.clone(),
        lane: lane.clone(),
        provider: provider.clone(),
        priced_from_ms: *priced_from_ms,
        key_group_at_use: group.clone(),
        pricing_version: version.clone(),
        // No selected role (decision (a)): selected tails are refused before this.
        role: String::new(),
        counter,
    }
}

/// One folded metering row as per-node counter rows (B3's `meter_rows` without selected roles).
fn meter_rows(identity: &MeterIdentity, delta: &MeterDelta, out: &mut Vec<(MeterCell, i128)>) {
    if delta.requests != 0 {
        let requests = i128::from(delta.requests);
        out.push((meter_cell(identity, Counter::Requests), requests));
        out.push((meter_cell(identity, Counter::BillableRequests), requests));
    }
    for (unit, count) in &delta.usage_units {
        if !count.is_zero() {
            out.push((
                meter_cell(identity, Counter::Unit(unit.clone())),
                count.micros(),
            ));
        }
    }
}

/// PURE: this node's own usage and metering row Puts for a folded batch over its committed
/// totals, and the totals they write. No predicate.
fn own_rows(
    node: u64,
    batch: &MoneyBatch,
    own: &OwnTotals,
) -> Result<(Vec<(Address, Secret<Vec<u8>>)>, OwnTotals), MoneyCommitError> {
    let usage: Vec<(UsageCell, i128)> = batch
        .cells()
        .map(|(key, net)| (usage_cell(key), net))
        .collect();
    let mut meters = Vec::new();
    for (identity, delta) in batch.meters() {
        meter_rows(identity, delta, &mut meters);
    }
    let usage = node_cell_puts(
        node,
        usage.iter().map(|(cell, delta)| (cell, *delta)),
        &own.usage,
    )
    .map_err(MoneyCommitError::Rows)?;
    let meters = node_cell_puts(
        node,
        meters.iter().map(|(cell, delta)| (cell, *delta)),
        &own.meters,
    )
    .map_err(MoneyCommitError::Rows)?;
    let mut puts = Vec::with_capacity(usage.mutations.len() + meters.mutations.len() + 1);
    for mutation in usage.mutations.into_iter().chain(meters.mutations) {
        let Mutation::Put { address, value } = mutation else {
            return Err(MoneyCommitError::NotPut);
        };
        puts.push((address, value));
    }
    Ok((
        puts,
        OwnTotals {
            usage: usage.totals,
            meters: meters.totals,
        },
    ))
}

fn cell_bytes(key: &CellKey) -> usize {
    let texts = match &key.segment {
        Segment::Requests => 0,
        Segment::Fee { era } => era.as_ref().map_or(0, String::len),
        Segment::Unit { lane, unit, era } => lane
            .len()
            .saturating_add(unit.len())
            .saturating_add(era.as_ref().map_or(0, String::len)),
    };
    ROW_RESERVE
        .saturating_add(key.bucket.len())
        .saturating_add(texts)
}

fn meter_bytes(identity: &MeterIdentity, unit: Option<&String>) -> usize {
    let (key_id, _, lane, provider, _, group, version) = &identity.common;
    ROW_RESERVE
        .saturating_add(key_id.len())
        .saturating_add(lane.len())
        .saturating_add(provider.len())
        .saturating_add(group.len())
        .saturating_add(version.len())
        .saturating_add(unit.map_or(0, String::len))
}

/// The rows a metering identity's delta may write: `None` for its two request rows, each unit.
fn meter_row_names(delta: &MeterDelta) -> impl Iterator<Item = Option<String>> + '_ {
    (delta.requests != 0)
        .then_some(None)
        .into_iter()
        .chain(delta.usage_units.keys().map(|unit| Some(unit.clone())))
}

#[cfg(test)]
#[path = "tests/commit_tests.rs"]
mod tests;
