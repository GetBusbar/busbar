// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 MW: MONEY'S OWN PER-NODE CANDIDATE PER TICK, decoupled from audit (AUDIT-FEATURE 4d, owner
//! rule AUDIT-FINAL, CORRECT-NOW-MONEY section 4). Audit may be off; a slow audit destination
//! never stalls billing: nothing here reads, waits on or attaches to the audit journal candidate.
//!
//! ONE CANDIDATE PER TICK (per chunk). Each tick the node folds the money tails it holds (B1
//! [`fold`](super::super::fold)) into its OWN signed per-node rows (PN `node_cell_puts`, usage and
//! metering) plus ONE per-node money watermark row `W` (key = the node id; value = sequence +
//! digest of the batch). Beside them ride the node's RIDERS ([`Rider`]): caller-id receipt rows
//! (RUN-ONCE run bindings and receipts, IX-D, `Absent`), each with its own predicates and Puts.
//! The money predicate is `W`: `Exact(previous W)`. A node only ever writes its own rows and its
//! own `W`, so no other node can make that predicate false (designer review: per-node rows, no
//! cross-node predicate). The store's WRITER FENCE (dataset root at the
//! writer epoch and the writer's epoch row at its execution epoch,
//! `busbar_contract::persistence::control::fences`) is carried by the candidate's `AttemptId`
//! (`CoreStore::next_id`): a zombie or a taken-over writer is fenced by the store.
//!
//! THE FRESH-NODE TAKE. [`MoneyWriter::open`] commits the node's `W` at sequence 0 under `Absent`
//! (with a digest unique to this open). A second open of the same node id conflicts and is refused
//! ([`MoneyCommitError::NotFresh`]): a double-started node id can never interleave two writers.
//! A restart takes a new node id (the boot's `BootIdentity::take_node` id) and never resends.
//!
//! EXACTLY ONCE (build plan review ruling 4, the retained-attempt rule):
//! - Applied: the batch's totals become this node's own totals and `W` advances, never before;
//!   every tail and rider of THAT batch is reported committed ([`TickOutcome::committed`]).
//! - Lost ack / uncertain / busy: the IDENTICAL retained candidate is re-driven
//!   (`CoreStore::retry`, same attempt id and commit key).
//! - A decided refusal (condition conflict): `W` is read. Equal to this batch's target: applied.
//!   Unchanged with riders aboard: the riders' rows are read; each rider whose predicate no
//!   longer holds leaves the batch ([`RiderEnd::Conflicted`], with what was read, for its owner's
//!   judgement) and the batch is rebuilt without it. Unchanged and nothing explains it (no rider,
//!   or every rider's predicate holds): nothing applied, so the batch is sent ONCE more on the
//!   next tick; the same answer again is a store consistency fault, refused (sticky, terminal).
//!   `W` reading anything else: refused (sticky, terminal).
//! - Terminal (fenced or refused): this writer never writes again and a restart takes a NEW node
//!   id, so nothing it holds is ever resent: every held tail, and the money of every held rider
//!   (its owner is never told), is coded ONCE (BUSBAR-8036, with its unit or rider, cells and
//!   deltas, and `in_doubt` when its batch was handed to the store and may have applied) so the
//!   bill can be corrected, and counted ([`MoneyStats::unbilled`]). They are KEPT until the
//!   process ends, never reported refused (FREEZE ITEM M1): their outbox places, the stalled
//!   latch, the in-memory cells' unsaved counts and the run book's boarded entries stay with
//!   them; what each keeps, and why, is stated at `MoneyWriter::end`.
//! - Applied nothing (`NoEffect`): a REBUILT candidate (a NEW attempt id) is sent only after `W`
//!   was read unchanged, and never in the same tick as the send that applied nothing.
//! - Fenced: sticky; nothing more is ever sent by this writer.
//! - A tick cancelled mid-send leaves its batch to be settled by a `W` read first.
//!
//! CHUNKING AND LIVENESS. A batch is estimated under the store's one request bound
//! (`CoreStore::request_bound()`, lowered by M16's `within_commit_bound` exactly as the journal
//! sizes its commits) and, when the store declares a bound, checked against the REAL encoding
//! before it is sent ([`crate::persistence::commit_size::encodes_within`]). A batch over it is
//! HALVED, as is a batch of several items the same batch refused twice (a store accepting less
//! than it declares answers a plain refusal). `Overloaded` (the host is busy) and `Stale` are NOT
//! refusals of the batch: the same batch is sent again, as it is.
//!
//! ONLY A SIZE ANSWER PROVES ONE ITEM TOO LARGE (designer 1A-switch FREEZE BLOCKER 6). One item is
//! too large only when it is POSITIVELY identified: alone, its real encoding is over the store's
//! DECLARED commit bound (`CoreStore::request_bound`, the bound `RuntimeJournal::commit_limits`
//! is decided from). The store contract has no explicit size answer at this base, so nothing else
//! proves it: an `Overloaded` answer, a plain refusal (however often) or a store that is down
//! never refuses an item alone; the one item is re-sent as it is, and the money latch is what
//! protects the node while it waits. One tail that can never commit (it alone encodes over the
//! declared bound, its fold or the node's total leaves the exact range, or it carries selected
//! money) is refused ALONE ([`Refusal`], counted, reported in [`TickOutcome::refused`] so its unit
//! retires, CODED BUSBAR-8036 once with its unit, cells, deltas and pricing version); the writer
//! keeps moving. ONE REFUSAL, ONE CODE: the writer codes TAILS only; a rider refused alone is
//! handed to its owner ([`RiderEnd::Refused`]), which codes it once (a run rider: IX-D
//! `RunBook::rode`, BUSBAR-8035). A rider a TERMINAL writer holds is never handed (no rider end
//! leaves it), so its owner never codes it: the writer codes its money once at the end instead.
//!
//! RIDERS NEVER POISON THE NODE (designer 1A MW CHANGE 1): one address per candidate (a rider
//! naming an address the open candidate carries waits for the next chunk), and a candidate the
//! store calls invalid ejects the offending rider alone ([`Refusal::Invalid`]), never the writer:
//! only the rider whose WHOLE contribution is invalid alone (its own money's node rows and its own
//! rows beside `W`, as the batch builds them) is refused; `Allocation` (the validator's scratch)
//! refuses nobody and is built and sent again; a cause that never clears (`Version`, `Identity`,
//! `Empty`, `TimeInterval`) or one rider valid alone in an invalid candidate of its own is a
//! writer fault (terminal, paged).
//!
//! STALL AND BOUND ([`MoneyLatch`], CORRECT-NOW-MONEY 4 point 5, designer SWF review point 2):
//! money's OWN latch on `W`: no committed money batch for [`stall_limit`] = max(2 s, 3 x interval)
//! refuses requests that would create a money tail (BUSBAR-2060 once per stall), and the next
//! committed batch clears it. The outbox is BOUNDED: past the bound a request is refused, counted.
//!
//! No selected money (decision (a)): a tail carrying a selected role or selected-fee evidence is
//! refused alone, never written.
//!
//! LIVE since the switch: root boot opens the MoneyWriter (boot.rs) and the money flusher commits
//! through it. The items stay `pub` on the lib seam (as B1's fold, B6's final flush and the public
//! `node_cells`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::persistence::{
    Address, Candidate, Decision, ExpectedValue, InvalidCandidate, Mutation, NamespaceId,
    Predicate, PreparedCandidate, Read, ReadResult, CANDIDATE_VERSION,
};
use busbar_contract::records::{MeteringPricingV1, RecordStoreError};
use busbar_contract::Secret;
use tokio::time::Instant;

use super::FlushPass;
use crate::governance::batch::{CellKey, FoldError, MeterDelta, MoneyBatch, MoneyTail, Segment};
use crate::governance::persistence::node_cells::{node_cell_puts, Counter, MeterCell, UsageCell};
use crate::governance::MeterIdentity;
use crate::hashing::{SecretDigest, Sha256};
use crate::persistence::commit::{NoEffectCause, SubmitResult};
use crate::persistence::commit_size::encodes_within;
use crate::persistence::facade::{AccessError, CoreStore, PendingId};
use crate::persistence::journal::runtime::within_commit_bound;
use crate::persistence::keys;

/// The per-node money watermark rows: one row per node id, written only by that node.
pub const MONEY_WATERMARK: NamespaceId = NamespaceId(*b"busbar.moneywm1\0");
const WATERMARK_TAG: u8 = b'W';
const WATERMARK_VERSION: u8 = 1;
/// version | node be8 | seq be8 | digest 32.
const WATERMARK_BYTES: usize = 1 + 8 + 8 + 32;
/// Sends of the fresh-node take before `open` gives up (each undecided answer is re-driven).
const TAKE_ATTEMPTS: usize = 8;
/// Consecutive plain refusals of one identical batch of SEVERAL items after which it is halved (a
/// store that accepts less than it declares answers a size refusal as a plain refusal). Halving
/// refuses nothing; a plain refusal never proves one item too large (FREEZE BLOCKER 6).
const REFUSALS_BEFORE_HALVING: u32 = 2;
/// Decided refusals of one batch that nothing explains (W and every rider's predicate read
/// unchanged) before the writer refuses (terminal, paged): the first is sent once more.
const UNEXPLAINED_BEFORE_REFUSING: u32 = 2;

/// Encoded-size estimate of one row beyond its variable bytes: its mutation framing, its fixed key
/// parts and an 18-byte value (B3's reserve; it over-counts every row). The candidate's fixed part
/// (attempt head, fences, result) is M16's `COMMIT_FIXED_HEADROOM`, already taken off the bound.
pub const ROW_RESERVE: usize = 256;

/// One node's committed money watermark: how many batches it committed and the digest of the last.
/// Sequence 0 is the fresh-node take ([`MoneyWriter::open`]).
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

    /// `None` unless `bytes` is a canonical watermark of `node`.
    pub fn decode(node: u64, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != WATERMARK_BYTES || bytes.first() != Some(&WATERMARK_VERSION) {
            return None;
        }
        let owner = u64::from_be_bytes(bytes.get(1..9)?.try_into().ok()?);
        let seq = u64::from_be_bytes(bytes.get(9..17)?.try_into().ok()?);
        let digest: [u8; 32] = bytes.get(17..WATERMARK_BYTES)?.try_into().ok()?;
        (owner == node).then_some(Self { seq, digest })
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

/// One consistent point read of `addresses` (`None` = absent), in order.
pub async fn read_rows(
    store: &CoreStore,
    addresses: Vec<Address>,
) -> Result<Vec<Option<Vec<u8>>>, MoneyCommitError> {
    let wanted = addresses.len();
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "batch writer only (the writer's watermark and rider reads, one point read per tick): one value per asked address and one owned error text"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "batch writer only (the writer's watermark and rider reads, one point read per tick): one value per asked address and one owned error text"
        )
    )]
    let observed = store
        .backend()
        .read(Arc::new(Read {
            dataset: store.info().dataset,
            addresses,
            time: None,
        }))
        .await
        .map_err(|failure| MoneyCommitError::Read(format!("{failure:?}")))?;
    let ReadResult::Values { values, .. } = observed else {
        return Err(MoneyCommitError::Read("the read answered no values".into()));
    };
    if values.len() != wanted {
        return Err(MoneyCommitError::Corrupt);
    }
    let seal = crate::seal::lend();
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "batch writer only (the writer's watermark and rider reads, one point read per tick): one value per asked address and one owned error text"
        )
    )]
    Ok(values
        .into_iter()
        .map(|value| value.map(|bytes| bytes.into_exposed(&seal)))
        .collect())
}

/// One point read of `node`'s watermark row (`None` = absent).
pub async fn read_watermark(
    store: &CoreStore,
    node: u64,
) -> Result<Option<Watermark>, MoneyCommitError> {
    let mut rows = read_rows(store, vec![watermark_address(node)?]).await?;
    match rows.pop().flatten() {
        None => Ok(None),
        Some(bytes) => Watermark::decode(node, &bytes)
            .map(Some)
            .ok_or(MoneyCommitError::Corrupt),
    }
}

/// The money stall limit, THE ONE FUNCTION: max(2 s, 3 x the flush interval).
pub fn stall_limit(interval: Duration) -> Duration {
    interval.saturating_mul(3).max(Duration::from_secs(2))
}

/// MONEY'S OWN STALL LATCH AND OUTBOX BOUND, shared by the request path and the node's money
/// writer and tick timer. THE REQUEST PATH TOUCHES NO LOCK AND NO SHARED COUNTER (designer 1A
/// point 7, MW REVIEW 15:07 "shared counter"): the gate's check ([`Self::observe`] then
/// [`Self::admit`]) is loads of words the flusher writes; the outbox count is summed by the
/// flusher, and the bound is a flag it sets ([`Self::publish_outbox`]).
///
/// THE LATCH IS COMPUTED BY THE GATE FROM ATOMICS (designer 1A point 2a/2b, MW REVIEW "gate
/// latch"): money is unsaved since the OLDEST unsaved stamp (a tail waiting in the outbox
/// ([`Self::unsaved`], stamped by the first tail after the outbox was taken) or tails the writer
/// holds ([`Self::writer_holds`])); the clock runs from the later of that stamp and the LAST
/// COMMITTED BATCH, and past `stall_limit` the latch stalls. Nothing needs to run for it to trip: a
/// hung or dead flusher leaves the stamp standing and the next request's own check trips it.
#[derive(Debug)]
pub struct MoneyLatch {
    bound: usize,
    /// The latch's clock origin: every stamp below is milliseconds since it, plus one (0 = none).
    epoch: Instant,
    /// Tails the flusher last counted (outbox + writer), published by the flusher.
    held: AtomicUsize,
    /// The outbox bound is reached (set by the flusher from its own count).
    full: AtomicBool,
    stalled: AtomicBool,
    reported: AtomicBool,
    refused: AtomicU64,
    /// The last committed money batch (ms since `epoch`, plus one).
    last_commit: AtomicU64,
    /// The oldest tail waiting in the outbox since the flusher last took it (0 = none).
    outbox_since: AtomicU64,
    /// The oldest tail the writer holds uncommitted (0 = none).
    writer_since: AtomicU64,
    /// THE LIMIT IN FORCE since the last committed batch, in ms: the largest stall limit any check
    /// derived since then (designer full read 23:15, area 2 CHANGE). A reload that SHORTENS the
    /// interval does not shorten it: money unsaved under the old interval waits for a tick on the
    /// old interval, so the shorter limit would false-trip the latch for one round trip. It
    /// applies from the next committed batch ([`Self::committed`] resets this to it). Written only
    /// when a check derives a LONGER limit (a reload): one load per check otherwise.
    limit_ms: AtomicU64,
}

fn min_stamp(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (a, b) => a.min(b),
    }
}

impl MoneyLatch {
    /// THE NODE'S LATCH, whose last committed batch is `now`, holding at most `bound` tails in the
    /// outbox. Its stall limit follows the one effective flush interval of the published
    /// configuration (`config::limits::flush_interval`, set at each config apply), read at each
    /// check with one load; no flusher has to run for a reload to reach it (15:33 point 9). There
    /// is no second copy of the interval.
    pub fn new(bound: usize, now: Instant) -> Arc<Self> {
        Arc::new(Self {
            bound,
            epoch: now,
            held: AtomicUsize::new(0),
            full: AtomicBool::new(false),
            stalled: AtomicBool::new(false),
            reported: AtomicBool::new(false),
            refused: AtomicU64::new(0),
            last_commit: AtomicU64::new(1),
            outbox_since: AtomicU64::new(0),
            writer_since: AtomicU64::new(0),
            limit_ms: AtomicU64::new(0),
        })
        .seeded()
    }

    /// The limit in force starts as the one derived at the latch's birth.
    fn seeded(self: Arc<Self>) -> Arc<Self> {
        let _ = self.limit();
        self
    }

    fn stamp(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.epoch).as_millis())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1)
    }

    /// The stall limit the published flush interval gives now, in ms.
    fn derived_ms(&self) -> u64 {
        let limit = stall_limit(crate::config::limits::flush_interval());
        u64::try_from(limit.as_millis()).unwrap_or(u64::MAX)
    }

    /// The stall limit IN FORCE: the one the interval gives now, or a longer one derived since the
    /// last committed batch (a reload that shortened the interval waits for the next commit).
    pub fn limit(&self) -> Duration {
        let derived = self.derived_ms();
        let held = self.limit_ms.load(Ordering::Acquire);
        if derived > held {
            self.limit_ms.fetch_max(derived, Ordering::AcqRel);
            return Duration::from_millis(derived);
        }
        Duration::from_millis(held)
    }

    /// REQUEST PATH: may a request that would create a money tail be admitted? Refused, counted,
    /// while stalled or while the flusher's last count reached the bound. Loads only (the refusal
    /// counter is written only when refusing).
    pub fn admit(&self) -> bool {
        if self.stalled.load(Ordering::Acquire) || self.full.load(Ordering::Acquire) {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// A tail was handed to the outbox at `now` (request path). Writes only when no stamp stands
    /// (the first tail since the flusher took the outbox): one load otherwise.
    pub fn unsaved(&self, now: Instant) {
        if self.outbox_since.load(Ordering::Acquire) == 0 {
            let _ = self.outbox_since.compare_exchange(
                0,
                self.stamp(now),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    /// A tail was handed to the outbox (request path), READING NO CLOCK: its unsaved age runs from
    /// the last committed batch (the later of the two stamps a stall is measured from). Writes
    /// only when no stamp stands (the first tail since the flusher took the outbox): one load
    /// otherwise.
    pub fn unsaved_since_last_commit(&self) {
        if self.outbox_since.load(Ordering::Acquire) == 0 {
            let _ = self.outbox_since.compare_exchange(
                0,
                self.last_commit.load(Ordering::Acquire),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    /// THE FLUSHER, right before it takes the outbox: the outbox stamp moves to the writer (tails
    /// handed after this re-stamp the outbox). `now` stamps the writer when the outbox had none.
    pub fn writer_holds(&self, now: Instant) {
        // The writer's stamp is set FIRST, the outbox's cleared after (15:33 point 3): a gate
        // between the two sees a stamp, never none. Only the stamp moved is cleared; one a tail
        // set since stays.
        let moved = self.outbox_since.load(Ordering::Acquire);
        let stamp = if moved == 0 { self.stamp(now) } else { moved };
        let _ = self
            .writer_since
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                Some(min_stamp(held, stamp))
            });
        if moved != 0 {
            let _ =
                self.outbox_since
                    .compare_exchange(moved, 0, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    /// THE WRITER: it holds no tail and no rider uncommitted.
    fn writer_empty(&self) {
        self.writer_since.store(0, Ordering::Release);
    }

    /// THE WRITER: it holds tails (stamped `now` unless an older stamp stands).
    fn writer_since_at(&self, now: Instant) {
        if self.writer_since.load(Ordering::Acquire) == 0 {
            let _ = self.writer_since.compare_exchange(
                0,
                self.stamp(now),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }

    /// THE FLUSHER: its own count of tails in the outbox and in the writer; the bound is the flag
    /// this sets (designer 1A point 7: the count is summed by the flusher, never on the request
    /// path, so no request reads "full" from a count taken before its own tail was counted).
    pub fn publish_outbox(&self, held: usize) {
        self.held.store(held, Ordering::Release);
        self.full.store(held >= self.bound, Ordering::Release);
    }

    /// Return `n` outbox places (tails committed, refused, or never handed): the writer's view of
    /// its own count between the flusher's publications.
    pub fn release(&self, n: usize) {
        let _ = self
            .held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                Some(held.saturating_sub(n))
            });
        self.full.store(
            self.held.load(Ordering::Acquire) >= self.bound,
            Ordering::Release,
        );
    }

    /// A money batch committed: the stall clears, the clock restarts from `now`, and the limit the
    /// interval gives now is the one in force (a shortened interval applies from here).
    pub fn committed(&self, now: Instant) {
        self.last_commit
            .fetch_max(self.stamp(now), Ordering::AcqRel);
        self.limit_ms.store(self.derived_ms(), Ordering::Release);
        if self.stalled.swap(false, Ordering::AcqRel) {
            self.reported.store(false, Ordering::Relaxed);
            tracing::info!("money batches commit again; money-bearing requests are admitted");
        }
    }

    /// THE CHECK, from atomics only (the gate on every billable open, and the flusher's timer):
    /// money unsaved since the oldest stamp, and no batch committed since the later of that stamp
    /// and the last commit for longer than the limit, stalls the latch (BUSBAR-2060, once per
    /// stall). Answers whether stalled.
    pub fn observe(&self, now: Instant) -> bool {
        // Stalled: a load, no write (15:33 point 2); only the edge below swaps, and only a
        // committed batch clears it.
        if self.stalled.load(Ordering::Acquire) {
            return true;
        }
        let since = min_stamp(
            self.outbox_since.load(Ordering::Acquire),
            self.writer_since.load(Ordering::Acquire),
        );
        if since != 0 {
            let from = since.max(self.last_commit.load(Ordering::Acquire));
            let limit = self.limit();
            let limit_ms = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX);
            if self.stamp(now).saturating_sub(from) > limit_ms
                && !self.stalled.swap(true, Ordering::AcqRel)
                && !self.reported.swap(true, Ordering::AcqRel)
            {
                crate::diag_error!(
                    crate::diagnostics::DURABILITY_STALLED,
                    limit_ms,
                    "no money batch has committed for longer than the stall limit while money is \
                     unsaved; requests that would create a money tail are refused"
                );
            }
        }
        self.stalled.load(Ordering::Acquire)
    }

    pub fn stalled(&self) -> bool {
        self.stalled.load(Ordering::Acquire)
    }

    /// Outbox places held, as the flusher (and the writer since) last counted them.
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }

    /// Requests refused (stalled or past the bound).
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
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

/// The caller's handle of one finished unit's tail: reported back when ITS batch committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TailId(pub u64);

/// The caller's handle of one rider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RiderId(pub u64);

/// What a rider's predicate requires of its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expect {
    Absent,
    Exact(Vec<u8>),
}

impl Expect {
    fn holds(&self, seen: Option<&[u8]>) -> bool {
        match (self, seen) {
            (Self::Absent, None) => true,
            (Self::Exact(bytes), Some(seen)) => bytes.as_slice() == seen,
            _ => false,
        }
    }
}

/// What a rider is (for counters and its owner's dispatch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiderKind {
    /// A caller-id receipt row: a RUN-ONCE run binding or run receipt (IX-D `RunEntry::row`),
    /// written `Absent`; its run tail's money rides in [`Rider::money`].
    Receipt,
}

/// ONE RIDER of the money candidate: rows that must commit in the same batch as the node's money,
/// with their own predicates. Its money (a run tail) folds with the node's tails.
#[derive(Clone, Debug)]
pub struct Rider {
    pub id: RiderId,
    pub kind: RiderKind,
    pub predicates: Vec<(Address, Expect)>,
    pub puts: Vec<(Address, Secret<Vec<u8>>)>,
    pub money: Option<MoneyTail>,
}

/// Why one tail or rider was refused alone. Its unit retires; nothing of it is written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Its fold, or the node's total with it, leaves the exact range.
    Overflow(String),
    /// It carries selected money (decision (a)).
    Selected,
    /// Alone, its real encoding is over the store's DECLARED commit bound (the one positive size
    /// answer; an `Overloaded` answer or a plain refusal never proves it).
    TooLarge,
    /// Its whole contribution is not a valid commit alone (a repeated predicate, or a write
    /// overlapping another of its own or a node row its own money writes). Riders only; the node
    /// is never refused for a rider.
    Invalid(String),
}

/// How one rider ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RiderEnd {
    /// Its batch committed.
    Committed(RiderId),
    /// One of its predicates no longer holds: it left the batch unwritten. `seen` is what each of
    /// its predicate addresses read (in order), for its owner's judgement (IX-D `RunBook::judge`:
    /// same row = already applied, other = refused; C2X: rebuild from a fresh read).
    Conflicted {
        id: RiderId,
        seen: Vec<Option<Vec<u8>>>,
    },
    /// Refused alone, never written.
    Refused { id: RiderId, refusal: Refusal },
}

/// Why a writer could not open, or a batch could not be built.
#[derive(Debug)]
pub enum MoneyCommitError {
    /// Per-node rows need a journal node id (never zero).
    NodeZero,
    /// The node id is already taken (a double start, or a restart that reused its id).
    NotFresh,
    /// The store fenced the opening writer.
    Fenced,
    /// The fresh-node take was not decided.
    Take(String),
    /// A row could not be read.
    Read(String),
    /// A watermark row or key that is not canonical.
    Corrupt,
    /// The fold of the batch left the exact range.
    Fold(Box<FoldError>),
    /// A row was refused (an invalid cell, or a total leaving the exact range).
    Rows(RecordStoreError),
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
                "the node id is already taken: a double start or a reused id (a restart takes a \
                 fresh node id)",
            ),
            Self::Fenced => f.write_str("the store fenced the writer opening the node"),
            Self::Take(why) => write!(f, "the fresh-node take was not decided: {why}"),
            Self::Read(error) => write!(f, "money rows cannot be read: {error}"),
            Self::Corrupt => f.write_str("corrupt or unsupported money watermark row"),
            Self::Fold(error) => write!(f, "money fold refused: {error}"),
            Self::Rows(error) => write!(f, "money rows refused: {error}"),
            Self::NotPut => f.write_str("the per-node row writer produced a non-Put mutation"),
            Self::Exhausted => f.write_str("the node's money watermark sequence is exhausted"),
        }
    }
}

/// How one tick ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TickEnd {
    /// Every tail and rider the writer held is committed or refused alone.
    Applied,
    /// The store fenced this writer: nothing more is ever sent (sticky, terminal).
    Fenced(String),
    /// Not decided applied (store down, refused before write, lost reply, busy): the batch in
    /// flight is retained and the next tick drives it first.
    Uncertain(String),
    /// A watermark that is not this node's own, or an outcome the store cannot decide: refused and
    /// paged; nothing more is sent (sticky, terminal).
    Refused(String),
}

/// What one tick did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickOutcome {
    /// Batches (chunks) applied by this tick, each advancing `W` by one.
    pub chunks: u32,
    /// The tails whose batch committed in this tick (empty tails: at once), in order.
    pub committed: Vec<TailId>,
    /// The tails refused alone in this tick (their units retire; nothing written). Never the
    /// tails a TERMINAL writer holds: those are kept until the process ends, coded once
    /// (BUSBAR-8036), and reported in no outcome (FREEZE ITEM M1, `MoneyWriter::end`).
    pub refused: Vec<(TailId, Refusal)>,
    /// The riders decided in this tick.
    pub riders: Vec<RiderEnd>,
    pub end: TickEnd,
    /// The committed watermark after the tick.
    pub watermark: Watermark,
}

impl TickOutcome {
    /// The B6 final-flush classification of this tick ([`FlushPass`]): applied; fenced or refused are
    /// TERMINAL (`FlushPass::Fenced`: nothing of the batch will ever apply from this process);
    /// uncertain is `FlushPass::Unavailable` (driven again).
    pub fn pass(&self) -> FlushPass {
        match &self.end {
            TickEnd::Applied => FlushPass::Applied,
            TickEnd::Fenced(reason) => FlushPass::Fenced(reason.clone()),
            TickEnd::Refused(reason) =>
            {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "once per final-flush pass of a refused tick (B6, shutdown): one owned terminal reason"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "once per final-flush pass of a refused tick (B6, shutdown): one owned terminal reason"
                    )
                )]
                FlushPass::Fenced(format!("refused (terminal, paged): {reason}"))
            }
            TickEnd::Uncertain(reason) => FlushPass::Unavailable(reason.clone()),
        }
    }

    /// Whether this writer will never commit again (fenced or refused).
    pub fn terminal(&self) -> bool {
        matches!(self.end, TickEnd::Fenced(_) | TickEnd::Refused(_))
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
    /// Batches halved for size.
    pub halvings: u64,
    /// Tails refused alone.
    pub refused_tails: u64,
    /// Riders refused alone or conflicted out of a batch.
    pub refused_riders: u64,
    /// Money a TERMINAL writer held at its end, coded once each (BUSBAR-8036): its held tails and
    /// its held riders that carry money (FREEZE ITEM M1). Kept, never reported refused.
    pub unbilled: u64,
}

/// What became of a batch's candidate.
#[derive(Clone, Copy, Debug)]
enum Sent {
    /// Never handed to the store: send under a new attempt id.
    Never,
    /// Retained by the store facade (uncertain or busy): re-drive the identical attempt.
    Retained(PendingId),
    /// Its attempt is gone, applied nothing, or its send was cancelled: `W` is read first.
    Dropped,
}

/// One batch pinned on the front `tails.len()` held tails and its riders: the identical rows every
/// send carries.
struct Chunk {
    tails: Vec<TailId>,
    riders: Vec<Rider>,
    previous: Watermark,
    target: Watermark,
    /// `W` first, then every rider's predicates.
    predicates: Vec<(Address, Expect)>,
    /// The node's own rows and the riders' rows, then the `W` Put last.
    puts: Vec<(Address, Secret<Vec<u8>>)>,
    totals: OwnTotals,
    sent: Sent,
    /// Plain refusals of this identical batch in a row.
    refusals: u32,
    /// Decided refusals of this batch that nothing explained (W and every rider predicate read
    /// unchanged).
    unexplained: u32,
    /// Halve once `W` is read unchanged (a batch of several items, refused plainly twice, applied
    /// nothing). Never set for one item: a plain refusal is not a size answer.
    halve: bool,
    /// This batch was HANDED to the store at least once (any send but a refusal before sending):
    /// an attempt of it may still apply, so a terminal end codes it `in_doubt`.
    handed: bool,
}

enum Prepare {
    Access(AccessError),
    Invalid(InvalidCandidate),
}

// TEST SEAM (tests only): fail the next `n` prepares of this thread as the validator does, by
// default for `InvalidCandidate::Allocation` (its scratch could not be reserved: no item's fault),
// or for a chosen cause; and deny the next attempt id a rider's check alone asks for.
#[cfg(test)]
thread_local! {
    static INVALID_NEXT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INVALID_CAUSE: std::cell::Cell<InvalidCandidate> =
        const { std::cell::Cell::new(InvalidCandidate::Allocation) };
    static ALONE_DENIED: std::cell::Cell<Option<AccessError>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn invalid_next(n: usize) {
    invalid_next_as(n, InvalidCandidate::Allocation);
}

#[cfg(test)]
fn invalid_next_as(n: usize, cause: InvalidCandidate) {
    INVALID_NEXT.with(|left| left.set(n));
    INVALID_CAUSE.with(|chosen| chosen.set(cause));
}

/// The cause the test seam fails this prepare for (never outside tests).
#[cfg(test)]
fn injected_invalid() -> Option<InvalidCandidate> {
    INVALID_NEXT
        .with(|left| left.replace(left.get().saturating_sub(1)) > 0)
        .then(|| INVALID_CAUSE.with(std::cell::Cell::get))
}

#[cfg(not(test))]
fn injected_invalid() -> Option<InvalidCandidate> {
    None
}

/// The next rider check alone is denied its attempt id with `error` (tests only).
#[cfg(test)]
fn alone_denied(error: AccessError) {
    ALONE_DENIED.with(|denied| denied.set(Some(error)));
}

#[cfg(test)]
fn injected_alone_denial() -> Option<AccessError> {
    ALONE_DENIED.with(std::cell::Cell::take)
}

#[cfg(not(test))]
fn injected_alone_denial() -> Option<AccessError> {
    None
}

impl Chunk {
    fn prepare(&self, store: &CoreStore) -> Result<PreparedCandidate, Prepare> {
        let id = store.next_id().map_err(Prepare::Access)?;
        if let Some(cause) = injected_invalid() {
            return Err(Prepare::Invalid(cause));
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): the predicates and Puts of one chunk, sized under CoreStore::request_bound"
            )
        )]
        let predicates = self
            .predicates
            .iter()
            .map(|(address, expect)| Predicate {
                address: address.clone(),
                expected: match expect {
                    Expect::Absent => ExpectedValue::Absent,
                    Expect::Exact(bytes) => ExpectedValue::Exact(Secret::new(bytes.clone())),
                },
            })
            .collect();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): the predicates and Puts of one chunk, sized under CoreStore::request_bound"
            )
        )]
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
            predicates,
            mutations,
            time: None,
            result: Secret::new(Vec::new()),
        })
        .map_err(Prepare::Invalid)
    }
}

/// What one drive of the batch in flight decided.
enum Step {
    Applied,
    Stop(TickEnd),
    Fence(String),
    Refuse(String),
    /// Too large: halve (or refuse the one item, when `proven` by its real encoding over the
    /// declared bound: the only size answer).
    Shrink {
        proven: bool,
    },
    /// These riders' predicates no longer hold (index, what their addresses read).
    Eject(Vec<(usize, Vec<Option<Vec<u8>>>)>),
    /// The candidate is not a valid commit: isolate and eject the offending rider (never the
    /// node, designer 1A MW CHANGE 1); with no rider proven at fault it is the writer's own
    /// (`Self::invalid`).
    Invalid(InvalidCandidate),
}

/// MONEY'S OWN WRITER for one node: the tails and riders it holds, its own totals and watermark,
/// and the batch in flight. One per node per process; the tick driver owns it (`&mut`).
pub struct MoneyWriter {
    store: Arc<CoreStore>,
    node: u64,
    latch: Arc<MoneyLatch>,
    own: OwnTotals,
    watermark: Watermark,
    queue: VecDeque<(TailId, MoneyTail)>,
    riders: VecDeque<Rider>,
    /// Riders whose id and kind disagree (IX-D 5b), refused alone at the next tick.
    misfiled: Vec<Rider>,
    chunk: Option<Chunk>,
    stuck: Option<TickEnd>,
    /// Held tails already coded at this writer's terminal end (the front `named` of `queue`;
    /// a terminal writer never drains it).
    named: usize,
    /// Held riders already coded at this writer's terminal end (the front `named_riders` of
    /// `riders`; a terminal writer only ever appends to it).
    named_riders: usize,
    /// The batch in flight's riders were coded at the terminal end.
    named_chunk: bool,
    /// THE SHRINK'S DOUBT (designer full read 23:15, area 1 CHANGE): the front tails of `queue`
    /// and the front riders of `riders` that a HANDED batch carried before it was rebuilt
    /// smaller ([`Self::shrink`]). An attempt of that larger batch may still apply until a batch
    /// applies after it (its `W` predicate then fails for good), so a terminal end codes them
    /// `in_doubt` too, not only the rebuilt front. Cleared by an applied batch.
    doubt_tails: usize,
    doubt_riders: usize,
    stats: MoneyStats,
    /// Most tails / riders the next batch may take (halved on a size refusal, doubled back on
    /// each applied batch); `None` = as many as fit the estimate.
    tail_cap: Option<usize>,
    rider_cap: Option<usize>,
    /// The store's one request bound as core's commit sizing, DECIDED ONCE (M16): at open from
    /// `store`, and in production replaced by the runtime journal's own decided value
    /// ([`Self::with_commit_limits`]), so both writers read one bound.
    commit_limits: crate::persistence::facade::Limits,
}

impl MoneyWriter {
    /// Open the writer of a FRESH node by TAKING it: `W` at sequence 0 committed under `Absent`.
    /// Refused for node zero and for a node id already taken (a double start or a reused id).
    /// Batches are sized to `store`'s one request bound (`CoreStore::request_bound`).
    pub async fn open(
        store: Arc<CoreStore>,
        node: u64,
        latch: Arc<MoneyLatch>,
    ) -> Result<Self, MoneyCommitError> {
        if node == 0 {
            return Err(MoneyCommitError::NodeZero);
        }
        let watermark = take(&store, node).await?;
        let commit_limits = within_commit_bound(store.limits(), store.request_bound());
        Ok(Self {
            store,
            node,
            latch,
            own: OwnTotals::default(),
            watermark,
            queue: VecDeque::new(),
            riders: VecDeque::new(),
            misfiled: Vec::new(),
            chunk: None,
            stuck: None,
            named: 0,
            named_riders: 0,
            named_chunk: false,
            doubt_tails: 0,
            doubt_riders: 0,
            stats: MoneyStats::default(),
            tail_cap: None,
            rider_cap: None,
            commit_limits,
        })
    }

    /// Size every batch by `limits`, the runtime journal's decided commit sizing
    /// (`RuntimeJournal::commit_limits`) over the same store: one bound for both writers.
    #[must_use]
    pub fn with_commit_limits(mut self, limits: crate::persistence::facade::Limits) -> Self {
        self.commit_limits = limits;
        self
    }

    pub fn node(&self) -> u64 {
        self.node
    }

    /// The committed watermark (sequence 0 until the first batch applies).
    pub fn watermark(&self) -> Watermark {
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

    /// The retained attempt of the batch in flight, if the store holds one.
    pub fn in_flight(&self) -> Option<PendingId> {
        match self.chunk.as_ref().map(|chunk| chunk.sent) {
            Some(Sent::Retained(id)) => Some(id),
            _ => None,
        }
    }

    /// A rider for the next batch (receipt rows), after those already held.
    ///
    /// IX-D 5b: every rider is a run book's receipt rider and takes an id at or above
    /// `RUN_RIDER_IDS`, so an id below it (an id and a kind that disagree) is a bug at the issuer:
    /// `debug_assert`, and in release the rider alone is refused ([`Refusal::Invalid`], counted in
    /// `refused_riders`) and handed to its owner at the next tick. Nothing of it is written.
    pub fn ride(&mut self, rider: Rider) {
        debug_assert!(
            !rider_misfiled(&rider),
            "rider id {} outside its owner's range ({:?})",
            rider.id.0,
            rider.kind
        );
        self.ride_release_path(rider);
    }

    /// `ride` as a release build runs it (no assert); the IX-D 5b test drives it.
    pub(crate) fn ride_release_path(&mut self, rider: Rider) {
        if rider_misfiled(&rider) {
            self.misfiled.push(rider);
        } else {
            self.riders.push_back(rider);
        }
    }

    /// ONE TICK: take `tails` (finished units' money, by value, each with its caller's handle),
    /// then commit everything held as consecutive batches until all applied or one is not decided
    /// applied. The batch in flight from an earlier tick is driven first, identical.
    pub async fn tick(
        &mut self,
        tails: impl IntoIterator<Item = (TailId, MoneyTail)>,
    ) -> TickOutcome {
        let mut out = TickOutcome {
            chunks: 0,
            committed: Vec::new(),
            refused: Vec::new(),
            riders: Vec::new(),
            end: TickEnd::Applied,
            watermark: self.watermark,
        };
        for rider in std::mem::take(&mut self.misfiled) {
            self.refuse_rider(
                &rider,
                Refusal::Invalid("rider id outside its owner's range".into()),
                &mut out,
            );
        }
        for (id, tail) in tails {
            if tail.is_empty() {
                // No money: its unit retires at once.
                out.committed.push(id);
                self.latch.release(1);
            } else {
                self.queue.push_back((id, tail));
            }
        }
        if !self.queue.is_empty() || !self.riders.is_empty() {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one clock read per tick phase for the money latch and one owned refusal reason when the batch cannot be built"
                )
            )]
            self.latch.writer_since_at(Instant::now());
        }
        let end = loop {
            if let Some(stuck) = self.stuck.clone() {
                // A tail handed to a terminal writer is coded once too.
                self.name_held();
                break stuck;
            }
            if self.chunk.is_none() {
                if self.queue.is_empty() && self.riders.is_empty() {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one clock read per tick phase for the money latch and one owned refusal reason when the batch cannot be built"
                        )
                    )]
                    self.latch.committed(Instant::now());
                    self.latch.writer_empty();
                    break TickEnd::Applied;
                }
                match self.next_chunk(&mut out) {
                    Ok(Some(chunk)) => self.chunk = Some(chunk),
                    Ok(None) => continue,
                    Err(error) => {
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one clock read per tick phase for the money latch and one owned refusal reason when the batch cannot be built"
                            )
                        )]
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_macros,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one clock read per tick phase for the money latch and one owned refusal reason when the batch cannot be built"
                            )
                        )]
                        self.refuse(format!("the money batch cannot be built: {error}"));
                        continue;
                    }
                }
            }
            match self.drive().await {
                Step::Applied => self.adopt(&mut out),
                Step::Stop(end) => break end,
                Step::Fence(reason) => self.end(TickEnd::Fenced(reason)),
                Step::Refuse(reason) => self.refuse(reason),
                Step::Shrink { proven } => self.shrink(proven, &mut out),
                Step::Eject(ejected) => self.eject(ejected, &mut out),
                Step::Invalid(cause) => {
                    if let Some(end) = self.invalid(cause, &mut out) {
                        break end;
                    }
                }
            }
        };
        if end != TickEnd::Applied {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one clock read per tick phase for the money latch and one owned refusal reason when the batch cannot be built"
                )
            )]
            self.latch.observe(Instant::now());
        }
        out.end = end;
        out.watermark = self.watermark;
        out
    }

    fn refuse(&mut self, reason: String) {
        tracing::error!(
            node = self.node,
            reason = %reason,
            "the node's money batch is refused; nothing more is written (paged)"
        );
        self.end(TickEnd::Refused(reason));
    }

    /// THE TERMINAL END (fenced or refused): sticky, nothing more is ever sent. This writer never
    /// writes what it holds and a restart takes a NEW node id (it never resends it), so every held
    /// tail, and the money of every held rider (its owner is never told: no rider end leaves a
    /// terminal writer), is a bill no process will write: each is coded ONCE (BUSBAR-8036, with its
    /// unit or rider, cells and deltas, REVIEW 17:15 / 17:17 CHANGE 3; `in_doubt` when its batch
    /// was handed to the store) and counted ([`MoneyStats::unbilled`]), here and for anything
    /// handed later.
    ///
    /// KEPT UNTIL THE PROCESS ENDS, NEVER REPORTED REFUSED (designer 1 review burst 19:40, FREEZE
    /// ITEM M1). A held tail stays in `queue` ([`Self::pending`]), a held rider in `riders` or the
    /// batch in flight; none is put in [`TickOutcome::refused`] or `committed`. Until a restart:
    /// - its outbox place is never [`MoneyLatch::release`]d: the flusher's count
    ///   (`TailBook::commit`: `publish_outbox(pending + waiting)`) keeps it, and the bound flag
    ///   may set;
    /// - no batch commits again, so the latch's last commit never moves while the flusher stamps
    ///   `writer_holds` every tick: past [`stall_limit`] the latch stalls (BUSBAR-2060 once) and
    ///   every request that would create a money tail is refused; nothing clears it;
    /// - the node's money commit watermark (`seam::mark_committed`, raised by `TailBook::commit`
    ///   only on `FlushPass::Applied`; a terminal tick is `FlushPass::Fenced`) never moves again: every
    ///   in-memory budget cell changed since keeps its unsaved counts (`release_tailed_budgets`
    ///   skips it, `LiveAdmissions::idle` keeps it from every removal) and every native unit whose
    ///   tail was handed since stays unretired in the terminal book (`join_native`): counts the
    ///   store never saw, held in memory only, never written;
    /// - a held run rider's entry stays boarded in its run book (`RunBook::rode` is never called
    ///   for it): its receipt or binding row is not written by this process;
    /// - the stop exits 70 (spend unsaved): the final pass is `FlushPass::Fenced` and
    ///   `TailBook::holds` reads these pending tails.
    ///
    /// WHY NOT REFUSED. (1) A unit retires by the commit watermark, which only an applied tick
    /// raises, never by `TickOutcome::refused` (`TailBook::commit` reads `riders` and `pass` only):
    /// reporting them refused retires nothing. (2) A refusal says nothing of it is written, which
    /// is false for the batch in flight: a fence on a re-driven retained attempt, a reconciliation
    /// or a foreign watermark may follow a send that applied. That batch's lines say `in_doubt`, so
    /// a correction compares the node's rows first and never bills it twice. (3) Dropping them
    /// would return their places and clear `pending`, the node's own evidence that money is
    /// unsaved. NOTHING IS DOUBLE COUNTED (no process writes them: a new node id never resends;
    /// the coded line is the only path to a bill, and `in_doubt` says compare first) AND NOTHING
    /// IS LOST SILENTLY (each is coded and counted once).
    fn end(&mut self, end: TickEnd) {
        self.stuck = Some(end);
        self.name_held();
    }

    /// Code every held tail and held rider not yet coded at the terminal end (no-op while not
    /// terminal). What the batch in flight carries is `in_doubt` when it was handed to the store
    /// (any send but `Never`): it may have applied.
    fn name_held(&mut self) {
        let reason = match &self.stuck {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per terminal (fenced or refused): one BUSBAR-8036 line per held tail, then the writer never writes again"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per terminal (fenced or refused): one BUSBAR-8036 line per held tail, then the writer never writes again"
                )
            )]
            Some(TickEnd::Fenced(why)) => format!("fenced: {why}"),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per terminal (fenced or refused): one BUSBAR-8036 line per held tail, then the writer never writes again"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per terminal (fenced or refused): one BUSBAR-8036 line per held tail, then the writer never writes again"
                )
            )]
            Some(TickEnd::Refused(why)) => format!("refused: {why}"),
            _ => return,
        };
        // Handed at least once: an attempt of it may have applied, even one whose `W` read back
        // unchanged before this send (`Chunk::handed`).
        let sent = self.chunk.as_ref().filter(|chunk| chunk.handed);
        // The batch in flight is pinned on the FRONT `tails.len()` held tails; a larger handed
        // batch it was shrunk from on the front `doubt_tails`.
        let sent_tails = sent
            .map_or(0, |chunk| chunk.tails.len())
            .max(self.doubt_tails);
        let mut coded = 0u64;
        for (at, (id, tail)) in self.queue.iter().enumerate().skip(self.named) {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per terminal (fenced or refused): one BUSBAR-8036 line per held tail, then the writer never writes again"
                )
            )]
            unbilled_money(self.node, &id.0.to_string(), tail, &reason, at < sent_tails);
            coded = coded.saturating_add(1);
        }
        self.named = self.queue.len();
        if !self.named_chunk {
            self.named_chunk = true;
            if let Some(chunk) = &self.chunk {
                for rider in &chunk.riders {
                    coded = coded.saturating_add(unbilled_rider(
                        self.node,
                        rider,
                        &reason,
                        sent.is_some(),
                    ));
                }
            }
        }
        // A held rider a larger handed batch carried before a shrink is in doubt too (counted
        // from the front, so never fewer than were carried).
        for (at, rider) in self.riders.iter().enumerate().skip(self.named_riders) {
            coded = coded.saturating_add(unbilled_rider(
                self.node,
                rider,
                &reason,
                at < self.doubt_riders,
            ));
        }
        self.named_riders = self.riders.len();
        self.stats.unbilled = self.stats.unbilled.saturating_add(coded);
    }

    /// Refuse the FRONT held tail alone: coded (BUSBAR-8036, with what a correction needs),
    /// counted, reported, its outbox place returned.
    fn refuse_front_tail(&mut self, refusal: Refusal, out: &mut TickOutcome) {
        let Some((id, tail)) = self.queue.pop_front() else {
            return;
        };
        self.doubt_tails = self.doubt_tails.saturating_sub(1);
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned id text per refused front tail (once per refused tail)"
            )
        )]
        refused_money(self.node, &id.0.to_string(), &tail, &refusal);
        self.stats.refused_tails = self.stats.refused_tails.saturating_add(1);
        self.latch.release(1);
        out.refused.push((id, refusal));
    }

    /// Refuse the FRONT held rider alone and HAND it to its owner ([`RiderEnd::Refused`]), counted.
    /// ONE REFUSAL, ONE CODE (designer 1A-switch FREEZE BLOCKER 6): the writer codes TAILS only
    /// (BUSBAR-8036); a rider's owner codes its rider once (a run rider: IX-D `RunBook::rode`,
    /// BUSBAR-8035), so the writer never codes it as a tail. Its line here is uncoded. (A rider a
    /// terminal writer holds is never refused nor handed: its money is coded at `Self::end`.)
    fn refuse_front_rider(&mut self, refusal: Refusal, out: &mut TickOutcome) {
        if let Some(rider) = self.riders.pop_front() {
            self.doubt_riders = self.doubt_riders.saturating_sub(1);
            self.refuse_rider(&rider, refusal, out);
        }
    }

    /// Refuse `rider` alone (taken out of the held riders by the caller); see
    /// [`Self::refuse_front_rider`].
    fn refuse_rider(&mut self, rider: &Rider, refusal: Refusal, out: &mut TickOutcome) {
        tracing::warn!(
            node = self.node,
            rider = rider.id.0,
            kind = ?rider.kind,
            refusal = ?refusal,
            "a money rider is refused alone and handed to its owner; nothing of it is written"
        );
        self.stats.refused_riders = self.stats.refused_riders.saturating_add(1);
        out.riders.push(RiderEnd::Refused {
            id: rider.id,
            refusal,
        });
    }

    fn adopt(&mut self, out: &mut TickOutcome) {
        let Some(chunk) = self.chunk.take() else {
            return;
        };
        self.own.adopt(&chunk.totals);
        // A batch applied: no earlier attempt can apply any more (its `W` predicate fails).
        self.doubt_tails = 0;
        self.doubt_riders = 0;
        self.watermark = chunk.target;
        let n = chunk.tails.len().min(self.queue.len());
        self.queue.drain(..n);
        self.latch.release(n);
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one clock read per applied batch for the money latch"
            )
        )]
        self.latch.committed(Instant::now());
        out.committed.extend(chunk.tails);
        out.riders.extend(
            chunk
                .riders
                .iter()
                .map(|rider| RiderEnd::Committed(rider.id)),
        );
        out.chunks = out.chunks.saturating_add(1);
        // A halving is undone step by step (riders-alone, cap 0, ends at once).
        let grow = |cap: Option<usize>| {
            cap.filter(|cap| *cap > 0)
                .and_then(|cap| cap.checked_mul(2))
        };
        self.tail_cap = grow(self.tail_cap);
        self.rider_cap = grow(self.rider_cap);
    }

    /// Give a dropped batch's riders back, ahead of anything held since.
    fn restore(&mut self, riders: Vec<Rider>) {
        for rider in riders.into_iter().rev() {
            self.riders.push_front(rider);
        }
    }

    /// The batch in flight is too large: halve it, or refuse its ONE item alone only when that
    /// item is `proven` too large: its real encoding is over the store's DECLARED commit bound
    /// (designer 1A-switch FREEZE BLOCKER 6: the only size answer). Anything else proves nothing
    /// about one item: it is sent again as it is (the batch is rebuilt from the same held items,
    /// `W` having read unchanged), never refused alone.
    fn shrink(&mut self, proven: bool, out: &mut TickOutcome) {
        let Some(chunk) = self.chunk.take() else {
            return;
        };
        let (tails, riders) = (chunk.tails.len(), chunk.riders.len());
        self.restore(chunk.riders);
        if chunk.handed {
            // The rebuilt batch is smaller, but an attempt of this one may still apply.
            self.doubt_tails = self.doubt_tails.max(tails);
            self.doubt_riders = self.doubt_riders.max(riders);
        }
        if tails > 1 {
            self.tail_cap = Some(tails / 2);
        } else if riders > 1 {
            self.rider_cap = Some(riders / 2);
        } else if tails == 1 && riders == 1 {
            // Riders first (latency: the create's answer waits for its binding).
            self.tail_cap = Some(0);
        } else {
            if proven && tails == 1 {
                self.refuse_front_tail(Refusal::TooLarge, out);
            } else if proven && riders == 1 {
                self.refuse_front_rider(Refusal::TooLarge, out);
            }
            return;
        }
        self.stats.halvings = self.stats.halvings.saturating_add(1);
    }

    /// The candidate is not a valid commit (nothing was sent). A rider is refused alone ONLY when
    /// it is POSITIVELY the culprit (designer 1A-switch REVIEW 15:41 CHANGE 3; RULING 16:33 and
    /// REVIEW 17:15 / 17:17 MUST 1): its WHOLE contribution alone beside `W` (the node rows its own
    /// money folds into, then its own predicates and rows, built as [`Self::seal`] builds a batch;
    /// [`Self::invalid_alone`]) fails the validator for an address cause (a repeated predicate,
    /// overlapping writes, a range or value length of its own), or its own money leaves the exact
    /// range. Then exactly those riders are refused alone (handed to their owners) and the rest
    /// are rebuilt at once.
    ///
    /// ONLY `Allocation` (the validator's scratch could not be reserved: no item's fault, and it
    /// clears) refuses nobody and is built and sent again on the next tick (`Some(Uncertain)` ends
    /// this tick). `Version`, `Identity`, `Empty` and `TimeInterval` are faults of the writer's own
    /// candidate that never clear (REVIEW 17:15 / 17:17 CHANGE 2): terminal and paged. An address
    /// cause no rider alone shows (items colliding) splits the batch (riders one at a time, then
    /// riders without tails) and refuses nobody. What remains, ONE rider and NO tail whose whole
    /// contribution is valid alone, is that very candidate found both valid and invalid: a
    /// contradiction, so a writer fault, terminal and paged like the no-rider arm (the node's own
    /// rows invalid), never a silent retry. A check alone the store's authority denies is a fence,
    /// as a prepare denied is (CHANGE 4).
    fn invalid(&mut self, cause: InvalidCandidate, out: &mut TickOutcome) -> Option<TickEnd> {
        let chunk = self.chunk.take()?;
        let (tails, riders) = (chunk.tails.len(), chunk.riders.len());
        if cause == InvalidCandidate::Allocation {
            self.restore(chunk.riders);
            return Some(again(format_args!("{cause:?}")));
        }
        if !addressed(cause) {
            self.restore(chunk.riders);
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one refusal per culprit rider of an invalid candidate (at most MAX_RUNS_PER_CANDIDATE) and one owned reason"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one refusal per culprit rider of an invalid candidate (at most MAX_RUNS_PER_CANDIDATE) and one owned reason"
                )
            )]
            self.refuse(format!(
                "the money candidate is invalid ({cause:?}): a fault of the writer's own \
                 candidate, which never clears"
            ));
            return None;
        }
        if riders == 0 {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one refusal per culprit rider of an invalid candidate (at most MAX_RUNS_PER_CANDIDATE) and one owned reason"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one refusal per culprit rider of an invalid candidate (at most MAX_RUNS_PER_CANDIDATE) and one owned reason"
                )
            )]
            self.refuse(format!("the money candidate is invalid: {cause:?}"));
            return None;
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one refusal per culprit rider of an invalid candidate (at most MAX_RUNS_PER_CANDIDATE) and one owned reason"
            )
        )]
        let checked: Result<Vec<(usize, Refusal)>, Prepare> = chunk
            .riders
            .iter()
            .enumerate()
            .filter_map(|(at, rider)| match self.invalid_alone(rider) {
                Ok(Some(refusal)) => Some(Ok((at, refusal))),
                Ok(None) => None,
                Err(failure) => Some(Err(failure)),
            })
            .collect();
        let culprits = match checked {
            Ok(culprits) => culprits,
            Err(failure) => {
                self.restore(chunk.riders);
                return self.unchecked(cause, &failure);
            }
        };
        if culprits.is_empty() {
            self.restore(chunk.riders);
            if riders > 1 {
                self.rider_cap = Some(1);
            } else if tails > 0 {
                self.tail_cap = Some(0);
            } else {
                // One rider and no tail: its whole contribution alone IS this candidate, and it
                // is valid alone. A contradiction: a writer fault (MUST 1), never a retry.
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one refusal per culprit rider of an invalid candidate (at most MAX_RUNS_PER_CANDIDATE) and one owned reason"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one refusal per culprit rider of an invalid candidate (at most MAX_RUNS_PER_CANDIDATE) and one owned reason"
                    )
                )]
                self.refuse(format!(
                    "the money candidate is invalid ({cause:?}) while its one rider's whole \
                     contribution is valid alone: a writer fault"
                ));
            }
            return None;
        }
        let mut kept = Vec::with_capacity(riders);
        let mut refused = Vec::with_capacity(culprits.len());
        let mut culprits = culprits.into_iter().peekable();
        for (at, rider) in chunk.riders.into_iter().enumerate() {
            match culprits.next_if(|(culprit, _)| *culprit == at) {
                Some((_, refusal)) => refused.push((rider, refusal)),
                None => kept.push(rider),
            }
        }
        self.restore(kept);
        for (rider, refusal) in refused {
            self.refuse_rider(&rider, refusal, out);
        }
        None
    }

    /// A rider's check alone could not be made (its riders are already given back): a store that
    /// no longer admits this writer is a FENCE (as [`Chunk::prepare`] denied, CHANGE 4); any
    /// other denial of its attempt id, or `Allocation`, refuses nobody (built and sent again next
    /// tick); any other validator cause of the check itself is a writer fault (terminal, paged).
    fn unchecked(&mut self, cause: InvalidCandidate, failure: &Prepare) -> Option<TickEnd> {
        match failure {
            Prepare::Access(AccessError::Authority) => {
                self.end(TickEnd::Fenced(
                    "the store no longer admits this writer".into(),
                ));
                None
            }
            Prepare::Access(error) => Some(again(format_args!(
                "{cause:?}; a rider cannot be checked alone: {error:?}"
            ))),
            Prepare::Invalid(InvalidCandidate::Allocation) => Some(again(format_args!(
                "{cause:?}; a rider's check alone: Allocation"
            ))),
            Prepare::Invalid(other) => {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned refusal reason when a rider cannot be checked alone (terminal, once)"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned refusal reason when a rider cannot be checked alone (terminal, once)"
                    )
                )]
                self.refuse(format!(
                    "the money candidate is invalid ({cause:?}) and a rider's check alone is \
                     invalid ({other:?}): a writer fault"
                ));
                None
            }
        }
    }

    /// `rider`'s WHOLE contribution alone beside `W`, built as [`Self::seal`] builds a batch
    /// (MUST 1): the node rows its OWN money folds into over this node's committed totals
    /// ([`own_rows`], pure), then its Puts, then `W`'s Put; `W`'s predicate, then its own. Through
    /// the store's validator. `Ok(Some(refusal))`: alone it is not a valid commit for an address
    /// cause, or its own money leaves the exact range: it is positively the culprit. `Err`: the
    /// check itself could not be made (see [`Self::unchecked`]).
    fn invalid_alone(&self, rider: &Rider) -> Result<Option<Refusal>, Prepare> {
        if let Some(error) = injected_alone_denial() {
            return Err(Prepare::Access(error));
        }
        let mut batch = MoneyBatch::default();
        if let Some(money) = &rider.money {
            if let Err(error) = batch.add_tail(money) {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one rider's check alone (its predicates and Puts, at most MAX_RUNS_PER_CANDIDATE riders per batch) and its owned refusal text"
                    )
                )]
                return Ok(Some(Refusal::Overflow(error.to_string())));
            }
        }
        let (rows, _) = match own_rows(self.node, &batch, &self.own) {
            Ok(rows) => rows,
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one rider's check alone (its predicates and Puts, at most MAX_RUNS_PER_CANDIDATE riders per batch) and its owned refusal text"
                )
            )]
            Err(error) => return Ok(Some(Refusal::Overflow(error.to_string()))),
        };
        let watermark_at =
            watermark_address(self.node).map_err(|_| Prepare::Access(AccessError::Corrupt))?;
        let mut predicates = vec![Predicate {
            address: watermark_at.clone(),
            expected: ExpectedValue::Exact(Secret::new(self.watermark.encode(self.node))),
        }];
        predicates.extend(rider.predicates.iter().map(|(address, expect)| Predicate {
            address: address.clone(),
            expected: match expect {
                Expect::Absent => ExpectedValue::Absent,
                Expect::Exact(bytes) => ExpectedValue::Exact(Secret::new(bytes.clone())),
            },
        }));
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one rider's check alone (its predicates and Puts, at most MAX_RUNS_PER_CANDIDATE riders per batch) and its owned refusal text"
            )
        )]
        let mut mutations: Vec<Mutation> = rows
            .into_iter()
            .chain(rider.puts.iter().cloned())
            .map(|(address, value)| Mutation::Put { address, value })
            .collect();
        mutations.push(Mutation::Put {
            address: watermark_at,
            value: Secret::new(self.watermark.encode(self.node)),
        });
        let candidate = Candidate {
            id: self.store.next_id().map_err(Prepare::Access)?,
            codec: CANDIDATE_VERSION,
            predicates,
            mutations,
            time: None,
            result: Secret::new(Vec::new()),
        };
        match PreparedCandidate::new(candidate) {
            Ok(_) => Ok(None),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one rider's check alone (its predicates and Puts, at most MAX_RUNS_PER_CANDIDATE riders per batch) and its owned refusal text"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one rider's check alone (its predicates and Puts, at most MAX_RUNS_PER_CANDIDATE riders per batch) and its owned refusal text"
                )
            )]
            Err(cause) if addressed(cause) => Ok(Some(Refusal::Invalid(format!("{cause:?}")))),
            Err(cause) => Err(Prepare::Invalid(cause)),
        }
    }

    /// Riders whose predicates no longer hold leave the batch; the rest are rebuilt (same tails).
    fn eject(&mut self, ejected: Vec<(usize, Vec<Option<Vec<u8>>>)>, out: &mut TickOutcome) {
        let Some(chunk) = self.chunk.take() else {
            return;
        };
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one entry per ejected rider of the batch, at most MAX_RUNS_PER_CANDIDATE"
            )
        )]
        let mut seen: BTreeMap<usize, Vec<Option<Vec<u8>>>> = ejected.into_iter().collect();
        let mut kept = Vec::with_capacity(chunk.riders.len());
        for (at, rider) in chunk.riders.into_iter().enumerate() {
            match seen.remove(&at) {
                Some(seen) => {
                    self.stats.refused_riders = self.stats.refused_riders.saturating_add(1);
                    out.riders.push(RiderEnd::Conflicted { id: rider.id, seen });
                }
                None => kept.push(rider),
            }
        }
        self.restore(kept);
    }

    /// Drive the batch in flight once.
    async fn drive(&mut self) -> Step {
        let node = self.node;
        let store = Arc::clone(&self.store);
        let Some(chunk) = self.chunk.as_mut() else {
            return Step::Stop(TickEnd::Uncertain("no batch in flight".into()));
        };
        if matches!(chunk.sent, Sent::Dropped) {
            self.stats.watermark_reads = self.stats.watermark_reads.saturating_add(1);
            match read_watermark(&store, node).await {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                    )
                )]
                Err(error) => return Step::Stop(TickEnd::Uncertain(error.to_string())),
                Ok(seen) if seen == Some(chunk.target) => return Step::Applied,
                Ok(seen) if seen == Some(chunk.previous) => {
                    if chunk.halve {
                        // Several items, refused plainly: halve (refuses nothing).
                        return Step::Shrink { proven: false };
                    }
                    chunk.sent = Sent::Never;
                }
                Ok(seen) =>
                {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                        )
                    )]
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_macros,
                            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                        )
                    )]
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
            Sent::Never => {
                let prepared = match chunk.prepare(&store) {
                    Ok(prepared) => prepared,
                    Err(Prepare::Access(AccessError::Authority)) => {
                        return Step::Fence("the store no longer admits this writer".into())
                    }
                    Err(Prepare::Access(error)) =>
                    {
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                            )
                        )]
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_macros,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                            )
                        )]
                        return Step::Stop(TickEnd::Uncertain(format!(
                            "the money batch cannot be stamped: {error:?}"
                        )))
                    }
                    Err(Prepare::Invalid(cause)) => return Step::Invalid(cause),
                };
                if let Some(bound) = store.request_bound() {
                    if !encodes_within(&prepared, bound) {
                        return Step::Shrink { proven: true };
                    }
                }
                // A send cancelled from here on is settled by a W read first (ruling 4).
                chunk.sent = Sent::Dropped;
                chunk.handed = true;
                store.submit_traced(prepared).await
            }
            Sent::Dropped => return Step::Stop(TickEnd::Uncertain("no batch to send".into())),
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
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                    )
                )]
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
                    let seen = match read_watermark(&store, node).await {
                        Ok(seen) => seen,
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                            )
                        )]
                        Err(error) => return Step::Stop(TickEnd::Uncertain(error.to_string())),
                    };
                    if seen == Some(chunk.target) {
                        return Step::Applied;
                    }
                    if seen != Some(chunk.previous) {
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                            )
                        )]
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_macros,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                            )
                        )]
                        return Step::Refuse(format!(
                            "the money batch was refused ({other:?}) and the watermark reads \
                             {seen:?}, not this batch's target"
                        ));
                    }
                    // W did not move: a rider's predicate is what failed, if one reads changed.
                    let judged = if chunk.riders.is_empty() {
                        None
                    } else {
                        match judge_riders(&store, &chunk.riders).await {
                            Ok(judged) => judged,
                            #[cfg_attr(
                                not(test),
                                expect(
                                    clippy::disallowed_methods,
                                    reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                                )
                            )]
                            Err(error) => return Step::Stop(TickEnd::Uncertain(error.to_string())),
                        }
                    };
                    if let Some(step) = judged {
                        return step;
                    }
                    // UNEXPLAINED (designer 1A-switch NOTE): W reads unchanged and every rider's
                    // predicate holds, so nothing applied and nothing proves the batch can never
                    // apply. It is sent ONCE more, on the next tick, as any send that applied
                    // nothing (W read first; the identical rows under a new attempt). The same
                    // answer again is a store fault: its reads do not show what its commit
                    // evaluated. Terminal, paged, named. The tails do NOT wait for a later
                    // process: a restart takes a new node id and never resends them, so the
                    // terminal end codes every held tail once (BUSBAR-8036, `Self::end`).
                    chunk.unexplained = chunk.unexplained.saturating_add(1);
                    if chunk.unexplained >= UNEXPLAINED_BEFORE_REFUSING {
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                            )
                        )]
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_macros,
                                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                            )
                        )]
                        return Step::Refuse(format!(
                            "the store answered {other:?} {} times for one money batch while the \
                             watermark and every rider's rows read unchanged: a store \
                             consistency fault (its reads do not show what its commit evaluated)",
                            chunk.unexplained
                        ));
                    }
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                        )
                    )]
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_macros,
                            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                        )
                    )]
                    Step::Stop(TickEnd::Uncertain(format!(
                        "the store answered {other:?} with nothing changed; the money batch is \
                         sent once more"
                    )))
                }
            },
            SubmitResult::NoEffect(failure) => {
                if cause == Some(NoEffectCause::Fenced) {
                    return Step::Fence("the store fenced this writer".into());
                }
                chunk.sent = Sent::Dropped;
                // FREEZE BLOCKER 6: only a PLAIN refusal of a batch of SEVERAL items counts
                // towards halving it. `Overloaded` (the host is busy), `Stale` and anything else
                // are not refusals of this batch: the same batch is sent again (after `W` reads
                // unchanged). One item is never halved and never refused alone here: a plain
                // refusal is not a size answer.
                let several = chunk.tails.len().saturating_add(chunk.riders.len()) > 1;
                if several
                    && cause
                        == Some(NoEffectCause::Backend(
                            busbar_contract::persistence::Failure::Refused,
                        ))
                {
                    chunk.refusals = chunk.refusals.saturating_add(1);
                    if chunk.refusals >= REFUSALS_BEFORE_HALVING {
                        chunk.halve = true;
                    }
                }
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick end or refusal, the read rows bounded by the batch's riders (at most MAX_RUNS_PER_CANDIDATE)"
                    )
                )]
                Step::Stop(TickEnd::Uncertain(format!(
                    "the store applied nothing: {failure:?}"
                )))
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

    /// The next batch: riders first, then the longest front run of held tails whose estimated
    /// candidate stays within the bound and whose fold stays exact. A front tail (or rider) that can
    /// never commit is refused alone (`Ok(None)`: the caller builds again).
    fn next_chunk(&mut self, out: &mut TickOutcome) -> Result<Option<Chunk>, MoneyCommitError> {
        // Front items that can never commit, refused alone.
        if let Some((_, front)) = self.queue.front() {
            if selected(front) {
                self.refuse_front_tail(Refusal::Selected, out);
                return Ok(None);
            }
            if let Err(error) = MoneyBatch::default().add_tail(front) {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): the chunk's riders (at most MAX_RUNS_PER_CANDIDATE) and one overflow refusal text per refused item, sized under CoreStore::request_bound"
                    )
                )]
                self.refuse_front_tail(Refusal::Overflow(error.to_string()), out);
                return Ok(None);
            }
        }
        if let Some(money) = self.riders.front().and_then(|rider| rider.money.as_ref()) {
            if selected(money) {
                self.refuse_front_rider(Refusal::Selected, out);
                return Ok(None);
            }
            if let Err(error) = MoneyBatch::default().add_tail(money) {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): the chunk's riders (at most MAX_RUNS_PER_CANDIDATE) and one overflow refusal text per refused item, sized under CoreStore::request_bound"
                    )
                )]
                self.refuse_front_rider(Refusal::Overflow(error.to_string()), out);
                return Ok(None);
            }
        }
        // M16: the store's one bound, decided once (the journal's value in production).
        let limits = self.commit_limits;
        let (bound, max_rows) = (limits.scan_bytes, limits.scan_items);
        let watermark_at = watermark_address(self.node)?;
        let watermark_row = ROW_RESERVE
            .saturating_add(watermark_at.key.len())
            .saturating_add(WATERMARK_BYTES);
        let mut sizing = Sizing {
            size: watermark_row.saturating_mul(2),
            rows: 1,
            bound,
            max_rows,
            cells: BTreeSet::new(),
            meters: BTreeSet::new(),
            times: BTreeSet::new(),
        };
        let mut batch = MoneyBatch::default();
        let mut riders = 0usize;
        // ONE ADDRESS PER CANDIDATE (designer 1A MW CHANGE 1): the store refuses a repeated
        // predicate or an overlapping write, so a rider naming an address the open candidate
        // already carries (W, or any taken rider's predicate or Put) is DEFERRED, with every rider
        // after it, to the next chunk: there it meets what the first wrote (a receipt of the same
        // digest = done, another = refused, by its owner's judgement) instead of poisoning the node.
        let mut carried: BTreeSet<&Address> = BTreeSet::new();
        carried.insert(&watermark_at);
        for rider in self
            .riders
            .iter()
            .take(self.rider_cap.unwrap_or(usize::MAX))
        {
            if riders > 0 && rider_addresses(rider).any(|address| carried.contains(address)) {
                break;
            }
            let fixed = rider
                .predicates
                .iter()
                .map(|(address, _)| ROW_RESERVE.saturating_add(address.key.len()))
                .chain(rider.puts.iter().map(|(address, value)| {
                    ROW_RESERVE
                        .saturating_add(address.key.len())
                        .saturating_add(value.expose(&crate::seal::lend()).len())
                }))
                .fold(0usize, usize::saturating_add);
            let empty = MoneyTail::new();
            let money = rider.money.as_ref().unwrap_or(&empty);
            if !sizing.try_take(&mut batch, money, fixed, rider.puts.len(), riders == 0) {
                break;
            }
            riders += 1;
            carried.extend(rider_addresses(rider));
        }
        let mut tails = Vec::new();
        let tail_cap = match self.tail_cap {
            // Riders alone was the halving; with none held, at least one tail.
            Some(0) if riders == 0 => 1,
            Some(cap) => cap,
            None => usize::MAX,
        };
        for (id, tail) in self.queue.iter().take(tail_cap) {
            if selected(tail) {
                break;
            }
            if !sizing.try_take(&mut batch, tail, 0, 0, riders == 0 && tails.is_empty()) {
                break;
            }
            tails.push(*id);
        }
        let (puts, totals) = match own_rows(self.node, &batch, &self.own) {
            Ok(rows) => rows,
            Err(_) if tails.len() > 1 => {
                // A total leaves the exact range within this batch: halve towards the one tail.
                self.tail_cap = Some(tails.len() / 2);
                self.stats.halvings = self.stats.halvings.saturating_add(1);
                return Ok(None);
            }
            Err(_) if riders > 1 && tails.is_empty() => {
                self.rider_cap = Some(riders / 2);
                self.stats.halvings = self.stats.halvings.saturating_add(1);
                return Ok(None);
            }
            Err(error) if tails.len() == 1 && riders == 0 => {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): the chunk's riders (at most MAX_RUNS_PER_CANDIDATE) and one overflow refusal text per refused item, sized under CoreStore::request_bound"
                    )
                )]
                self.refuse_front_tail(Refusal::Overflow(error.to_string()), out);
                return Ok(None);
            }
            Err(error) if riders > 0 && tails.is_empty() => {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): the chunk's riders (at most MAX_RUNS_PER_CANDIDATE) and one overflow refusal text per refused item, sized under CoreStore::request_bound"
                    )
                )]
                self.refuse_front_rider(Refusal::Overflow(error.to_string()), out);
                return Ok(None);
            }
            Err(_) => {
                // Riders and one tail: riders alone first.
                self.tail_cap = Some(0);
                return Ok(None);
            }
        };
        // Checked before the riders leave the queue, so a refusal here loses none of them.
        self.watermark
            .seq
            .checked_add(1)
            .ok_or(MoneyCommitError::Exhausted)?;
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): the chunk's riders (at most MAX_RUNS_PER_CANDIDATE) and one overflow refusal text per refused item, sized under CoreStore::request_bound"
            )
        )]
        let riders: Vec<Rider> = self.riders.drain(..riders).collect();
        self.seal(tails, riders, puts, totals).map(Some)
    }

    /// The batch over `puts` (the node's own rows, totals `totals`): `W` guards it, the riders'
    /// predicates and rows join it, the `W` Put goes last.
    fn seal(
        &self,
        tails: Vec<TailId>,
        riders: Vec<Rider>,
        mut puts: Vec<(Address, Secret<Vec<u8>>)>,
        totals: OwnTotals,
    ) -> Result<Chunk, MoneyCommitError> {
        let watermark_at = watermark_address(self.node)?;
        let seq = self
            .watermark
            .seq
            .checked_add(1)
            .ok_or(MoneyCommitError::Exhausted)?;
        let mut predicates = vec![(
            watermark_at.clone(),
            Expect::Exact(self.watermark.encode(self.node)),
        )];
        for rider in &riders {
            predicates.extend(rider.predicates.iter().cloned());
            puts.extend(rider.puts.iter().cloned());
        }
        let target = Watermark {
            seq,
            digest: *batch_digest(self.node, &self.watermark, seq, &predicates, &puts).as_bytes(),
        };
        puts.push((watermark_at, Secret::new(target.encode(self.node))));
        Ok(Chunk {
            tails,
            riders,
            previous: self.watermark,
            target,
            predicates,
            puts,
            totals,
            sent: Sent::Never,
            refusals: 0,
            unexplained: 0,
            halve: false,
            handed: false,
        })
    }
}

/// THE ONE REFUSED-MONEY LINE (designer 1A MW CHANGE 5, BUSBAR-8036): a TAIL refused alone (never
/// a rider: its owner codes it, FREEZE BLOCKER 6) is a bill LOST for a unit already served. The
/// line carries what an operator needs to correct it: the unit (the caller's handle), every cell
/// with its signed delta, every metering row with its identity, pricing version and counts, and
/// why.
fn refused_money(node: u64, unit: &str, money: &MoneyTail, refusal: &Refusal) {
    let (cells, meters) = money_lines(money);
    crate::diag_error!(
        crate::diagnostics::MONEY_TAIL_REFUSED,
        node,
        unit = %unit,
        refusal = ?refusal,
        cells = %cells,
        meters = %meters,
        "a money tail is refused alone: its unit was served and its money is NOT billed; nothing \
         of it is written and its unit retires (correct the bill from this line)"
    );
}

/// THE SAME LINE for a tail a TERMINAL writer holds (REVIEW 17:15 / 17:17 CHANGE 3, BUSBAR-8036):
/// this writer never writes it and a restart takes a new node id, so no process bills it. Coded
/// once per tail with the terminal reason, its unit, cells and deltas, and `in_doubt` when its
/// batch was handed to the store (it may have applied: compare the node's rows first).
fn unbilled_money(node: u64, unit: &str, money: &MoneyTail, reason: &str, in_doubt: bool) {
    let (cells, meters) = money_lines(money);
    crate::diag_error!(
        crate::diagnostics::MONEY_TAIL_REFUSED,
        node,
        unit = %unit,
        in_doubt,
        reason = %reason,
        cells = %cells,
        meters = %meters,
        "the money writer ended for good holding this tail: its unit was served and its money is \
         NOT billed by this writer nor by a restart (a new node id); it stays held until the \
         process ends; correct the bill from this line (when in_doubt is set, its batch was \
         handed to the store and may have applied, as may one whose reason names reconciliation \
         or a watermark that is not the node's own: compare the node's rows first, never bill \
         it twice)"
    );
}

/// THE SAME LINE for a RIDER a terminal writer holds (FREEZE ITEM M1): its owner is never told
/// (no rider end leaves a terminal writer), so its money (a run tail) is coded here, once, naming
/// the rider. A rider with no money is logged, uncoded: its row is not written by this process.
/// Answers whether money was coded (1) or not (0).
///
/// ITS CODE IS BUSBAR-8036, NOT 8035 (designer full read 23:15, area 1 CHANGE: one picked and
/// documented). 8035 (`RUN_RECEIPT_REFUSED`) is the run book's own code for a run its owner
/// judged and refused (`RunBook::rode`). A terminal writer's run rider is never judged by its
/// owner: it is money the WRITER holds and will never write, exactly as a held tail is, so it is
/// coded with the held tails under the writer's one terminal code (8036, whose page names "the
/// money of each run receipt it held"), with `rider` and `kind` naming the run's rider.
fn unbilled_rider(node: u64, rider: &Rider, reason: &str, in_doubt: bool) -> u64 {
    match rider.money.as_ref().filter(|money| !money.is_empty()) {
        Some(money) => {
            let (cells, meters) = money_lines(money);
            crate::diag_error!(
                crate::diagnostics::MONEY_TAIL_REFUSED,
                node,
                rider = rider.id.0,
                kind = ?rider.kind,
                in_doubt,
                reason = %reason,
                cells = %cells,
                meters = %meters,
                "the money writer ended for good holding this rider: its row and its money are \
                 NOT written by this writer nor by a restart (a new node id) and its owner is \
                 never told; it stays held until the process ends; correct the bill from this \
                 line (when in_doubt is set, its batch was handed to the store and may have \
                 applied: compare the node's rows and the rider's row first, never bill it \
                 twice)"
            );
            1
        }
        None => {
            tracing::error!(
                node,
                rider = rider.id.0,
                kind = ?rider.kind,
                in_doubt,
                reason = %reason,
                "the money writer ended for good holding this rider (no money): its row is not \
                 written by this writer nor by a restart; it stays held until the process ends"
            );
            0
        }
    }
}

/// A money line's cells (each with its signed delta) and metering rows (identity, pricing version,
/// counts).
fn money_lines(money: &MoneyTail) -> (String, String) {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "once per terminal: the BUSBAR-8036 unbilled line of one tail, bounded by MAX_TAIL_CELLS cells and MAX_TAIL_METERS meters"
        )
    )]
    let cells = money
        .cells()
        .map(|(key, delta)| {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per terminal: the BUSBAR-8036 unbilled line of one tail, bounded by MAX_TAIL_CELLS cells and MAX_TAIL_METERS meters"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per terminal: the BUSBAR-8036 unbilled line of one tail, bounded by MAX_TAIL_CELLS cells and MAX_TAIL_METERS meters"
                )
            )]
            let cell = format!(
                "cell(bucket={} window={} segment={:?} delta={delta})",
                key.bucket, key.window, key.segment
            );
            cell
        })
        .collect::<Vec<_>>()
        .join(" ");
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "once per terminal: the BUSBAR-8036 unbilled line of one tail, bounded by MAX_TAIL_CELLS cells and MAX_TAIL_METERS meters"
        )
    )]
    let meters = money
        .meters()
        .map(|(identity, delta)| {
            let (key_id, day, lane, provider, priced_from_ms, group, version) = &identity.common;
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per terminal: the BUSBAR-8036 unbilled line of one tail, bounded by MAX_TAIL_CELLS cells and MAX_TAIL_METERS meters"
                )
            )]
            let units: Vec<(&str, i128)> = delta
                .usage_units
                .iter()
                .map(|(class, count)| (class.as_str(), count.micros()))
                .collect();
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per terminal: the BUSBAR-8036 unbilled line of one tail, bounded by MAX_TAIL_CELLS cells and MAX_TAIL_METERS meters"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per terminal: the BUSBAR-8036 unbilled line of one tail, bounded by MAX_TAIL_CELLS cells and MAX_TAIL_METERS meters"
                )
            )]
            let meter = format!(
                "meter(key={key_id} day={day} lane={lane} provider={provider} \
                 priced_from_ms={priced_from_ms} group={group} pricing_version={version} \
                 requests={} unit_micros={units:?})",
                delta.requests
            );
            meter
        })
        .collect::<Vec<_>>()
        .join(" ");
    (cells, meters)
}

/// The end of a tick whose candidate the validator could not take for a cause that is no item's
/// fault and clears (`Allocation`): nobody is refused; it is built and sent again.
fn again(why: std::fmt::Arguments<'_>) -> TickEnd {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick that must be sent again"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one owned reason per tick that must be sent again"
        )
    )]
    TickEnd::Uncertain(format!(
        "the money candidate is not valid ({why}); no item is at fault, it is built and sent again"
    ))
}

/// A validator cause that names an address (a repeated predicate, overlapping writes, a range or
/// value length): the one kind of cause an item's own rows can be positively proven to carry.
fn addressed(cause: InvalidCandidate) -> bool {
    matches!(
        cause,
        InvalidCandidate::DuplicatePredicate
            | InvalidCandidate::Overlap
            | InvalidCandidate::RangeLength
            | InvalidCandidate::ValueLength
    )
}

/// IX-D 5b: the rider's id and kind disagree. A run receipt rider (the only kind; designer ruling
/// 16:09 deleted `Correction`, which had no producer) takes an id at or above `RUN_RIDER_IDS`, so
/// one below it is misfiled. A new kind must name its own id range here.
fn rider_misfiled(rider: &Rider) -> bool {
    match rider.kind {
        RiderKind::Receipt => rider.id.0 < crate::governance::batch::run_tail::RUN_RIDER_IDS,
    }
}

/// Every address a rider names: its predicates', then its Puts'.
fn rider_addresses(rider: &Rider) -> impl Iterator<Item = &Address> + '_ {
    rider
        .predicates
        .iter()
        .map(|(address, _)| address)
        .chain(rider.puts.iter().map(|(address, _)| address))
}

/// Read every rider's predicate addresses after a conflict with `W` unchanged: the riders whose
/// predicates no longer hold leave the batch (`Some(Step::Eject)`). `None`: nothing explains the
/// conflict (every predicate holds); the caller sends once more, then refuses.
async fn judge_riders(
    store: &CoreStore,
    riders: &[Rider],
) -> Result<Option<Step>, MoneyCommitError> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one address per rider aboard the refused batch, at most MAX_RUNS_PER_CANDIDATE"
        )
    )]
    let addresses: Vec<Address> = riders
        .iter()
        .flat_map(|rider| rider.predicates.iter().map(|(address, _)| address.clone()))
        .collect();
    let rows = read_rows(store, addresses).await?;
    let mut ejected = Vec::new();
    let mut at = 0usize;
    for (index, rider) in riders.iter().enumerate() {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "batch writer conflict check only, never per request: one owned snapshot per held rider predicate, bounded by the refused batch's existing predicate rows across at most MAX_RUNS_PER_CANDIDATE riders; ejected riders retain these snapshots"
            )
        )]
        let seen: Vec<Option<Vec<u8>>> = rows
            .get(at..at + rider.predicates.len())
            .map(<[Option<Vec<u8>>]>::to_vec)
            .unwrap_or_default();
        at += rider.predicates.len();
        let holds = rider
            .predicates
            .iter()
            .zip(&seen)
            .all(|((_, expect), seen)| expect.holds(seen.as_deref()));
        if !holds {
            ejected.push((index, seen));
        }
    }
    if ejected.is_empty() {
        return Ok(None);
    }
    Ok(Some(Step::Eject(ejected)))
}

/// The running estimate of one batch.
struct Sizing {
    size: usize,
    rows: usize,
    bound: usize,
    max_rows: usize,
    cells: BTreeSet<CellKey>,
    meters: BTreeSet<(MeterIdentity, Option<String>)>,
    times: BTreeSet<(bool, u64)>,
}

impl Sizing {
    /// Take `money` (plus `fixed` bytes over `fixed_rows` rows of its own) into `batch` when it
    /// stays within the bound and folds exactly; the `first` item is always taken.
    fn try_take(
        &mut self,
        batch: &mut MoneyBatch,
        money: &MoneyTail,
        fixed: usize,
        fixed_rows: usize,
        first: bool,
    ) -> bool {
        let mut own = MoneyBatch::default();
        if own.add_tail(money).is_err() {
            return false;
        }
        let mut next = self.size.saturating_add(fixed);
        let mut next_rows = self.rows.saturating_add(fixed_rows);
        let mut new_cells = Vec::new();
        let mut new_meters = Vec::new();
        let mut new_times = BTreeSet::new();
        for (key, _) in own.cells() {
            if !self.cells.contains(key) {
                next = next.saturating_add(cell_bytes(key));
                next_rows = next_rows.saturating_add(1);
                new_cells.push(key.clone());
            }
            if !self.times.contains(&(false, key.window)) && new_times.insert((false, key.window)) {
                next = next.saturating_add(ROW_RESERVE);
                next_rows = next_rows.saturating_add(1);
            }
        }
        for (identity, delta) in own.meters() {
            for unit in meter_row_names(delta) {
                let row = (identity.clone(), unit);
                if !self.meters.contains(&row) {
                    // A request name writes two rows (requests, billable requests).
                    let count = if row.1.is_none() { 2 } else { 1 };
                    next = next.saturating_add(count * meter_bytes(identity, row.1.as_ref()));
                    next_rows = next_rows.saturating_add(count);
                    new_meters.push(row);
                }
            }
            let day = identity.common.1;
            if !self.times.contains(&(true, day)) && new_times.insert((true, day)) {
                next = next.saturating_add(ROW_RESERVE);
                next_rows = next_rows.saturating_add(1);
            }
        }
        if !first && (next > self.bound || next_rows > self.max_rows) {
            return false;
        }
        if batch.merge(&own).is_err() {
            return false;
        }
        self.cells.extend(new_cells);
        self.meters.extend(new_meters);
        self.times.extend(new_times);
        (self.size, self.rows) = (next, next_rows);
        true
    }
}

/// THE FRESH-NODE TAKE: `W` at sequence 0, with a digest unique to this open, under `Absent`.
async fn take(store: &CoreStore, node: u64) -> Result<Watermark, MoneyCommitError> {
    let at = watermark_address(node)?;
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
        )
    )]
    let id = store
        .next_id()
        .map_err(|error| MoneyCommitError::Take(format!("{error:?}")))?;
    let mut digest = [0u8; 32];
    digest[..16].copy_from_slice(&id.operation);
    let taken = Watermark { seq: 0, digest };
    let candidate = |id| {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
            )
        )]
        PreparedCandidate::new(Candidate {
            id,
            codec: CANDIDATE_VERSION,
            predicates: vec![Predicate {
                address: at.clone(),
                expected: ExpectedValue::Absent,
            }],
            mutations: vec![Mutation::Put {
                address: at.clone(),
                value: Secret::new(taken.encode(node)),
            }],
            time: None,
            result: Secret::new(Vec::new()),
        })
        .map_err(|invalid| MoneyCommitError::Take(format!("{invalid:?}")))
    };
    let mut sent = Sent::Never;
    let mut first = Some(id);
    for _ in 0..TAKE_ATTEMPTS {
        let result = match sent {
            Sent::Retained(pending) => store.retry(pending).await.map(|s| (s, None)),
            Sent::Never => {
                let id = match first.take() {
                    Some(id) => id,
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_macros,
                            reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
                        )
                    )]
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
                        )
                    )]
                    None => store
                        .next_id()
                        .map_err(|error| MoneyCommitError::Take(format!("{error:?}")))?,
                };
                store.submit_traced(candidate(id)?).await
            }
            Sent::Dropped => match read_watermark(store, node).await? {
                None => {
                    sent = Sent::Never;
                    continue;
                }
                Some(seen) if seen == taken => return Ok(taken),
                Some(_) => return Err(MoneyCommitError::NotFresh),
            },
        };
        let (submission, cause) = match result {
            Ok(answered) => answered,
            Err(AccessError::Authority) => return Err(MoneyCommitError::Fenced),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per writer open (MoneyWriter::open's fresh-node take, at most TAKE_ATTEMPTS reads): the owned error text of a failed take"
                )
            )]
            Err(error) => return Err(MoneyCommitError::Take(format!("{error:?}"))),
        };
        match submission.result {
            SubmitResult::Decided(decision) => match &*decision {
                Decision::Applied(_) => return Ok(taken),
                Decision::Fenced => return Err(MoneyCommitError::Fenced),
                _ => sent = Sent::Dropped,
            },
            SubmitResult::NoEffect(_) if cause == Some(NoEffectCause::Fenced) => {
                return Err(MoneyCommitError::Fenced)
            }
            SubmitResult::NoEffect(_) => sent = Sent::Dropped,
            SubmitResult::Uncertain | SubmitResult::Busy => sent = Sent::Retained(submission.id),
            SubmitResult::Reconcile => {
                return Err(MoneyCommitError::Take(
                    "the store left the take for reconciliation".into(),
                ))
            }
        }
    }
    Err(MoneyCommitError::Take(
        "undecided after every attempt".into(),
    ))
}

/// Whether a tail carries selected money (decision (a): refused alone, never written).
fn selected(tail: &MoneyTail) -> bool {
    tail.meters().any(|(identity, delta)| {
        identity.role.is_some()
            || delta
                .pricing
                .as_ref()
                .is_some_and(MeteringPricingV1::has_fee_evidence)
    })
}

/// The digest a watermark carries: the node, the sequence, the previous digest and every predicate
/// and row the batch writes, in order. Deterministic: the same batch over the same totals gives the
/// same digest. It is taken over the rows' values, so it is a [`SecretDigest`] (PM ruling
/// 2026-11-17); its bytes leave it only into the watermark row that carries them.
fn batch_digest(
    node: u64,
    previous: &Watermark,
    seq: u64,
    predicates: &[(Address, Expect)],
    puts: &[(Address, Secret<Vec<u8>>)],
) -> SecretDigest {
    let seal = crate::seal::lend();
    let mut hash = Sha256::new();
    hash.update(MONEY_WATERMARK.0);
    hash.update(node.to_be_bytes());
    hash.update(seq.to_be_bytes());
    hash.update(previous.digest);
    for (address, expect) in predicates {
        hash.update(address.namespace);
        push_part(&mut hash, &address.key);
        match expect {
            Expect::Absent => hash.update([0u8]),
            Expect::Exact(value) => {
                hash.update([1u8]);
                push_part(&mut hash, value);
            }
        }
    }
    for (address, value) in puts {
        hash.update(address.namespace);
        push_part(&mut hash, &address.key);
        push_part(&mut hash, value.expose(&seal));
    }
    hash.finalize_secret()
}

fn push_part(hash: &mut Sha256, part: &[u8]) {
    hash.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
    hash.update(part);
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

/// The sealed row Puts of one node, each at its address.
type NodeRowPuts = Vec<(Address, Secret<Vec<u8>>)>;

/// PURE: this node's own usage and metering row Puts for a folded batch over its committed
/// totals, and the totals they write. No predicate.
fn own_rows(
    node: u64,
    batch: &MoneyBatch,
    own: &OwnTotals,
) -> Result<(NodeRowPuts, OwnTotals), MoneyCommitError> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "batch writer tick only (MoneyWriter::tick, one candidate per tick, never per request): one row per own cell and meter of the batch, which is sized under CoreStore::request_bound"
        )
    )]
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
#[cfg(not(busbar_loom_models))]
#[path = "tests/commit_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/commit_latch_reload_tests.rs"]
mod latch_reload_tests;
