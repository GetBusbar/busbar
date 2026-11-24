// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One host-owned original-frame reservation lane for a native node journal.
//! Staging is memory-only. Only confirm/flush returning Ok proves Applied under
//! the configured backend's declared durability; an ephemeral backend remains
//! explicitly ephemeral after Applied.

use super::base::Pins;
use super::*;
use busbar_kernel_wal::{Entry, RecordClass};
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;

#[path = "conditional.rs"]
mod conditional;
pub use conditional::{ConditionalAppend, ConditionalOutcome};
#[path = "cut.rs"]
mod cut;
pub use cut::{CutProgress, JournalCut};

#[derive(Debug, Clone, Copy)]
pub struct BufferBudget {
    pub records: usize,
    pub bytes: usize,
}

/// M16: what one journal record adds to a `commit` request above its value bytes, bounded: its PREDICATE
/// (record head, `PredicateRec`, key) and its MUTATION (record head, `MutationRec`, key, padding), with room for
/// an audit head sample beside it.
pub const COMMIT_RECORD_HEADROOM: usize = 512;
/// M16: the fixed parts of an append candidate: CAND_HEAD, the fences, the head and owner rows, the audit tip and
/// RESULT.
pub const COMMIT_FIXED_HEADROOM: usize = 64 * 1024;

/// M16 (designer 1A CHANGE 2): the smallest request bound a store may declare. Below it the journal is refused when
/// it opens, at boot, by name ([`RuntimeError::CommitBoundTooSmall`]), instead of refusing every record for ever:
/// [`COMMIT_FIXED_HEADROOM`] plus room, at any core sizing, for one record of the largest money tail core writes
/// (`governance::batch::tail::MAX_TAIL_BYTES`, 64 KiB) with its header and encoding headroom. The clamp spends at
/// most half the room above the fixed headroom on record headroom, so 256 KiB leaves at least 96 KiB of value
/// bytes for one group. Every store plugin this release ships declares 16 MiB.
pub const MIN_COMMIT_BOUND: usize = 256 * 1024;

/// M16: `limits` sized under the store's declared request bound (`PersistenceBackend::max_commit_bytes`), so a
/// group of `scan_items` records of `scan_bytes` value bytes, with their encoding headroom and the fixed parts of
/// a candidate, fits what the store accepts and is never refused `Overloaded` for its size. `scan_items` is
/// lowered only when the bound cannot hold that many records' headroom. No bound: `limits` unchanged.
#[must_use]
pub fn within_commit_bound(
    limits: crate::persistence::facade::Limits,
    bound: Option<usize>,
) -> crate::persistence::facade::Limits {
    let Some(bound) = bound else {
        return limits;
    };
    let room = bound.saturating_sub(COMMIT_FIXED_HEADROOM);
    let scan_items = limits
        .scan_items
        .min((room / (2 * COMMIT_RECORD_HEADROOM)).max(1));
    let scan_bytes = limits
        .scan_bytes
        .min(room.saturating_sub(scan_items.saturating_mul(COMMIT_RECORD_HEADROOM)));
    crate::persistence::facade::Limits {
        scan_items,
        scan_bytes,
        ..limits
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeError {
    Invalid,
    Budget,
    Authority,
    Corrupt,
    Pending,
    /// Native replay can no longer resolve the retained original automatically.
    Reconcile,
    Conflict,
    Closed,
    Backend(Failure),
    /// The rows asked for were cut below this Ephemeral journal's replay base (SEALING-FIX §3.9):
    /// unavailable, never corrupt. A same-holder re-take of a cut journal is refused with it.
    Truncated,
    /// M16: the store declares a request bound below [`MIN_COMMIT_BOUND`]: no record could be
    /// committed under it, so the journal is not opened (a boot refusal, never a permanent stall).
    CommitBoundTooSmall {
        declared: usize,
        minimum: usize,
    },
}
impl From<Error> for RuntimeError {
    fn from(error: Error) -> Self {
        match error {
            Error::Truncated => Self::Truncated,
            // A walk that kept meeting cuts is retried as any busy store is.
            Error::Rebased | Error::Busy => Self::Pending,
            Error::Budget | Error::Overflow => Self::Budget,
            Error::Authority => Self::Authority,
            Error::Invalid => Self::Invalid,
            Error::Backend(error) => Self::Backend(error),
            Error::Access(AccessError::Closed) => Self::Closed,
            Error::Access(AccessError::Overloaded) => Self::Budget,
            Error::Access(AccessError::Backend(error)) => Self::Backend(error),
            Error::Access(AccessError::Authority) => Self::Authority,
            _ => Self::Corrupt,
        }
    }
}

/// Exact originals retained before the first asynchronous crossing. The local
/// ticket is queue custody only, never a journal sequence or durable receipt.
pub struct StagedRun {
    owner: Arc<()>,
    ticket: u64,
    records: Arc<[Record]>,
    /// The chain hash this process sealed for each record, in order (SHUTDOWN-HANG F1).
    hashes: Arc<[[u8; 32]]>,
    bytes: usize,
    /// On an Ephemeral journal, the hold on this run's rows taken where its seqs were reserved
    /// (SEALING-FIX §3.9 floor (d)): no cut passes them while any handle to the run lives. One pin
    /// at the run's first seq covers every row of it, the floor being a minimum.
    pin: Option<Pin>,
}
impl StagedRun {
    pub fn records(&self) -> &[Record] {
        &self.records
    }
    /// Another hold on this run's rows that outlives the run (§3.9 floor (d)), for a caller that
    /// keeps naming them after `confirm` (`carried`). `None` on a journal that is never cut.
    #[must_use]
    pub fn pin(&self) -> Option<Pin> {
        self.pin.clone()
    }
    /// The evidence this process holds for each original of the run: its sequence and the chain
    /// hash it sealed. It is evidence of a journal original only once `confirm` returned Ok.
    pub fn carried(&self) -> impl Iterator<Item = Carried> + '_ {
        self.records
            .iter()
            .zip(self.hashes.iter())
            .map(|(record, hash)| Carried {
                seq: record.node_seq,
                hash: *hash,
            })
    }
}

/// What this process holds for one of its own originals (SHUTDOWN-HANG F1): the sequence it sealed
/// and the chain hash of those exact bytes. A record read back against it is that original, or the
/// read is refused as `Corrupt`. RAM only; never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carried {
    pub seq: u64,
    pub hash: [u8; 32],
}

/// A group submitted to the store: the proof it was appended under and how
/// many pending runs (from the front) it covers. Set only on the front entry
/// and kept until the group resolves, so a retry after an uncertain outcome
/// or a cancelled driver replays exactly the same records under the same
/// proof (the store's logical claim is keyed by node, digest over both).
struct Attempt {
    proof: Arc<VerifiedHead>,
    runs: usize,
    /// The head and original-byte seal the group produces if it applies, computed once before
    /// its first submit (SHUTDOWN-HANG H3): a confirmation accepts this head while the group is
    /// in flight, and Applied publishes it without walking the group again.
    next: Head,
    records_seal: [u8; 32],
    /// The retained audit head change the group commits with its rows (audit_heads), computed
    /// with `next` and pinned with it, so a retry carries the same anchors.
    heads: Option<Arc<super::audit_heads::Advance>>,
}

/// The head and original-byte seal after `group`'s records, appended in order to `head`/`seal`,
/// each record folded into the retained audit heads as it is walked.
fn walk_group(
    node: u64,
    mut head: Head,
    mut seal: [u8; 32],
    group: &[Arc<StagedRun>],
    heads: &mut super::audit_heads::Fold,
) -> std::result::Result<(Head, [u8; 32]), RuntimeError> {
    for original in group.iter().flat_map(|run| run.records.iter()) {
        let record = checked_record(node, &original.body, head).map_err(RuntimeError::from)?;
        heads.record(&record).map_err(RuntimeError::from)?;
        head = advance(head, &record).map_err(RuntimeError::from)?;
        seal = super::extend_records_seal(seal, &original.body);
    }
    Ok((head, seal))
}

/// The selected-row change a domain owner asks `change_live` to make (a guarded selection; a
/// delete, or several rows at once, go through `change_rows_live`).
pub(crate) enum LiveChange<'a> {
    Select {
        selection: Selection,
        guards: &'a [Predicate],
    },
}

/// `prior` must be a prefix of `current`: same dataset, node and owner, and
/// no later sequence.
fn prefix_of(
    prior: &VerifiedHead,
    current: &VerifiedHead,
) -> std::result::Result<(), RuntimeError> {
    if prior.dataset != current.dataset
        || prior.node != current.node
        || prior.owner != current.owner
        || prior.head.sequence > current.head.sequence
    {
        return Err(RuntimeError::Authority);
    }
    Ok(())
}

/// The group the next append carries: the verified head it extends (its proof), its runs, the head it
/// lands at, its records seal and the retained audit head change it commits.
type Group = (
    Arc<VerifiedHead>,
    Vec<Arc<StagedRun>>,
    Head,
    [u8; 32],
    Option<Arc<super::audit_heads::Advance>>,
);

struct PendingRun {
    run: Arc<StagedRun>,
    attempt: Option<Attempt>,
    /// The audit line this run carries, if it is one (§3.9: the boundary's audit tail).
    line: Option<AuditTail>,
}
/// An in-process read index over this owner's verified, Applied rows. Callbacks are
/// synchronous and may not call back into the journal.
pub trait RecordIndex: Send + Sync {
    fn applied(&self, record: &JournalRecord);
    /// Publish the indexed end only after every original of this Applied group was delivered.
    fn indexed_through(&self, through: u64);
    fn invalid(&self);
    fn cut(&self, through: u64, tail: AuditTail);
}

struct State {
    indices: Vec<std::sync::Weak<dyn RecordIndex>>,
    accepting: bool,
    verified: Arc<VerifiedHead>,
    reserved: Head,
    next_ticket: u64,
    completed: u64,
    pending: VecDeque<PendingRun>,
    records: usize,
    bytes: usize,
    failed: Option<RuntimeError>,
    conditional: Option<conditional::Slot>,
    /// Where each frame of this node's journal sits: `(first_ordinal, first_sequence)` per run of
    /// contiguous sequences, built by the open replay (one segment per custody bridge, usually
    /// one). Live appends are contiguous, so the last segment covers them (W1 step 2).
    seq_map: Vec<(u64, u64)>,
    /// The Ephemeral journal cut's state (SEALING-FIX §3.9); unused on a journal never cut.
    cut: cut::CutState,
    /// The root's audit flusher has not committed for longer than its stall limit (design 2,
    /// A8). Set and cleared only by that flusher ([`RuntimeJournal::set_flusher_stalled`]).
    flusher_stalled: bool,
    /// The node's retained audit head checkpoint as the Store holds it after the last Applied
    /// append (audit_heads); `None` before the first audit line.
    heads: Option<super::audit_heads::Current>,
}

/// Why a journal cannot record money now.
enum Refusal {
    Closed,
    Failed(RuntimeError),
    Conditional,
    Full,
    /// Judged last: the flusher's own staging check ([`RuntimeJournal::refuses_staging`]) skips
    /// it, so the flusher's report never stops its own recovery.
    Stalled,
}

impl State {
    fn active_indices(&mut self) -> Vec<Arc<dyn RecordIndex>> {
        self.indices.retain(|index| index.strong_count() != 0);
        self.indices
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .collect()
    }

    /// The one place every cause of a money refusal lives. The locked report
    /// ([`RuntimeJournal::refuses_money`]) and the request path's flag
    /// ([`RuntimeJournal::admits_money`], mirrored by [`RuntimeJournal::mark`]) both read it,
    /// so a new cause (a stalled flusher) is one more field of `State` and one more arm here.
    fn refusal(&self, budget: &BufferBudget) -> Option<Refusal> {
        if !self.accepting {
            return Some(Refusal::Closed);
        }
        if let Some(error) = self.failed {
            return Some(Refusal::Failed(error));
        }
        if self.conditional.is_some() {
            return Some(Refusal::Conditional);
        }
        if self.records >= budget.records || self.bytes >= budget.bytes {
            return Some(Refusal::Full);
        }
        self.flusher_stalled.then_some(Refusal::Stalled)
    }
}

/// Publication progress mirrored from `State` for confirm waiters, so a
/// confirm whose own ticket is already applied never queues behind the driver
/// that is committing later tickets.
#[derive(Debug, Clone, Copy, Default)]
struct Progress {
    completed: u64,
    failed: Option<RuntimeError>,
}

pub struct RuntimeJournal {
    owner: Arc<()>,
    store: Arc<CoreStore>,
    node: u64,
    budget: BufferBudget,
    /// M16: core's limits sized under the store's declared request bound ([`within_commit_bound`]),
    /// decided ONCE when this journal opened (the bound is fixed per store instance): every staged run
    /// and group is sized by this one value, never re-derived on the request path.
    commit_limits: crate::persistence::facade::Limits,
    state: Mutex<State>,
    /// Unix ms `state.refusal(..)` became `Some`, 0 while it is `None`; stored under the `state`
    /// lock by every change that can move it ([`Self::mark`]), so the request path reads it with
    /// one load and no lock.
    refusing_ms: std::sync::atomic::AtomicU64,
    driving: tokio::sync::Mutex<()>,
    progress: tokio::sync::watch::Sender<Progress>,
    /// Confirmations that fell back to the publication driver (SHUTDOWN-HANG F1, counted).
    lane_fallbacks: std::sync::atomic::AtomicU64,
    /// Groups the store refused with no effect (`Refused` or `Overloaded` on a first send: a
    /// capacity refusal, or a candidate above the store's accepted size). A store accepting less
    /// than it declares stalls the journal on such a group; it is counted and alarmed (AF2 F1).
    refused_groups: std::sync::atomic::AtomicU64,
    /// Whether the current run of such refusals was logged (cleared by the next Applied group).
    refusal_logged: AtomicBool,
    /// `Some` only on an Ephemeral journal, the only kind a cut ever touches (§3.9 floor (d)).
    pins: Option<Arc<Pins>>,
    /// Whether the one [`JournalCut`] has been handed out.
    cut_taken: AtomicBool,
    /// Lookups of a live original that fell below the replay base; a pin invariant violation.
    locate_truncated: std::sync::atomic::AtomicU64,
    /// Test probe: acquisitions of the publication driver, the journal lane (SHUTDOWN-HANG 8.3).
    #[cfg(test)]
    lane_holds: std::sync::atomic::AtomicU64,
}
/// The store already accepted these originals. Index failure invalidates that view alone.
fn update_indices<'a>(
    indices: &[Arc<dyn RecordIndex>],
    originals: impl Iterator<Item = &'a Record>,
    through: u64,
) {
    if indices.is_empty() {
        return;
    }
    for original in originals {
        let Ok(row) = JournalRecord::decode(&original.body) else {
            for index in indices {
                index.invalid();
            }
            return;
        };
        for index in indices {
            index.applied(&row);
        }
    }
    for index in indices {
        index.indexed_through(through);
    }
}

impl RuntimeJournal {
    /// The journal's state lock. One journal per node, taken by every core's seal and by the
    /// pulse: each take is counted as shared work (`work_count`, test builds only).
    fn held_state(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, State>> {
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
        self.state.lock()
    }

    /// Root constructs exactly one shared owner and passes this same Arc to
    /// audit, amendment, recovery and checkpoint services for this node.
    pub async fn open(
        store: Arc<CoreStore>,
        node: u64,
        budget: BufferBudget,
    ) -> std::result::Result<Arc<Self>, RuntimeError> {
        if budget.records == 0 || budget.bytes == 0 {
            return Err(RuntimeError::Invalid);
        }
        // M16: the declared bound is fixed per store instance: decided here, once. A bound that
        // cannot hold one record refuses the store now, at boot, by name (designer 1A CHANGE 2):
        // boot answers "native journal admission refused: CommitBoundTooSmall { declared, minimum }".
        let declared_bound = store.request_bound();
        if let Some(declared) = declared_bound.filter(|&declared| declared < MIN_COMMIT_BOUND) {
            return Err(RuntimeError::CommitBoundTooSmall {
                declared,
                minimum: MIN_COMMIT_BOUND,
            });
        }
        let commit_limits = within_commit_bound(store.limits(), declared_bound);
        let journal = StoreJournal::new(&store, node).map_err(RuntimeError::from)?;
        let ephemeral =
            store.info().durability == busbar_contract::persistence::Durability::Ephemeral;
        let mut replay = journal
            .historical_replay()
            .await
            .map_err(RuntimeError::from)?;
        // Taking a node rebuilds from every row (`build_on_store`), so a journal a cut has moved
        // the base of is refused (SEALING-FIX §3.9 "The re-take"); product code never re-takes
        // in-process, and an Ephemeral store's data ends with its process.
        if replay.floor > 0 {
            return Err(RuntimeError::Truncated);
        }
        let mut seq_map: Vec<(u64, u64)> = Vec::new();
        let mut cut = if ephemeral {
            cut::CutState::ephemeral()
        } else {
            cut::CutState::default()
        };
        let mut ordinal = 0u64;
        let mut previous: Option<u64> = None;
        // The retained audit heads the complete journal implies (audit_heads::open checks the
        // Store's against them, or backfills them).
        let mut heads = super::audit_heads::Fold::new(node, None);
        while let Some(record) = replay.next().await.map_err(RuntimeError::from)? {
            ordinal = ordinal.checked_add(1).ok_or(RuntimeError::Budget)?;
            if previous.and_then(|seq| seq.checked_add(1)) != Some(record.node_seq) {
                seq_map.try_reserve(1).map_err(|_| RuntimeError::Budget)?;
                seq_map.push((ordinal, record.node_seq));
            }
            previous = Some(record.node_seq);
            let Ok(frame) = JournalRecord::decode(&record.body) else {
                continue;
            };
            if ephemeral && frame.class == RecordClass::Bootstrap {
                cut.note_kept(&record);
            }
            heads.record(&frame).map_err(RuntimeError::from)?;
        }
        let proof = replay.finish().map_err(RuntimeError::from)?;
        journal
            .confirm_owned(&proof)
            .await
            .map_err(RuntimeError::from)?;
        let heads = super::audit_heads::open(&journal, &proof, heads)
            .await
            .map_err(RuntimeError::from)?;
        let reserved = proof.head;
        Ok(Arc::new(Self {
            owner: Arc::new(()),
            store,
            node,
            budget,
            commit_limits,
            state: Mutex::new(State {
                indices: Vec::new(),
                accepting: true,
                verified: Arc::new(proof),
                reserved,
                next_ticket: 1,
                completed: 0,
                pending: VecDeque::new(),
                records: 0,
                bytes: 0,
                failed: None,
                conditional: None,
                seq_map,
                cut,
                flusher_stalled: false,
                heads,
            }),
            // A fresh state accepts, has not failed, holds no conditional slot and no record
            // (the budget is nonzero above): it admits money.
            refusing_ms: std::sync::atomic::AtomicU64::new(0),
            driving: tokio::sync::Mutex::new(()),
            progress: tokio::sync::watch::Sender::new(Progress::default()),
            lane_fallbacks: std::sync::atomic::AtomicU64::new(0),
            refused_groups: std::sync::atomic::AtomicU64::new(0),
            refusal_logged: AtomicBool::new(false),
            pins: ephemeral.then(|| Arc::new(Pins::default())),
            cut_taken: AtomicBool::new(false),
            locate_truncated: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            lane_holds: std::sync::atomic::AtomicU64::new(0),
        }))
    }

    /// The root's audit flusher reports whether its last good commit is older than its stall
    /// limit (design 2, A8). While set, [`RuntimeJournal::admits_money`] is false: a billable open
    /// is answered with the "cannot record" refusal instead of growing what cannot be committed.
    /// Set under the state lock and mirrored into the one flag by [`Self::mark`].
    pub fn set_flusher_stalled(&self, stalled: bool) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if state.flusher_stalled != stalled {
            state.flusher_stalled = stalled;
            self.mark(&state);
        }
    }

    /// Mirror `completed` and `failed` to confirm waiters. Called with `state`
    /// still locked, so the watch is never behind `state` by more than one publish.
    fn publish(&self, state: &State) {
        self.mark(state);
        let (completed, failed) = (state.completed, state.failed);
        self.progress.send_modify(|progress| {
            progress.completed = completed;
            progress.failed = failed;
        });
    }

    /// Mirror whether `state` refuses money into `refusing_ms`. Called with `state` still locked
    /// after every change to `accepting`, `failed`, `conditional`, `records` or `bytes` (directly,
    /// or through [`Self::publish`]), so the last store always describes the last change.
    /// The clock is read only on the edge where the refusal begins.
    fn mark(&self, state: &State) {
        let refusing = state.refusal(&self.budget).is_some();
        let since = self.refusing_ms.load(std::sync::atomic::Ordering::Relaxed);
        if refusing == (since != 0) {
            return;
        }
        let next = if refusing {
            crate::store::now_ms().max(1)
        } else {
            0
        };
        self.refusing_ms
            .store(next, std::sync::atomic::Ordering::Relaxed);
    }

    /// Record a sticky failure and publish it to every confirm waiter.
    fn fail(&self, state: &mut State, error: RuntimeError) -> RuntimeError {
        state.failed = Some(error);
        self.publish(state);
        error
    }

    /// The sticky custody failure, if any: exactly the error a drive would
    /// return first. O(1); never drives, waits for or retries a held run.
    pub fn failed(&self) -> Option<RuntimeError> {
        self.state
            .lock()
            .map_or(Some(RuntimeError::Corrupt), |state| state.failed)
    }

    pub fn node(&self) -> u64 {
        self.node
    }
    /// The configured Store's acknowledgement guarantee, independent of this
    /// owner's temporary memory staging. Ephemeral Applied is not crash-durable.
    pub fn durability(&self) -> busbar_contract::persistence::Durability {
        self.store.info().durability
    }
    /// Display/cursor boundary, including memory-only reservations. It is never
    /// used as a durable receipt or as a replacement for a completed proof.
    pub fn next_seq(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .reserved
            .sequence
            .saturating_add(1)
    }
    pub(crate) fn store(&self) -> &Arc<CoreStore> {
        &self.store
    }
    /// Check attachment identity for a root-owned shutdown proof. This grants
    /// no writer authority and does not replace native admission verification.
    pub fn is_bound_to(&self, store: &Arc<CoreStore>) -> bool {
        Arc::ptr_eq(&self.store, store)
    }
    pub fn pending_records(&self) -> usize {
        self.held_state().map_or(usize::MAX, |state| state.records)
    }
    /// Permanently stop new memory reservations before the final shutdown
    /// drain. Existing originals and exact native attempts remain confirmable.
    pub fn stop_staging(&self) -> std::result::Result<(), RuntimeError> {
        let mut state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
        state.accepting = false;
        self.mark(&state);
        Ok(())
    }
    /// Inspect this owner's cached Applied confirmation for an opaque run.
    /// This is useful for releasing abandoned waiter custody after a later
    /// flush confirms its prefix; it never initiates or replans a write.
    pub fn is_confirmed(&self, run: &Arc<StagedRun>) -> std::result::Result<bool, RuntimeError> {
        if !Arc::ptr_eq(&self.owner, &run.owner) {
            return Err(RuntimeError::Authority);
        }
        let state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
        Ok(run.ticket <= state.completed)
    }
    /// Admission backpressure never discards a queued original or interprets a
    /// pending native attempt as durable acceptance.
    /// One settle tick of the store's slot queue: resubmit at most `SETTLE_PER_TICK`
    /// in-doubt attempts no waiter drives, then report the `busbar_store_slots` states.
    /// Independent of `flush`, so a stalled store never blocks the journal flush.
    pub async fn settle_store(
        &self,
    ) -> std::result::Result<crate::persistence::facade::SlotStates, AccessError> {
        self.store
            .settle_in_doubt(crate::persistence::facade::SETTLE_PER_TICK)
            .await?;
        // DES-264: open the next receipt generation in the background and sweep drained ones.
        // A failed step leaves its custody retained for the next tick; the slot report stands.
        if let Err(error) = self.store.maintain_record_ops().await {
            tracing::warn!(
                ?error,
                "receipt generation maintenance did not finish this tick"
            );
        }
        self.store.slot_states()
    }

    pub fn refuses_money(&self) -> Option<String> {
        self.refusal_reason(true)
    }

    /// Unix ms the refusal [`Self::refuses_money`] states began, while it stands: the earlier of
    /// the store's slot queue filling and this journal's own refusal (its stall report counted).
    #[must_use]
    pub fn refuses_money_since_ms(&self) -> Option<u64> {
        let own = Some(self.refusing_ms.load(std::sync::atomic::Ordering::Relaxed))
            .filter(|since| *since != 0);
        match (self.store.exhausted_since_ms(), own) {
            (Some(store), Some(own)) => Some(store.min(own)),
            (store, own) => store.or(own),
        }
    }

    /// Whether this journal refuses to stage now, judged without the flusher's own stall report:
    /// the flusher asks this before it stages, so its report never stops its own recovery.
    pub fn refuses_staging(&self) -> Option<String> {
        self.refusal_reason(false)
    }

    fn refusal_reason(&self, stalled_counts: bool) -> Option<String> {
        // One relaxed load: the store's slot queue is full (STORE_INFLIGHT_EXHAUSTED).
        if self.store.exhausted() {
            return Some("store in-flight queue exhausted".into());
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        Some(match state.refusal(&self.budget)? {
            Refusal::Closed => "native journal staging is closed".into(),
            Refusal::Failed(error) => format!("native journal custody failed: {error:?}"),
            Refusal::Conditional => "native journal conditional publication is pending".into(),
            Refusal::Full => "native journal custody buffer is full".into(),
            Refusal::Stalled if stalled_counts => {
                "audit records have not been committed within the stall limit".into()
            }
            Refusal::Stalled => return None,
        })
    }

    /// The request path's money check: whether this journal can record money now. Two relaxed
    /// loads and nothing else (no lock, no reference count, no allocation): the flag
    /// [`Self::mark`] keeps equal to [`Self::refuses_money`]'s locked answer, and the store's
    /// own exhaustion flag. A momentarily stale `true` admits a request whose staging still
    /// re-checks every cause under the lock.
    #[inline]
    pub fn admits_money(&self) -> bool {
        self.refusing_ms.load(std::sync::atomic::Ordering::Relaxed) == 0 && !self.store.exhausted()
    }

    /// Read a whole verified native selected history within an explicit host
    /// memory budget. Neither pending staged originals nor future appends can
    /// be mistaken for records in this selected immutable prefix.
    pub async fn read_records(
        &self,
        budget: BufferBudget,
    ) -> std::result::Result<Vec<JournalRecord>, RuntimeError> {
        self.read_node_records(self.node, budget).await
    }

    /// Subscribe before the boot replay. Rows that cross both paths have the same
    /// sequence and digest. A cut observed during the walk supersedes older rows.
    pub async fn indexed_records(
        &self,
        budget: BufferBudget,
        index: Arc<dyn RecordIndex>,
    ) -> std::result::Result<Vec<JournalRecord>, RuntimeError> {
        let floor = {
            let mut state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
            state.indices.retain(|index| index.strong_count() > 0);
            state.indices.push(Arc::downgrade(&index));
            state.cut.index_floor()
        };
        if let Some((seq, tail)) = floor {
            index.cut(seq, tail);
        }
        let rows = self.read_records(budget).await?;
        for row in &rows {
            index.applied(row);
        }
        if let Some(last) = rows.last() {
            index.indexed_through(last.node_seq);
        }
        Ok(rows)
    }
    /// Read the authoritative retention floor even while a cut notification is being delivered.
    pub fn index_floor(&self) -> std::result::Result<Option<(u64, AuditTail)>, RuntimeError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| RuntimeError::Corrupt)?
            .cut
            .index_floor())
    }

    pub async fn confirm_index_owner(&self) -> std::result::Result<(), RuntimeError> {
        self.confirm_with(&[]).await
    }

    /// One original by the sequence and chain digest established in the index.
    pub async fn indexed_record(
        &self,
        carried: Carried,
        expected_bytes: usize,
    ) -> std::result::Result<JournalRecord, RuntimeError> {
        let proof = self.live_head()?;
        let ordinal = self.locate(&proof, carried.seq)?;
        let journal = StoreJournal::new(&self.store, self.node).map_err(RuntimeError::from)?;
        let (frame, _) = journal
            .original_at(ordinal, Some(expected_bytes))
            .await
            .map_err(RuntimeError::from)?;
        if frame.node_seq != carried.seq || frame.hash != carried.hash {
            return Err(RuntimeError::Corrupt);
        }
        Ok(frame)
    }

    /// Enumerate the complete registered node inventory. This grants no writer
    /// ownership over another node and never opens a legacy Store reader.
    pub async fn registered_nodes(&self) -> std::result::Result<Vec<u64>, RuntimeError> {
        let registry = crate::persistence::boot_identity::BootIdentity::new(self.store.clone())
            .map_err(|_| RuntimeError::Corrupt)?;
        let mut nodes: Vec<_> = registry
            .registered()
            .await
            .map_err(|_| RuntimeError::Corrupt)?
            .into_iter()
            .map(|(_, node)| node)
            .collect();
        nodes.push(self.node);
        nodes.sort();
        nodes.dedup();
        Ok(nodes)
    }

    /// Historical read-only proof for any registered node. No confirm_owned or
    /// handover is issued; foreign writer custody remains unchanged.
    pub async fn read_node_records(
        &self,
        node: u64,
        budget: BufferBudget,
    ) -> std::result::Result<Vec<JournalRecord>, RuntimeError> {
        Ok(self.read_node_walk(node, budget).await?.rows)
    }

    /// [`Self::read_node_records`] with the base's kept copies (SEALING-FIX §3.9 "Kept rows
    /// first"): `kept` is context only (a `Bootstrap` copy sets `keyed` exactly as the row would)
    /// and is empty without a base; `rows` are the verified rows after the base. One walk, which
    /// restarts from a newer base when a cut passes it.
    pub async fn read_node_walk(
        &self,
        node: u64,
        budget: BufferBudget,
    ) -> std::result::Result<NodeRecords, RuntimeError> {
        let journal = StoreJournal::new(&self.store, node).map_err(RuntimeError::from)?;
        let (walked, _) = journal
            .walk_from_base(
                |base_tail| {
                    (
                        NodeRecords {
                            base_tail,
                            ..NodeRecords::default()
                        },
                        0usize,
                    )
                },
                |(records, bytes): &mut (NodeRecords, usize), original, kept| {
                    let decoded =
                        JournalRecord::decode(&original.body).map_err(|_| Error::Corrupt)?;
                    if kept {
                        records.kept.push(decoded);
                        return Ok(());
                    }
                    *bytes = bytes
                        .checked_add(original.body.len())
                        .ok_or(Error::Budget)?;
                    if records.rows.len() >= budget.records || *bytes > budget.bytes {
                        return Err(Error::Budget);
                    }
                    records.rows.try_reserve(1).map_err(|_| Error::Budget)?;
                    records.rows.push(decoded);
                    Ok(())
                },
            )
            .await
            .map_err(RuntimeError::from)?;
        Ok(walked.0)
    }

    /// THE RETAINED AUDIT ANCHORS (audit-chain-digest-v4 §6): this node's permanent hourly head
    /// samples and its tip, read back from the Store under the publication driver, so no append
    /// moves the checkpoint between its read and its samples'. Independent of the journal
    /// records: a record that does not decode, or was cut, keeps its anchor. Boot reads it once.
    pub async fn audit_heads(
        &self,
    ) -> std::result::Result<busbar_kernel_audit::HeadHistory, RuntimeError> {
        let _driver = self.lane().await;
        let current = {
            let state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
            if let Some(error) = state.failed {
                return Err(error);
            }
            state.heads.clone()
        };
        super::audit_heads::load(&self.store, self.node, current.as_ref())
            .await
            .map_err(RuntimeError::from)
    }

    /// Synchronous hot sealing reserves one node's original sequence/hash chain.
    /// It neither submits nor acknowledges persistence. The caller must await
    /// confirm before publishing a dependent durable result.
    pub fn stage_run(
        &self,
        entries: &[Entry],
    ) -> std::result::Result<Arc<StagedRun>, RuntimeError> {
        self.stage(entries, None)
    }

    /// [`Self::stage_run`] for a run whose first record carries the audit line `(chain_seq, fp)`
    /// (SEALING-FIX §3.9): the line's `node_seq` is the seq reserved here, and once its group is
    /// Applied it becomes the journal's audit tail, which a cut writes into the base.
    pub fn stage_audit_run(
        &self,
        entries: &[Entry],
        chain_seq: u64,
        fp: [u8; 32],
    ) -> std::result::Result<Arc<StagedRun>, RuntimeError> {
        self.stage(entries, Some((chain_seq, fp)))
    }

    /// M16: the store's limits under its declared request bound ([`within_commit_bound`]): a staged run and a
    /// group are sized by these, so neither can exceed what the store accepts. Decided once, when this journal
    /// opened (the bound is fixed per store instance): a read of one field, never a re-derivation.
    #[must_use]
    pub fn commit_limits(&self) -> crate::persistence::facade::Limits {
        self.commit_limits
    }

    fn stage(
        &self,
        entries: &[Entry],
        line: Option<(u64, [u8; 32])>,
    ) -> std::result::Result<Arc<StagedRun>, RuntimeError> {
        let limits = self.commit_limits();
        if entries.is_empty() || entries.len() > limits.scan_items {
            return Err(RuntimeError::Budget);
        }
        let mut bytes = 0usize;
        for entry in entries {
            bytes = bytes
                .checked_add(entry.body.len())
                .and_then(|n| n.checked_add(busbar_kernel_wal::journal::JOURNAL_HEADER_BYTES))
                .ok_or(RuntimeError::Budget)?;
        }
        if bytes > limits.scan_bytes {
            return Err(RuntimeError::Budget);
        }
        let mut state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
        if !state.accepting {
            return Err(RuntimeError::Closed);
        }
        if let Some(error) = state.failed {
            return Err(error);
        }
        if state.conditional.is_some() {
            return Err(RuntimeError::Pending);
        }
        let next_records = state
            .records
            .checked_add(entries.len())
            .ok_or(RuntimeError::Budget)?;
        let next_bytes = state.bytes.checked_add(bytes).ok_or(RuntimeError::Budget)?;
        if next_records > self.budget.records || next_bytes > self.budget.bytes {
            return Err(RuntimeError::Budget);
        }
        let next_ticket = state
            .next_ticket
            .checked_add(1)
            .ok_or(RuntimeError::Budget)?;
        let mut head = state.reserved;
        let mut records = Vec::new();
        records
            .try_reserve_exact(entries.len())
            .map_err(|_| RuntimeError::Budget)?;
        let mut hashes = Vec::new();
        hashes
            .try_reserve_exact(entries.len())
            .map_err(|_| RuntimeError::Budget)?;
        for entry in entries {
            let record = super::recovery_hooks::seal_record(self.node, head, entry.clone())
                .map_err(RuntimeError::from)?;
            let decoded = decode_record(self.node, &record.body).map_err(RuntimeError::from)?;
            head = advance(head, &decoded).map_err(RuntimeError::from)?;
            hashes.push(decoded.hash);
            records.push(record);
        }
        state
            .pending
            .try_reserve(1)
            .map_err(|_| RuntimeError::Budget)?;
        let first = records.first().map_or(0, |record| record.node_seq);
        // Pinned in the critical section that reserves the seqs, before any group holding them
        // can apply (§3.9 floor (d)), so no row is ever cuttable unpinned.
        let pin = self.pins.as_ref().map(|pins| pins.pin(first));
        if self.pins.is_some() {
            for (entry, record) in entries.iter().zip(&records) {
                if entry.class == RecordClass::Bootstrap {
                    state.cut.note_kept(record);
                }
            }
        }
        let run = Arc::new(StagedRun {
            owner: self.owner.clone(),
            ticket: state.next_ticket,
            records: records.into(),
            hashes: hashes.into(),
            bytes,
            pin,
        });
        state.pending.push_back(PendingRun {
            run: run.clone(),
            attempt: None,
            line: line.map(|(chain_seq, fp)| AuditTail {
                chain_seq,
                node_seq: first,
                fp,
            }),
        });
        state.reserved = head;
        state.next_ticket = next_ticket;
        state.records = next_records;
        state.bytes = next_bytes;
        self.mark(&state);
        Ok(run)
    }

    /// One node's serial publication driver. Cancellation drops a waiter and
    /// leaves originals, selected proof, and CoreStore's exact attempt retained.
    pub async fn confirm(&self, run: &Arc<StagedRun>) -> std::result::Result<(), RuntimeError> {
        if !Arc::ptr_eq(&self.owner, &run.owner) {
            return Err(RuntimeError::Authority);
        }
        let mut progress = self.progress.subscribe();
        // An equal local ticket from another owner is not an ownership proof.
        let target = {
            let state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
            if run.ticket <= state.completed {
                return self.confirm_completed(run);
            }
            if !state
                .pending
                .iter()
                .any(|pending| Arc::ptr_eq(&pending.run, run))
            {
                return Err(RuntimeError::Authority);
            }
            run.ticket
        };
        // Lock order is not ticket order: a driver holding the lock for a later
        // ticket also applies this one. Return as soon as this ticket is applied
        // (or custody fails) instead of queueing for that driver's later commits.
        // A tokio Mutex waiter is cancel-safe, so the losing branch is dropped.
        tokio::select! {
            biased;
            failed = async {
                progress
                    .wait_for(|p| p.failed.is_some() || p.completed >= target)
                    .await
                    .map_or(Some(RuntimeError::Corrupt), |p| p.failed)
            } => {
                match failed {
                    Some(error) => Err(error),
                    None => self.confirm_completed(run),
                }
            }
            driver = self.lane() => self.drive_locked(&driver, target).await,
        }
    }

    fn confirm_completed(&self, run: &StagedRun) -> std::result::Result<(), RuntimeError> {
        // Completed evidence is validated from the original native journal by
        // callers after restart; in-process tickets additionally bind the owner.
        if run.records.iter().any(|record| record.node != self.node) {
            return Err(RuntimeError::Authority);
        }
        Ok(())
    }

    /// The ordinal of this node's frame `sequence` within a proof this owner verified, by
    /// arithmetic over the open replay's layout (W1 step 2). A proof of another dataset or node,
    /// or one longer than this owner's verified head, is refused; a sequence outside the proof or
    /// inside a bridged gap is invalid. A wrong ordinal can only fail closed: readers compare the
    /// frame's sequence and selections bind the exact frame body by predicate.
    pub(crate) fn locate(
        &self,
        proof: &VerifiedHead,
        sequence: u64,
    ) -> std::result::Result<u64, RuntimeError> {
        let state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
        if let Some(error) = state.failed {
            return Err(error);
        }
        let verified = &state.verified;
        if proof.dataset != verified.dataset
            || proof.node != verified.node
            || proof.head.count > verified.head.count
            || (proof.owner.is_some() && proof.owner != verified.owner)
        {
            return Err(RuntimeError::Authority);
        }
        if sequence == 0 || sequence > proof.head.sequence {
            return Err(RuntimeError::Invalid);
        }
        let segment = state
            .seq_map
            .partition_point(|&(_, first_sequence)| first_sequence <= sequence);
        let (first_ordinal, first_sequence) = *segment
            .checked_sub(1)
            .and_then(|index| state.seq_map.get(index))
            .ok_or(RuntimeError::Invalid)?;
        let ordinal = first_ordinal
            .checked_add(sequence - first_sequence)
            .ok_or(RuntimeError::Invalid)?;
        if state
            .seq_map
            .get(segment)
            .is_some_and(|&(next_ordinal, _)| ordinal >= next_ordinal)
            || ordinal == 0
            || ordinal > proof.head.count
        {
            return Err(RuntimeError::Invalid);
        }
        // A row at or below an Ephemeral journal's base was cut (SEALING-FIX §3.9): unavailable.
        if ordinal <= state.cut.base_count() {
            self.locate_truncated
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err(RuntimeError::Truncated);
        }
        Ok(ordinal)
    }

    /// Number of original lookups refused below the base (`locate_truncated`, test 30(c)).
    #[must_use]
    pub fn locate_truncated(&self) -> u64 {
        self.locate_truncated
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn flush(&self) -> std::result::Result<(), RuntimeError> {
        let target = {
            let state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
            if state.conditional.is_some() {
                // The root owner must install conditional canonical publication
                // before its barrier can be released; flush cannot invent it.
                return Err(RuntimeError::Pending);
            }
            state.next_ticket.saturating_sub(1)
        };
        self.drive_through(target).await
    }

    /// Confirm live admission of this owner for a read-only observation.
    ///
    /// This owner is the only writer of the node's selected head, and every
    /// append is serialised by the publication driver. Holding that driver fixes
    /// the head, so the owner's current verified head is checked against native
    /// custody and execution admission in one authoritative read.
    ///
    /// A `prior` proof of this node taken earlier in the same observation must
    /// be a prefix of the current verified head: same dataset, node and owner,
    /// and no later sequence. The originals appended after `prior` (only those)
    /// are then read and must link to it and reproduce this owner's verified
    /// head and original-byte seal exactly, so a forked, rewritten or damaged
    /// tail refuses. A cold cutover, fence or epoch change fails admission.
    pub(crate) async fn confirm_live_owned(
        &self,
        prior: Option<&VerifiedHead>,
    ) -> std::result::Result<(), RuntimeError> {
        let journal = StoreJournal::new(&self.store, self.node).map_err(RuntimeError::from)?;
        // The tail after `prior` is read outside the driver, so request-path
        // appends keep committing while it is checked (holding the driver here
        // would make every such append wait on this read, and an append the
        // read itself waits for would never land).
        let checked = match prior {
            Some(prior) => {
                let checked = self.live_head()?;
                prefix_of(prior, &checked)?;
                journal
                    .confirm_extends(prior, &checked)
                    .await
                    .map_err(RuntimeError::from)?;
                Some(checked)
            }
            None => None,
        };
        let _driver = self.lane().await;
        let verified = self.live_head()?;
        // Anything after `checked` is this owner's own Applied appends, each
        // verified as it was applied: the one writer vouches for them.
        if let Some(checked) = &checked {
            prefix_of(checked, &verified)?;
        }
        journal
            .confirm_owned(&verified)
            .await
            .map_err(RuntimeError::from)
    }

    /// The group the next append carries. A group that was submitted is pinned
    /// on the front entry and returned unchanged until it resolves; otherwise
    /// every contiguous pending run from the front joins, up to the store's
    /// own per-append limits (a single run always fits: `stage_run` checks it).
    fn take_group(
        state: &mut State,
        limits: crate::persistence::facade::Limits,
        node: u64,
    ) -> std::result::Result<Group, RuntimeError> {
        let verified = state.verified.clone();
        let front = state.pending.front().ok_or(RuntimeError::Corrupt)?;
        let pinned = front
            .attempt
            .as_ref()
            .map(|attempt| (attempt.next, attempt.records_seal, attempt.heads.clone()));
        let (proof, runs) = match &front.attempt {
            Some(attempt) => (attempt.proof.clone(), attempt.runs),
            None => {
                let (mut records, mut bytes, mut runs) = (0usize, 0usize, 0usize);
                for pending in &state.pending {
                    let next_records = records.saturating_add(pending.run.records.len());
                    let next_bytes = bytes.saturating_add(pending.run.bytes);
                    if runs > 0
                        && (next_records > limits.scan_items || next_bytes > limits.scan_bytes)
                    {
                        break;
                    }
                    (records, bytes, runs) = (next_records, next_bytes, runs + 1);
                }
                (verified, runs)
            }
        };
        if runs == 0 || runs > state.pending.len() {
            return Err(RuntimeError::Corrupt);
        }
        let group: Vec<Arc<StagedRun>> = state
            .pending
            .iter()
            .take(runs)
            .map(|pending| pending.run.clone())
            .collect();
        let (next, records_seal, heads) = match pinned {
            Some(pinned) => pinned,
            None => {
                let mut fold = super::audit_heads::Fold::new(node, state.heads.as_ref());
                let (next, records_seal) =
                    walk_group(node, proof.head, proof.records_seal, &group, &mut fold)?;
                let heads = fold
                    .finish(state.heads.as_ref())
                    .map_err(RuntimeError::from)?
                    .map(Arc::new);
                (next, records_seal, heads)
            }
        };
        state
            .pending
            .front_mut()
            .ok_or(RuntimeError::Corrupt)?
            .attempt = Some(Attempt {
            proof: proof.clone(),
            runs,
            next,
            records_seal,
            heads: heads.clone(),
        });
        Ok((proof, group, next, records_seal, heads))
    }

    /// Flush staged runs, then confirm this owner's live verified head against
    /// native custody and admission in one read while the driver is held. The
    /// head was built by the opening replay and extended only by this owner's
    /// Applied appends, so no history is replayed here.
    pub(crate) async fn live_proof(&self) -> std::result::Result<Arc<VerifiedHead>, RuntimeError> {
        let driver = self.lane().await;
        self.drive_locked(&driver, self.staged_target()?).await?;
        let verified = self.live_head()?;
        StoreJournal::new(&self.store, self.node)
            .map_err(RuntimeError::from)?
            .confirm_owned(&verified)
            .await
            .map_err(RuntimeError::from)?;
        Ok(verified)
    }

    /// Change a domain's selected row against originals of this node, built and
    /// submitted only while the publication driver is held, so no append can
    /// move the selected head between the proof and the CAS.
    ///
    /// `retained` is `Some` only when re-driving an earlier attempt: that exact
    /// proof is reused so the logical claim digest is unchanged. `None` uses
    /// the live head. `retain` is called exactly once, synchronously, under the
    /// driver, with the proof this call will CAS against, before any native
    /// claim; the caller stores it in its retained custody there. No journal
    /// replay runs: every original, before or after a chain discontinuity, is
    /// located by [`Self::locate`] over the open replay's segment map (W1).
    pub(crate) async fn change_live(
        &self,
        records: &[Record],
        change: LiveChange<'_>,
        retained: Option<Arc<VerifiedHead>>,
        retain: &(dyn Fn(&Arc<VerifiedHead>) + Send + Sync),
    ) -> std::result::Result<(Arc<VerifiedHead>, WriteResult), RuntimeError> {
        let journal = StoreJournal::new(&self.store, self.node).map_err(RuntimeError::from)?;
        let pre = self.live_head()?;
        let driver = self.lane().await;
        self.drive_locked(&driver, self.staged_target()?).await?;
        let proof = match retained {
            Some(proof) => proof,
            None => {
                let live = self.live_head()?;
                if !Arc::ptr_eq(&live, &pre) {
                    prefix_of(&pre, &live)?;
                }
                live
            }
        };
        let mut located = Vec::new();
        located
            .try_reserve_exact(records.len())
            .map_err(|_| RuntimeError::Budget)?;
        for record in records {
            located.push(self.locate(&proof, record.node_seq)?);
        }
        // Retain before any claim and before the first await below: every
        // later return or cancellation leaves the caller holding the exact
        // proof whose digest CoreStore may retain.
        retain(&proof);
        let LiveChange::Select { selection, guards } = change;
        let result = journal
            .change_selection_at(
                &proof,
                records,
                Some(located.as_slice()),
                selection,
                false,
                guards,
            )
            .await
            .map_err(RuntimeError::from)?;
        drop(driver);
        Ok((proof, result))
    }

    /// `change_live` for several rows of one namespace in one CAS (SHUTDOWN-HANG F3.1): the same
    /// driver, proof and `retain` rules, and every row's originals located in O(1) by
    /// [`Self::locate`]. One row is the same attempt as `change_live`'s selection or delete.
    pub(crate) async fn change_rows_live(
        &self,
        operation_id: [u8; 16],
        rows: &[RowChange<'_>],
        retained: Option<Arc<VerifiedHead>>,
        retain: &(dyn Fn(&Arc<VerifiedHead>) + Send + Sync),
    ) -> std::result::Result<(Arc<VerifiedHead>, WriteResult), RuntimeError> {
        let journal = StoreJournal::new(&self.store, self.node).map_err(RuntimeError::from)?;
        let pre = self.live_head()?;
        let driver = self.lane().await;
        self.drive_locked(&driver, self.staged_target()?).await?;
        let proof = match retained {
            Some(proof) => proof,
            None => {
                let live = self.live_head()?;
                if !Arc::ptr_eq(&live, &pre) {
                    prefix_of(&pre, &live)?;
                }
                live
            }
        };
        let mut located = Vec::new();
        located
            .try_reserve_exact(rows.iter().map(|row| row.records.len()).sum::<usize>())
            .map_err(|_| RuntimeError::Budget)?;
        for record in rows.iter().flat_map(|row| row.records) {
            located.push(self.locate(&proof, record.node_seq)?);
        }
        // Retain before any claim, as `change_live` does.
        retain(&proof);
        let result = journal
            .change_rows_at(&proof, operation_id, rows, &located)
            .await
            .map_err(RuntimeError::from)?;
        drop(driver);
        Ok((proof, result))
    }

    /// This owner's verified head right now, without the publication driver: a snapshot for
    /// locating its own originals, never a CAS predicate by itself.
    pub(crate) fn verified(&self) -> std::result::Result<Arc<VerifiedHead>, RuntimeError> {
        self.live_head()
    }

    /// Read-only view of ANOTHER node's journal (SHUTDOWN-HANG F1, R15). This node's own journal
    /// is refused: its proofs exist only under this owner.
    pub(crate) fn foreign(
        &self,
        node: u64,
    ) -> std::result::Result<super::ForeignJournal<'_>, RuntimeError> {
        if node == self.node {
            return Err(RuntimeError::Authority);
        }
        super::ForeignJournal::new(&self.store, node).map_err(RuntimeError::from)
    }

    /// This node's own journal, read cold: boot scans and hops with no carried evidence (R15).
    pub(crate) fn history(&self) -> std::result::Result<super::OwnHistory<'_>, RuntimeError> {
        super::OwnHistory::new(&self.store, self.node).map_err(RuntimeError::from)
    }

    /// Exact custody of `proof` of this node: H and O equal `proof`'s and our admission holds, in
    /// one read, without the driver. Cold paths only; the live path uses [`Self::confirm_with`].
    pub(crate) async fn confirm_exact(
        &self,
        proof: &VerifiedHead,
    ) -> std::result::Result<(), RuntimeError> {
        StoreJournal::new(&self.store, self.node)
            .map_err(RuntimeError::from)?
            .confirm_owned(proof)
            .await
            .map_err(RuntimeError::from)
    }

    /// The H and O predicates of `proof` of this node, refused unless it names this owner.
    pub(crate) fn owned_predicates(
        &self,
        proof: &VerifiedHead,
    ) -> std::result::Result<Vec<Predicate>, RuntimeError> {
        StoreJournal::new(&self.store, self.node)
            .map_err(RuntimeError::from)?
            .owned_predicates(proof)
            .map_err(RuntimeError::from)
    }

    /// Custody and admission of this owner plus `guards`, in one read, without the publication
    /// driver (SHUTDOWN-HANG F1). While O is ours and admission holds, only this owner's appends
    /// move H, serially, each from the verified head to its pinned group's `next` in one CAS. So
    /// the read is accepted iff O, admission and every guard match and H is one of the heads this
    /// owner knew just before or just after it. Accepting a later own head is sound: own appends
    /// only extend the prefix. Two own appends inside one read round trip leave H outside both
    /// windows; the read is retried once, then made exact under the driver (counted).
    pub(crate) async fn confirm_with(
        &self,
        guards: &[Predicate],
    ) -> std::result::Result<(), RuntimeError> {
        let journal = StoreJournal::new(&self.store, self.node).map_err(RuntimeError::from)?;
        for _ in 0..2 {
            let (verified, next) = self.head_window()?;
            if verified.owner.is_none() {
                // An unclaimed journal's first append also writes O: decide it under the driver.
                break;
            }
            let observed = journal
                .observe_owned_with(&verified, guards)
                .await
                .map_err(RuntimeError::from)?;
            if Self::knows(&journal, &verified, next, &observed)? {
                return Ok(());
            }
            let (after, next) = self.head_window()?;
            if Self::knows(&journal, &after, next, &observed)? {
                return Ok(());
            }
        }
        self.lane_fallbacks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _driver = self.lane().await;
        // Under the driver nothing moves H; a pinned group whose reply was lost may still have
        // applied, so its `next` stays a known own head.
        let (verified, next) = self.head_window()?;
        let observed = journal
            .observe_owned_with(&verified, guards)
            .await
            .map_err(RuntimeError::from)?;
        if Self::knows(&journal, &verified, next, &observed)? {
            Ok(())
        } else {
            Err(RuntimeError::Authority)
        }
    }

    /// Under the `state` lock: the verified head, and the head the pinned in-flight group produces
    /// if it applies.
    fn head_window(&self) -> std::result::Result<(Arc<VerifiedHead>, Option<Head>), RuntimeError> {
        let state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
        if let Some(error) = state.failed {
            return Err(error);
        }
        let next = state
            .pending
            .front()
            .and_then(|front| front.attempt.as_ref())
            .map(|attempt| attempt.next);
        Ok((state.verified.clone(), next))
    }

    fn knows(
        journal: &StoreJournal<'_>,
        verified: &VerifiedHead,
        next: Option<Head>,
        observed: &Option<Secret<Vec<u8>>>,
    ) -> std::result::Result<bool, RuntimeError> {
        if journal
            .names_head(verified, observed)
            .map_err(RuntimeError::from)?
        {
            return Ok(true);
        }
        Ok(next.zip(observed.as_ref()).is_some_and(|(next, observed)| {
            next.encode().expose(&crate::seal::lend()) == observed.expose(&crate::seal::lend())
        }))
    }

    /// This owner's original at `carried.seq`, read lane-free by its computed ordinal and checked
    /// against the evidence this process carried from its append (SHUTDOWN-HANG F1 `record`): the
    /// WAL verifier and canonical encoding (`decode_record`), the sequence, and the chain hash.
    /// A different original at that place is `Corrupt`; a sequence not yet applied is `Pending`.
    pub(crate) async fn record(
        &self,
        carried: Carried,
    ) -> std::result::Result<Record, RuntimeError> {
        let verified = self.live_head()?;
        if carried.seq == 0 {
            return Err(RuntimeError::Invalid);
        }
        if carried.seq > verified.head.sequence {
            return Err(RuntimeError::Pending);
        }
        let ordinal = self.locate(&verified, carried.seq)?;
        let original = StoreJournal::new(&self.store, self.node)
            .map_err(RuntimeError::from)?
            .read_verified_record_at(&verified, carried.seq, ordinal)
            .await
            .map_err(RuntimeError::from)?;
        let decoded = decode_record(self.node, &original.body).map_err(RuntimeError::from)?;
        if decoded.node_seq != carried.seq || decoded.hash != carried.hash {
            return Err(RuntimeError::Corrupt);
        }
        Ok(original)
    }

    /// Groups the store refused with no effect since this journal opened (AF2 F1): a store
    /// instance accepting less than it declares refuses the same group on every flush, so the
    /// journal stalls (money is refused after the stall limit, nothing is lost or doubled).
    pub fn refused_groups(&self) -> u64 {
        self.refused_groups
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Count a group the store refused with no effect and report the first of a run of them
    /// (the next Applied group re-arms it) under BUSBAR-1019, with the bound the store declares,
    /// the encoded size of the request that was refused and the kind of the refusal. Size is
    /// blamed only for the size failure: `Overloaded` for a request larger than the declared
    /// bound. A fence, a stale slot, a capacity refusal or a missing store is named as what it
    /// is. The bound is read again and the request encoded again here, once per run of
    /// refusals, never on a send.
    fn refused_group(
        &self,
        failure: busbar_contract::persistence::Failure,
        sent: Option<&crate::persistence::facade::NoEffectSend>,
        group: &[Arc<StagedRun>],
    ) {
        use super::super::commit::NoEffectCause;
        use busbar_contract::persistence::Failure;
        let refused = self
            .refused_groups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .saturating_add(1);
        if self
            .refusal_logged
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let declared = self.store.request_bound();
        let encoded =
            sent.and_then(crate::persistence::facade::NoEffectSend::encoded_request_bytes);
        let cause = sent
            .and_then(crate::persistence::facade::NoEffectSend::cause)
            .unwrap_or(NoEffectCause::Backend(failure));
        let over =
            matches!((declared, encoded), (Some(declared), Some(encoded)) if encoded > declared);
        let kind = match cause {
            NoEffectCause::Backend(Failure::Overloaded) if over => "size",
            NoEffectCause::Backend(Failure::Overloaded) => "overloaded",
            NoEffectCause::Backend(Failure::Refused) => "refused",
            NoEffectCause::Backend(_) => "backend",
            NoEffectCause::Fenced => "fenced",
            NoEffectCause::Stale => "stale",
        };
        let runs = group.len();
        if kind == "size" {
            crate::diag_error!(
                crate::diagnostics::JOURNAL_GROUP_REFUSED,
                node = self.node,
                kind,
                ?declared,
                ?encoded,
                runs,
                refused,
                "a journal group's encoded commit request is larger than the request bound the store declares; it was not sent and nothing applied; the journal retries it every flush and stalls until it is accepted"
            );
        } else {
            crate::diag_error!(
                crate::diagnostics::JOURNAL_GROUP_REFUSED,
                node = self.node,
                kind,
                ?declared,
                ?encoded,
                runs,
                refused,
                "the store refused a journal group with no effect; nothing applied; the journal retries it every flush and stalls until it is accepted"
            );
        }
    }

    /// Test probe: confirmations that fell back to the publication driver.
    #[cfg(test)]
    pub(crate) fn lane_fallbacks(&self) -> u64 {
        self.lane_fallbacks
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn live_head(&self) -> std::result::Result<Arc<VerifiedHead>, RuntimeError> {
        let state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
        if let Some(error) = state.failed {
            return Err(error);
        }
        Ok(state.verified.clone())
    }

    fn staged_target(&self) -> std::result::Result<u64, RuntimeError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| RuntimeError::Corrupt)?
            .next_ticket
            .saturating_sub(1))
    }

    /// The publication driver: the journal lane. Every append, every selection CAS and every
    /// confirmation that falls back to the driver holds it once (counted in tests, 8.3).
    async fn lane(&self) -> tokio::sync::MutexGuard<'_, ()> {
        let driver = self.driving.lock().await;
        #[cfg(test)]
        self.lane_holds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        driver
    }

    /// Test probe: how many times the journal lane was held (SHUTDOWN-HANG 8.3).
    #[cfg(test)]
    pub(crate) fn lane_holds(&self) -> u64 {
        self.lane_holds.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test probe: whether the publication driver is free right now.
    #[cfg(test)]
    pub(crate) fn driver_is_free(&self) -> bool {
        self.driving.try_lock().is_ok()
    }

    /// Group commit: each pass appends every run already pending (bounded by the
    /// store limits) in one store append, so concurrent waiters share one round
    /// trip instead of queueing one append each behind the driver lock.
    async fn drive_through(&self, target: u64) -> std::result::Result<(), RuntimeError> {
        let driver = self.lane().await;
        self.drive_locked(&driver, target).await
    }

    async fn drive_locked(
        &self,
        _driver: &tokio::sync::MutexGuard<'_, ()>,
        target: u64,
    ) -> std::result::Result<(), RuntimeError> {
        let journal = StoreJournal::new(&self.store, self.node).map_err(RuntimeError::from)?;
        let limits = self.commit_limits();
        loop {
            let (proof, group, head, records_seal, heads) = {
                let mut state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
                if let Some(error) = state.failed {
                    return Err(error);
                }
                if state.completed >= target {
                    return Ok(());
                }
                Self::take_group(&mut state, limits, self.node)?
            };
            // Runs chain from `state.reserved` in ticket order, so the group's
            // records are one contiguous chain; the same pinned runs in order
            // always yield the same bytes, hence the same claim digest. Borrow
            // them rather than deep-copying every body on each pass or retry.
            let runs: Vec<&[Record]> = group.iter().map(|run| run.records()).collect();
            let submission = journal
                .append_runs_with(&proof, &runs, heads.as_deref())
                .await
                .map_err(RuntimeError::from)?;
            let WriteResult::Submitted(submission) = submission else {
                return Err(RuntimeError::Pending);
            };
            match submission.result {
                super::super::commit::SubmitResult::Decided(decision)
                    if matches!(
                        &*decision,
                        busbar_contract::persistence::Decision::Applied(_)
                    ) =>
                {
                    // This is the precise head encoded in the Applied append,
                    // built from unchanged verified frame headers/digests before
                    // the first submit (`take_group`). The old full proof and
                    // native H/O CAS establish its ancestry.
                    self.refusal_logged
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    let verified = Arc::new(VerifiedHead {
                        dataset: proof.dataset,
                        node: proof.node,
                        head,
                        records_seal,
                        selected: Some(head.encode()),
                        owner: Some(owner_bytes(
                            self.store
                                .authority()
                                .map_err(|error| RuntimeError::from(Error::Access(error)))?,
                        )),
                    });
                    let mut state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
                    // Live appends continue the chain contiguously (`checked_record` above); only
                    // the first frame of an empty journal opens the layout's first segment.
                    if state.seq_map.is_empty() {
                        if let Some(first) = runs.iter().copied().flatten().next() {
                            let ordinal = proof
                                .head
                                .count
                                .checked_add(1)
                                .ok_or(RuntimeError::Corrupt)?;
                            state.seq_map.push((ordinal, first.node_seq));
                        }
                    }
                    let mut line = None;
                    for run in &group {
                        let pending = state.pending.pop_front().ok_or(RuntimeError::Corrupt)?;
                        if !Arc::ptr_eq(&pending.run, run) {
                            return Err(self.fail(&mut state, RuntimeError::Corrupt));
                        }
                        line = pending.line.or(line);
                        state.completed = run.ticket;
                        state.records -= run.records.len();
                        state.bytes -= run.bytes;
                    }
                    let indices = state.active_indices();
                    state.verified = verified;
                    if let Some(heads) = &heads {
                        state.heads = Some(heads.applied());
                    }
                    // On an Ephemeral journal the group's head, seal and audit tail are a possible
                    // cut point (§3.9 "Cut points come from group commit"): one compare per group.
                    if self.pins.is_some() {
                        state.cut.applied(head, records_seal, line);
                    }
                    self.publish(&state);
                    drop(state);
                    update_indices(
                        &indices,
                        group.iter().flat_map(|run| run.records()),
                        head.sequence,
                    );
                }
                super::super::commit::SubmitResult::Decided(_) => {
                    let mut state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
                    return Err(self.fail(&mut state, RuntimeError::Conflict));
                }
                super::super::commit::SubmitResult::NoEffect(error) => {
                    if matches!(
                        error,
                        busbar_contract::persistence::Failure::Refused
                            | busbar_contract::persistence::Failure::Overloaded
                    ) {
                        self.refused_group(error, submission.no_effect.as_ref(), &group);
                    }
                    return Err(RuntimeError::Backend(error));
                }
                super::super::commit::SubmitResult::Reconcile => {
                    let mut state = self.held_state().map_err(|_| RuntimeError::Corrupt)?;
                    return Err(self.fail(&mut state, RuntimeError::Reconcile));
                }
                super::super::commit::SubmitResult::Uncertain
                | super::super::commit::SubmitResult::Busy => return Err(RuntimeError::Pending),
            }
        }
    }
}
