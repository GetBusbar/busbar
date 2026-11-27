// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store-backed [`DurableWork`] (IF §12.24): durable paid work over `host_work/` rows, the recovery binding the
//! governance standing captures (`host_recovery.rs`), for the WORK intents of the MIN-3 plane instances.
//!
//! A WORK_OPEN writes one `kernel-work` row under the instance's private namespace before it answers, carrying the
//! opt-in poll record of the ROUTE_RECOVERY target and the [`RecoveryBinding`] of the verified principal: the id,
//! generation and expiry the recovery scheduler re-resolves standing from, so a deleted, disabled or expired
//! principal is never recovered. The reference is the row's key. Rows are scoped to the principal that opened them
//! (`owner_of`): another principal's reference answers `R_DENIED`.
//!
//! Core refuses (`R_UNSUPPORTED`, the IF's fail-closed answer, so the plane sends no paid create) while the
//! recovery scheduler is stopped or governance holds no live standing for the principal. The store and
//! generation-scoped governance policy are complete constructor inputs, before any plane opens.
//!
//! The MIN-3 instances are not admitted in `KernelServices` (no `InstanceFacts`), so this custody does not go
//! through its unit-bound `work_*` services: it opens the instance's private [`ScopedStore`] itself, over the same
//! row format, so a row written here reads back through `Work::read` and the recovery scan alike.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use busbar_contract::Secret;
use busbar_plugin_abi::fail::refused::{
    R_DENIED, R_INVALID, R_NOT_FOUND, R_RATE_LIMITED, R_UNSUPPORTED,
};
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::plane::{WORK_LIVE, WORK_SETTLED};
use busbar_plugin_abi::records::{tag as g, Records};

use super::port_intents::{DurableWork, RefusedRuns, RunUsageSink};
use crate::governance::batch::run_tail::{RunBinding, RunId};
use crate::host_services::{ActiveSet, RecoveryWork, WallMs};
use crate::host_work::{
    owner_of, parse_reference, reference_text, RecoveryBinding, Reference, Work, WorkBook,
    WorkBounds, WORK_SCHEMA,
};
use crate::persistence::facade::CoreStore;
use crate::persistence::scoped::{
    Cursor, Expected, Mutation, Outcome, Predicate, Request, ScopedStore,
};

/// The kind a plane's WORK row is kept under (the row's own `kind` field; the schema is [`WORK_SCHEMA`]).
const KIND: &str = "plane";

/// Recovered work items handed back per scan (the admitted instances' scheduler batch).
const RECOVERY_BATCH: usize = 8;

/// What governance captures for a principal at open: the recovery binding of the live principal `subject` at
/// `now_s`, or why it has none (no live principal, no current standing, an external role with no expiry).
pub type Binder = dyn Fn(&str, u64) -> Result<RecoveryBinding, &'static str> + Send + Sync;

/// The generation's complete governance policy. The live governance book still decides standing
/// on each operation; retaining a generation never freezes revocation or expiry.
#[must_use]
pub fn governed_binder(
    governance: Option<Arc<crate::governance::GovState>>,
    role_bindings: crate::config::RoleBindings,
) -> Arc<Binder> {
    let standing = super::host::policy_standing(governance.clone(), role_bindings);
    Arc::new(move |subject, now| {
        let key = governance
            .as_deref()
            .and_then(|gov| gov.lookup_by_sub(subject))
            .ok_or("recovery requires an authenticated principal")?;
        crate::host_services::recovery_binding_of(&key, now, Some(&standing))
    })
}

/// [`DurableWork`] over the core store.
pub struct StoreWork {
    store: Arc<CoreStore>,
    binder: Arc<Binder>,
    book: Arc<WorkBook>,
    /// The bounds of an instance whose section writes no `work:` block.
    bounds: WorkBounds,
    /// Each instance's own `work:` bounds, read from its section when its generation was admitted
    /// ([`WorkBounds::of_section`]). The custody belongs to that one generation, so a reload that is dropped,
    /// rejected or refused at commit never changes the bounds the live generation applies.
    instance_bounds: foldhash::HashMap<Arc<str>, WorkBounds>,
    wall_ms: WallMs,
    /// The recovery scheduler is running (`supports_work_recovery`'s gate): without it no paid work is opened.
    ready: AtomicBool,
    /// Each instance's recovery scan: its cursor and the rows of the page not yet handed out.
    scans: tokio::sync::Mutex<foldhash::HashMap<Arc<str>, Scan>>,
    /// The rows a recovery session holds in this process.
    active: ActiveSet,
    /// RUN-ONCE B: run work rows opened on a request, waiting for the tick to write them.
    runs: std::sync::Mutex<Vec<PendingRun>>,
    /// The instances that opened a run in this process: the tick refreshes their quota and sweeps
    /// their settled rows (RUN-ONCE B: never on the request).
    run_instances: std::sync::Mutex<foldhash::HashSet<Arc<str>>>,
    /// RUN-ONCE D: runs past their ceiling, handed out once each until their receipt settles them
    /// (shared with each handed-out run's lease, IX-C REVIEW 15:30 CHANGE 7).
    closing: Arc<std::sync::Mutex<Closing>>,
    /// The most pages of one instance's rows the tick's live-run count reads per tick.
    peer_pages: usize,
    /// Each instance's live-run count in progress, resumed by cursor across ticks.
    peer_scans: std::sync::Mutex<foldhash::HashMap<Arc<str>, PeerScan>>,
    /// Where a run's binding goes (RUN-ONCE-WIRE): the node's money sink, installed by assembly
    /// ([`Self::with_runs`]); [`RefusedRuns`] (the default) binds nothing, so no run is opened billed.
    sink: Arc<dyn RunUsageSink>,
}

/// Pages of one instance's live-run count read per tick (IX-C REVIEW 15:30 CHANGE 4): a larger
/// instance is counted across ticks, resuming by cursor; until a count completes the last one
/// stands.
pub const PEER_PAGES_PER_TICK: usize = 8;

/// One instance's live-run count in progress.
#[derive(Default)]
struct PeerScan {
    cursor: Option<Cursor>,
    /// Live run rows this book does not count itself, so far.
    live: usize,
    /// Rows of the instance seen so far (any kind).
    rows: usize,
}

/// What one tick's count of an instance found.
enum PeerCount {
    /// The count completed: `live` run rows this book does not count, `rows` rows of any kind.
    Complete { live: usize, rows: usize },
    /// The page budget ran out: the count resumes next tick.
    Partial,
}

/// One run's work row waiting for the tick (RUN-ONCE B, C).
struct PendingRun {
    instance: Arc<str>,
    run: Reference,
    handle: u64,
    row: Vec<u8>,
    slot: Arc<RunSlot>,
    written: Option<tokio::sync::oneshot::Sender<()>>,
    /// When the run is closed (its ceiling and the margin): a run still waiting then is never
    /// written, its slot freed (IX-C REVIEW 15:30 CHANGE 3).
    close_ms: u64,
}

/// Where a run's row is, shared by its waiting create and the tick: the live slot is released
/// only when no row can exist (RUN-ONCE C, review point 5).
#[derive(Default)]
struct RunSlot(std::sync::Mutex<SlotState>);

impl RunSlot {
    fn state(&self) -> std::sync::MutexGuard<'_, SlotState> {
        locked(&self.0)
    }
}

#[derive(Default)]
struct SlotState {
    phase: Phase,
    /// The create stopped waiting: it answered 503 and dispatched nothing.
    gone: bool,
    /// A put was sent whose outcome is undecided: a row may exist, so the slot is held and the
    /// tick sends the same row again (written only if absent) until the store decides.
    attempted: bool,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Waiting for the tick: never put, or put with an outcome not yet decided (`attempted`).
    #[default]
    Queued,
    /// A put is in flight: undecided, the slot is held.
    Writing,
    /// The row is durable: the slot is held until the run settles (an orphan, to its ceiling).
    Written,
    /// No row exists or ever will: the slot is released.
    Abandoned,
}

/// What the tick does with one waiting run before its binding is asked (IX-C REVIEW 15:30 CHANGE
/// 3, 5).
enum Waiting {
    Abandoned,
    /// Past its close time: never written, its slot freed.
    Expired,
    /// Its instance's live runs are not counted yet: kept.
    Uncounted,
    /// The count found its instance past the bound: never written, its slot freed.
    Refused,
    Go,
}

/// What the tick does with one waiting run.
enum BeforePut {
    Abandoned,
    Unbound,
    Put,
}

/// What the store said to one run row put (written only if absent).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RunPut {
    Applied,
    /// The row is already there (an earlier undecided put of it applied).
    Present,
    /// Provably not applied.
    NotApplied,
    /// The store may still apply it.
    Undecided,
    /// The row is there but SETTLED (the run closed at its ceiling): never a paid send.
    Closed,
}

impl RunPut {
    /// `Some(true)` the row is in the store, `Some(false)` it is not, `None` undecided.
    fn decided(self) -> Option<bool> {
        match self {
            Self::Applied | Self::Present | Self::Closed => Some(true),
            Self::NotApplied => Some(false),
            Self::Undecided => None,
        }
    }

    /// A put that answered `error`: an error raised BEFORE anything was submitted (the row's
    /// framing, the scope's authority) is provably not applied; any other may still apply (IX-C
    /// REVIEW 15:30 CHANGE 3). It speaks of THIS put only: on a resend see [`Self::resent`].
    fn of_error(error: &crate::persistence::scoped::Error) -> Self {
        use crate::persistence::scoped::Error;
        match error {
            Error::Invalid | Error::Unauthorized => Self::NotApplied,
            Error::Corrupt | Error::Access(_) | Error::Backend(_) => Self::Undecided,
        }
    }

    /// What a put's answer says of the RUN (IX-J REVIEW 17:17). On the first put it is the put's
    /// own answer. On a RESEND (the run's row was already attempted, its earlier put undecided),
    /// "not applied" (an error before submission, a refusal before any effect, another operation
    /// id) proves only that this put did not apply: the earlier one may still, so the run stays
    /// undecided (its slot held, the row sent again, bounded by the run's close time). A live
    /// count overshoot at worst; no money.
    fn resent(self, resend: bool) -> Self {
        match self {
            Self::NotApplied if resend => Self::Undecided,
            put => put,
        }
    }
}

/// Where one put left its run.
enum AfterPut {
    Written,
    Orphaned,
    Abandoned,
    Kept,
}

/// Runs the tick took off the queue: whatever is still here when it is dropped (a put not
/// decided, a run kept for the next tick, or the tick itself dropped mid-flight) goes back on
/// the queue, so no run with a held slot is ever lost.
struct Requeue<'a> {
    work: &'a StoreWork,
    runs: Vec<PendingRun>,
}

impl Drop for Requeue<'_> {
    fn drop(&mut self) {
        if !self.runs.is_empty() {
            locked(&self.work.runs).append(&mut self.runs);
        }
    }
}

/// The one run whose put is in flight: back on the queue, its outcome undecided, if the tick is
/// dropped before the store answers.
struct Taken<'a> {
    work: &'a StoreWork,
    run: Option<PendingRun>,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if let Some(run) = self.run.take() {
            {
                let mut state = run.slot.state();
                if state.phase == Phase::Writing {
                    state.phase = Phase::Queued;
                }
            }
            locked(&self.work.runs).push(run);
        }
    }
}

#[derive(Default)]
struct Closing {
    due: Vec<ExpiredRun>,
    held: foldhash::HashSet<(Arc<str>, Reference)>,
}

/// A run whose work passed its ceiling (RUN-ONCE D): its receipt is written with the usage-unread
/// mark (reason expired), and [`StoreWork::settle_run`] settles it once that receipt commits.
/// Handed out ONCE: dropped without [`Self::hand_over`] (no close of it taken), it is handed out
/// again by the next scan (IX-C REVIEW 15:30 CHANGE 7); once handed over, its close must end in
/// [`StoreWork::settle_run`] or [`StoreWork::expiry_failed`].
pub struct ExpiredRun {
    pub instance: Arc<str>,
    pub run: Reference,
    lease: ExpiryLease,
}

impl ExpiredRun {
    /// The caller takes the run's close: the run stays held (never handed out again) until its
    /// receipt settles it ([`StoreWork::settle_run`]) or fails ([`StoreWork::expiry_failed`]).
    #[must_use]
    pub fn hand_over(self) -> (Arc<str>, Reference) {
        let Self {
            instance,
            run,
            mut lease,
        } = self;
        lease.armed = false;
        (instance, run)
    }

    /// An expired run with no lease (a test's expectation).
    #[cfg(test)]
    pub(crate) fn unleased(instance: Arc<str>, run: Reference) -> Self {
        Self {
            instance,
            run,
            lease: ExpiryLease {
                closing: std::sync::Weak::new(),
                key: None,
                armed: false,
            },
        }
    }
}

impl PartialEq for ExpiredRun {
    fn eq(&self, other: &Self) -> bool {
        self.instance == other.instance && self.run == other.run
    }
}

impl Eq for ExpiredRun {}

impl std::fmt::Debug for ExpiredRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExpiredRun")
            .field("instance", &self.instance)
            .field("run", &reference_text(&self.run))
            .field("lease", &self.lease)
            .finish()
    }
}

/// What an [`ExpiredRun`] holds of the scan's closing set: dropped ARMED (never handed over), it
/// gives the run back, so the next scan hands it out again (IX-C REVIEW 15:30 CHANGE 7).
struct ExpiryLease {
    closing: std::sync::Weak<std::sync::Mutex<Closing>>,
    key: Option<(Arc<str>, Reference)>,
    armed: bool,
}

impl Drop for ExpiryLease {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let (Some(closing), Some(key)) = (self.closing.upgrade(), self.key.take()) {
            locked(&*closing).held.remove(&key);
        }
    }
}

impl std::fmt::Debug for ExpiryLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExpiryLease")
            .field("armed", &self.armed)
            .finish_non_exhaustive()
    }
}

/// What one tick's [`StoreWork::flush_runs`] did with the waiting run rows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RunFlush {
    /// Rows the store applied; their creates may now dispatch.
    pub written: usize,
    /// Rows the store applied after their create stopped waiting: never dispatched, the row
    /// holds its live slot to its ceiling like any run.
    pub orphaned: usize,
    /// Rows kept because their run's binding has not committed (a work row never precedes it).
    pub unbound: usize,
    /// Rows kept because the store did not apply them.
    pub failed: usize,
    /// Rows dropped because their create stopped waiting (503, nothing dispatched).
    pub abandoned: usize,
    /// Instances whose live-run refresh could not read this tick: they keep their last count
    /// (never admit more) until a later tick reads.
    pub quota_unread: usize,
    /// Rows whose put met the run's row already SETTLED (closed at its ceiling): never dispatched,
    /// the create answers the durability refusal, the slot is the settled row's (IX-C REVIEW 15:30
    /// CHANGE 1).
    pub closed: usize,
    /// Runs dropped unwritten (or with a put never decided) because they passed their close time:
    /// their slot is freed; a row that may exist is closed by the expiry scan like any run (IX-C
    /// REVIEW 15:30 CHANGE 3).
    pub expired: usize,
    /// Rows kept because their instance's live runs are not counted yet (the first count of a
    /// started node, or a count that spans ticks): no create dispatches before it (IX-C REVIEW
    /// 15:30 CHANGE 5).
    pub uncounted: usize,
    /// Rows refused because the count found the instance past its live bound (a restarted node's
    /// opens on top of its own earlier runs, or the peers'): dropped, the slot freed, the create
    /// answers the durability refusal and dispatched nothing (IX-C REVIEW 15:30 CHANGE 5).
    pub refused: usize,
}

/// The `Retry-After` (seconds) of the durability refusal, as every other 503
/// `durability_unavailable` core answers (a stalled store, a full custody backlog).
pub const DURABILITY_RETRY_AFTER_S: u64 = 1;

/// Why a run's create may not dispatch: its run was not recorded by the request's deadline
/// (RUN-ONCE C). It is the durability refusal, never "unsupported": 503 with `code` and
/// `Retry-After: retry_after_s`; nothing is dispatched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunNotRecorded {
    pub code: busbar_contract::caps::ReasonCode,
    pub retry_after_s: u64,
}

impl RunNotRecorded {
    /// The one refusal of a create whose run is not recorded in time: the store's stall code.
    pub const STALLED: Self = Self {
        code: busbar_contract::caps::ReasonCode::DurabilityUnavailable,
        retry_after_s: DURABILITY_RETRY_AFTER_S,
    };

    /// The UNIT'S ANSWER to a create whose run was not recorded in time: core's own refusal at the
    /// stall code's status (503), with `Retry-After: retry_after_s`. Nothing was dispatched.
    #[must_use]
    pub fn answer(&self) -> Vec<super::port_session::ToClient> {
        let refusal = crate::refusal::ClientRefusal {
            status: u16::try_from(super::refusal_status(self.code)).unwrap_or(503),
            code: busbar_plugin_abi::fail::failed::F_UNAVAILABLE,
            text: std::borrow::Cow::Borrowed("the run could not be recorded in time; retry"),
        };
        let mut items = super::port_auth::plain_refusal(&refusal);
        if let Some(super::port_session::ToClient::Head { fields, .. }) = items.first_mut() {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "cold refusal: once per stalled run create; a fixed 11-byte field name and a u64 decimal (at most 20 bytes)"
                )
            )]
            fields.push((
                b"retry-after".to_vec(),
                self.retry_after_s.to_string().into_bytes(),
            ));
        }
        items
    }
}

/// A run's work opened on a request with no store call (RUN-ONCE B). The create waits on
/// [`Self::committed`] BEFORE the paid dispatch (RUN-ONCE C). Dropped before its row is written,
/// it releases its live charge only when no row can exist; a put in flight or undecided keeps the
/// charge until the tick decides it (an applied row is an orphan holding its slot to its ceiling).
pub struct RunOpening {
    book: Arc<WorkBook>,
    handle: u64,
    run: Reference,
    slot: Arc<RunSlot>,
    written: tokio::sync::oneshot::Receiver<()>,
    published: bool,
    /// The run's ceiling (wall ms: opened + its lifetime), the one its binding carries.
    ceiling_ms: u64,
}

impl RunOpening {
    /// The run's id: its work reference (the binding and the receipt are keyed by it).
    #[must_use]
    pub fn run(&self) -> Reference {
        self.run
    }

    /// Wait for BOTH commits, at most until `deadline` (the request's): the tick writes the run's
    /// work row only once the run's binding COMMITTED (the money writer's answer, see
    /// [`StoreWork::flush_runs`]), and wakes this wait only when that row is applied. Ok = the
    /// reference text; only then may the paid dispatch go.
    ///
    /// # Errors
    /// [`RunNotRecorded::STALLED`] past the deadline: nothing may be dispatched.
    pub async fn committed(
        mut self,
        deadline: std::time::Instant,
    ) -> Result<Box<str>, RunNotRecorded> {
        let deadline = tokio::time::Instant::from_std(deadline);
        if matches!(
            tokio::time::timeout_at(deadline, &mut self.written).await,
            Ok(Ok(()))
        ) {
            self.published = true;
            Ok(reference_text(&self.run).into())
        } else {
            // No recorded run, no paid send: the create answers 503 (the durability refusal)
            // and dispatches nothing.
            Err(RunNotRecorded::STALLED)
        }
    }

    /// THE CREATE'S PAID DISPATCH (amendment C): `forward` (the paid send to the far end) runs
    /// only once the run is recorded ([`Self::committed`]), with the reference text. Past the
    /// deadline nothing is forwarded and the create answers [`RunNotRecorded::answer`] (503).
    ///
    /// # Errors
    /// [`RunNotRecorded::STALLED`] past the deadline: `forward` never ran.
    pub async fn dispatch_after<R, F, Fut>(
        self,
        deadline: std::time::Instant,
        forward: F,
    ) -> Result<R, RunNotRecorded>
    where
        F: FnOnce(Box<str>) -> Fut,
        Fut: std::future::Future<Output = R>,
    {
        let reference = self.committed(deadline).await?;
        Ok(forward(reference).await)
    }
}

impl Drop for RunOpening {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        let mut state = self.slot.state();
        state.gone = true;
        if state.phase == Phase::Queued && !state.attempted {
            // Never put, or every put provably not applied: no row can exist.
            state.phase = Phase::Abandoned;
            self.book.unreserve(self.handle);
        }
    }
}

fn locked<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One instance's recovery scan state, kept across scheduler ticks so slow polls never restart it from the first
/// row.
#[derive(Default)]
struct Scan {
    cursor: Option<Cursor>,
    pending: VecDeque<(Vec<u8>, busbar_contract::Secret<Vec<u8>>)>,
}

impl StoreWork {
    #[must_use]
    pub fn new(store: Arc<CoreStore>, binder: Arc<Binder>, wall_ms: WallMs) -> Self {
        Self {
            store,
            binder,
            book: Arc::new(WorkBook::default()),
            bounds: WorkBounds::DEFAULT,
            instance_bounds: foldhash::HashMap::default(),
            wall_ms,
            ready: AtomicBool::new(false),
            scans: tokio::sync::Mutex::default(),
            active: ActiveSet::default(),
            runs: std::sync::Mutex::default(),
            run_instances: std::sync::Mutex::default(),
            closing: Arc::default(),
            peer_pages: PEER_PAGES_PER_TICK,
            peer_scans: std::sync::Mutex::default(),
            sink: Arc::new(RefusedRuns),
        }
    }

    /// The node's run money sink (RUN-ONCE-WIRE ruling (c), (e)), installed once by assembly: a billed run's
    /// binding is pushed to it by [`Self::open_billed_run`].
    #[must_use]
    pub fn with_runs(mut self, sink: Arc<dyn RunUsageSink>) -> Self {
        self.sink = sink;
        self
    }

    /// RUN-ONCE B: open a run's work on the request WITHOUT a store call. The live charge is
    /// taken here; the row (with the plane-stated `lifetime_s`, refused if 0 or above
    /// [`crate::host_work::MAX_RUN_LIFETIME_S`]) is written by the tick's [`Self::flush_runs`].
    ///
    /// # Errors
    /// `R_DENIED` with no verified subject, `R_INVALID` for a bad target or lifetime,
    /// `R_UNSUPPORTED` without recovery or standing, `R_RATE_LIMITED` at the live bound.
    pub fn open_run(
        &self,
        plane: &Caller<'_>,
        principal: &[u8],
        target: &str,
        lifetime_s: u32,
    ) -> Result<RunOpening, u32> {
        let subject = subject_of(principal).ok_or(R_DENIED)?;
        let record = busbar_contract::host_records::poll_record(target).map_err(|_| R_INVALID)?;
        if !crate::host_work::run_lifetime_ok(lifetime_s) {
            return Err(R_INVALID);
        }
        if !self.ready.load(Ordering::Acquire) {
            return Err(R_UNSUPPORTED);
        }
        let now_ms = (self.wall_ms)();
        let recovery = (self.binder)(subject, now_ms / 1000).map_err(|_| R_UNSUPPORTED)?;
        let instance: Arc<str> = Arc::from(plane.name);
        // The namespace is checked here (no store call); the tick writes into it.
        ScopedStore::host_private(Arc::clone(&self.store), &instance, [WORK_SCHEMA.as_str()])
            .map_err(|_| R_UNSUPPORTED)?;
        let bounds = self.bounds_of(&instance);
        let mut run: Reference = [0; 16];
        busbar_contract::crypto::fill(&mut run).map_err(|_| R_UNSUPPORTED)?;
        let work = Work {
            instance: Arc::clone(&instance),
            reference: run,
            kind: busbar_contract::kept::Text::fixed(KIND),
            owner: owner_of(Some(subject)),
            live: true,
            opened_ms: now_ms,
            settled_ms: 0,
            record,
            bound: None,
            // Opened by this process: the book counts it against `max_live`.
            opened_by: Some(0),
            recovery: Some(recovery),
        };
        let row = work.run_row(lifetime_s).ok_or(R_INVALID)?.into_vec();
        let handle = self
            .book
            .reserve_run(work, bounds.max_live)
            .ok_or(R_RATE_LIMITED)?;
        let (written, waiter) = tokio::sync::oneshot::channel();
        let slot = Arc::new(RunSlot::default());
        let opening = RunOpening {
            book: Arc::clone(&self.book),
            handle,
            run,
            slot: Arc::clone(&slot),
            written: waiter,
            published: false,
            ceiling_ms: crate::host_work::run_ceiling_ms(now_ms, lifetime_s),
        };
        // The instance is listed before its row is queued, so a tick that takes the row sees it.
        locked(&self.run_instances).insert(Arc::clone(&instance));
        locked(&self.runs).push(PendingRun {
            instance,
            run,
            handle,
            row,
            slot,
            written: Some(written),
            close_ms: crate::host_work::run_close_ms(now_ms, lifetime_s),
        });
        Ok(opening)
    }

    /// RUN-ONCE-WIRE ruling (c): [`Self::open_run`] AND, in the same call that takes the run's live
    /// charge, its binding (`payer`, at the run's ceiling) pushed to the node's money sink
    /// (RunOp::Bind; no store call, no lock the tick holds). The tick writes the run's work row only
    /// once that binding COMMITTED ([`Self::flush_runs`]), so a work row without its binding cannot
    /// exist.
    ///
    /// # Errors
    /// As [`Self::open_run`]; `R_UNSUPPORTED` when the sink takes no binding (no money book, or
    /// its inbox full): the opening drops, its charge released, nothing dispatched.
    pub fn open_billed_run(
        &self,
        plane: &Caller<'_>,
        principal: &[u8],
        target: &str,
        lifetime_s: u32,
        payer: RunBinding,
    ) -> Result<RunOpening, u32> {
        let opening = self.open_run(plane, principal, target, lifetime_s)?;
        let run = RunId::new(plane.name, opening.run).map_err(|_| R_UNSUPPORTED)?;
        if !self.sink.bind(run, payer.until(opening.ceiling_ms)) {
            return Err(R_UNSUPPORTED);
        }
        Ok(opening)
    }

    /// Whether the assembled sink bills runs (RUN-ONCE-WIRE ruling (a)): recovery is made ready only
    /// when it does.
    #[must_use]
    pub fn bills_runs(&self) -> bool {
        self.sink.bills()
    }

    /// THE TICK's run writer (RUN-ONCE B, C), run after the money batch commit. For every
    /// instance that opened a run: count its live runs (the other nodes' feed this node's live
    /// count), refresh saturated quota and sweep settled rows, then write each waiting run row
    /// whose binding COMMITTED and wake its create.
    ///
    /// `bound(instance, run)` is the money writer's answer from its COMMITTED set (IX-D
    /// `RunBook::bound`): true only once the binding is in the store, never while it is merely
    /// appended or its commit's ack was lost. A work row is never written while it says false. A
    /// row is written only if absent, so sending it again after an undecided put never replaces
    /// what the store holds; a put that meets the row already SETTLED (the run closed at its
    /// ceiling) never wakes its create ([`RunFlush::closed`]). A create that stopped waiting
    /// before any put has its row dropped and its slot released; one that stopped while a put was
    /// in flight or undecided keeps its slot until the store decides (an applied row is an orphan:
    /// never dispatched, closed at its ceiling like any run), and at the run's close time a run
    /// still waiting is dropped and its slot freed ([`RunFlush::expired`]).
    ///
    /// The live-run bound ([`WorkBounds::max_live`]) is fleet-wide: each node counts its own runs
    /// plus the other nodes' live runs its count read, so the fleet exceeds it by at most the runs
    /// the other nodes open within one tick interval (nodes x opens in one interval). The count
    /// reads at most [`PEER_PAGES_PER_TICK`] pages of an instance per tick and resumes by cursor.
    /// No run of an instance is written before its first complete count ([`RunFlush::uncounted`]),
    /// and a run the count finds past the bound is refused ([`RunFlush::refused`]): a restarted
    /// node never adds `max_live` on top of its own earlier runs. A read that fails keeps the last
    /// count ([`RunFlush::quota_unread`]): it never admits more. An instance with no rows, no
    /// waiting run and no live slot is dropped from the tick.
    pub async fn flush_runs(&self, bound: &(dyn Fn(&str, &Reference) -> bool + Sync)) -> RunFlush {
        let mut waiting = Requeue {
            work: self,
            runs: std::mem::take(&mut *locked(&self.runs)),
        };
        // A waiting run's instance is always listed (an instance dropped while its open raced).
        let instances: Vec<Arc<str>> = {
            let mut listed = locked(&self.run_instances);
            for run in &waiting.runs {
                listed.insert(Arc::clone(&run.instance));
            }
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "batch writer tick: the snapshot is bounded by the configured plane instances with run work"
                )
            )]
            listed.iter().cloned().collect()
        };
        let mut flush = RunFlush::default();
        let now_ms = (self.wall_ms)();
        let owner = self.store.work_domain();
        let schema = WORK_SCHEMA.as_str();
        for instance in &instances {
            let (mine, rest): (Vec<PendingRun>, Vec<PendingRun>) =
                std::mem::take(&mut waiting.runs)
                    .into_iter()
                    .partition(|run| run.instance == *instance);
            waiting.runs = rest;
            let mut runs = Requeue {
                work: self,
                runs: mine,
            };
            let Ok(rows) = self.rows_of(instance).await else {
                flush.failed += runs.runs.len();
                // Nothing of the instance read: its last count stands (IX-C CHANGE 5).
                flush.quota_unread += 1;
                continue;
            };
            let bounds = self.bounds_of(instance);
            // The live count and the quota refresh ride the tick (RUN-ONCE B): the peers' live
            // runs feed this node's bound; the refresh releases the slots peers settled.
            let mut unread = false;
            let mut seen_rows = None;
            match self.peer_runs(&rows, instance).await {
                Ok(PeerCount::Complete { live, rows }) => {
                    self.book.observe_peer_runs(instance, live);
                    seen_rows = Some(rows);
                }
                Ok(PeerCount::Partial) => {}
                Err(_) => unread = true,
            }
            let counted = self.book.peers_counted(instance);
            let room = self.book.run_room(instance, bounds.max_live);
            if self.refresh_quota(&rows, instance, room).await.is_err() {
                unread = true;
            }
            if unread {
                flush.quota_unread += 1;
            }
            for gone in self.book.sweep(instance, now_ms, bounds.retain_ms) {
                if let Ok(cleanup) = rows.clone().in_domain(&owner) {
                    if cleanup.delete(schema, &gone).await.is_ok() {
                        self.book.deleted_expired(instance, &gone);
                    }
                }
            }
            let mut kept = Requeue {
                work: self,
                runs: Vec::new(),
            };
            // Oldest first; a run stays in `runs` until it is taken.
            runs.runs.reverse();
            while let Some(run) = runs.runs.pop() {
                match self.waiting(&run, now_ms, counted, bounds.max_live) {
                    Waiting::Abandoned => {
                        // Its create answered 503 before any put; its charge is released.
                        flush.abandoned += 1;
                        continue;
                    }
                    Waiting::Expired => {
                        self.release(run);
                        flush.expired += 1;
                        continue;
                    }
                    Waiting::Uncounted => {
                        flush.uncounted += 1;
                        kept.runs.push(run);
                        continue;
                    }
                    Waiting::Refused => {
                        self.release(run);
                        flush.refused += 1;
                        continue;
                    }
                    Waiting::Go => {}
                }
                // Read before `before_put` marks this put attempted: whether an earlier put of
                // this row was sent (IX-J REVIEW 17:17, [`RunPut::resent`]).
                let resend = run.slot.state().attempted;
                match Self::before_put(&run, bound) {
                    BeforePut::Abandoned => {
                        flush.abandoned += 1;
                        continue;
                    }
                    BeforePut::Unbound => {
                        flush.unbound += 1;
                        kept.runs.push(run);
                        continue;
                    }
                    BeforePut::Put => {}
                }
                let mut taken = Taken {
                    work: self,
                    run: Some(run),
                };
                let put = match taken.run.as_ref() {
                    Some(run) => Self::put_run(&rows, run).await.resent(resend),
                    None => continue,
                };
                // IX-C REVIEW 15:30 CHANGE 1: what is there is this run's row; it wakes the
                // create only if it is the LIVE run row. A settled row (closed at its
                // ceiling) is never a paid send.
                let mut settled = None;
                let put = if put == RunPut::Present {
                    let reference = taken.run.as_ref().map_or([0; 16], |run| run.run);
                    match self.current_row(&rows, instance, reference).await {
                        Ok((_, work, Some(_))) if work.live => RunPut::Present,
                        Ok((_, work, _)) => {
                            settled = Some(work);
                            RunPut::Closed
                        }
                        Err(_) => RunPut::Undecided,
                    }
                } else {
                    put
                };
                let Some(mut run) = taken.run.take() else {
                    continue;
                };
                if let Some(work) = settled {
                    run.slot.state().phase = Phase::Written;
                    self.book.publish_open(run.handle);
                    self.book.observe_row(instance, run.run, Some(&work));
                    // `run.written` drops with `run`: the create answers the durability
                    // refusal and dispatches nothing.
                    flush.closed += 1;
                    continue;
                }
                match self.after_put(&mut run, put.decided()) {
                    AfterPut::Written => flush.written += 1,
                    AfterPut::Orphaned => flush.orphaned += 1,
                    AfterPut::Abandoned => flush.abandoned += 1,
                    AfterPut::Kept => {
                        flush.failed += 1;
                        kept.runs.push(run);
                    }
                }
            }
            // IX-C REVIEW 15:30 CHANGE 4: nothing left of the instance here: drop it.
            if seen_rows == Some(0) && kept.runs.is_empty() && self.book.live_runs(instance) == 0 {
                let pending = locked(&self.runs)
                    .iter()
                    .any(|run| run.instance == *instance);
                if !pending {
                    locked(&self.run_instances).remove(instance);
                    locked(&self.peer_scans).remove(instance);
                }
            }
        }
        drop(waiting);
        flush
    }

    /// What the tick does with one waiting run before any put (IX-C REVIEW 15:30 CHANGE 3, 5).
    fn waiting(&self, run: &PendingRun, now_ms: u64, counted: bool, max_live: usize) -> Waiting {
        let (phase, attempted) = {
            let state = run.slot.state();
            (state.phase, state.attempted)
        };
        if phase == Phase::Abandoned {
            return Waiting::Abandoned;
        }
        if now_ms >= run.close_ms {
            return Waiting::Expired;
        }
        if attempted {
            // Its binding committed and its count was taken before the first put.
            return Waiting::Go;
        }
        if !counted {
            return Waiting::Uncounted;
        }
        if self.book.live_runs(&run.instance) > self.book.run_room(&run.instance, max_live) {
            return Waiting::Refused;
        }
        Waiting::Go
    }

    /// A waiting run that is never written: no put from here, its slot freed; its create (if it
    /// still waits) answers the durability refusal when `run` (its sender) drops.
    fn release(&self, run: PendingRun) {
        run.slot.state().phase = Phase::Abandoned;
        self.book.unreserve(run.handle);
        // Dropping `run` drops its sender: the waiting create answers the durability refusal now.
        drop(run);
    }

    /// Whether the tick puts `run` now; marks the put in flight (the slot is held from here). A
    /// run whose earlier put is undecided is sent again without asking: its binding committed
    /// before that first put.
    fn before_put(
        run: &PendingRun,
        bound: &(dyn Fn(&str, &Reference) -> bool + Sync),
    ) -> BeforePut {
        let mut state = run.slot.state();
        if state.phase == Phase::Abandoned {
            return BeforePut::Abandoned;
        }
        if !state.attempted && !bound(&run.instance, &run.run) {
            return BeforePut::Unbound;
        }
        state.phase = Phase::Writing;
        state.attempted = true;
        BeforePut::Put
    }

    /// Write `run`'s row only if absent, under the run's own work operation (so core's settle of
    /// the run waits while this put is undecided).
    async fn put_run(rows: &ScopedStore, run: &PendingRun) -> RunPut {
        let Ok(writer) = rows.clone().for_work_settlement(run.run) else {
            return RunPut::NotApplied;
        };
        let Ok(op) = writer.record_op().await else {
            // Nothing was submitted.
            return RunPut::NotApplied;
        };
        let schema = WORK_SCHEMA.as_str();
        let request = Request {
            op,
            predicates: vec![Predicate {
                schema: schema.into(),
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick: one row put per pending run, keyed by the run's fixed-size reference"
                    )
                )]
                key: run.run.to_vec(),
                expected: Expected::Absent,
            }],
            mutations: vec![Mutation::Put {
                schema: schema.into(),
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "batch writer tick: one row put per pending run, keyed by the run's fixed-size reference"
                    )
                )]
                key: run.run.to_vec(),
                value: Secret::new(run.row.clone()),
            }],
        };
        match writer.conditional_native(&request).await {
            Ok(Outcome::Applied) => RunPut::Applied,
            // The key is the run's own random id: what is there is this run's row, from an
            // earlier undecided put of the same bytes.
            Ok(Outcome::ConditionConflict) => RunPut::Present,
            Ok(Outcome::OpIdConflict | Outcome::NoEffect(_)) => RunPut::NotApplied,
            Err(error) => RunPut::of_error(&error),
            // Pending, Reconcile, Busy: the store may still apply it.
            _ => RunPut::Undecided,
        }
    }

    /// The slot after one put of `run` (`decided` as [`RunPut::decided`]).
    fn after_put(&self, run: &mut PendingRun, decided: Option<bool>) -> AfterPut {
        let gone = {
            let mut state = run.slot.state();
            match decided {
                Some(true) => state.phase = Phase::Written,
                Some(false) if state.gone => state.phase = Phase::Abandoned,
                Some(false) => {
                    // Provably no row: a create that gives up now frees its own slot.
                    state.phase = Phase::Queued;
                    state.attempted = false;
                }
                // Undecided: a row may exist, the slot stays held, the same row goes again.
                None => state.phase = Phase::Queued,
            }
            state.gone
        };
        match decided {
            Some(true) => {
                self.book.publish_open(run.handle);
                let woken = run.written.take().is_some_and(|w| w.send(()).is_ok());
                if woken && !gone {
                    AfterPut::Written
                } else {
                    // Never dispatched; the row holds its slot to its ceiling like any run.
                    AfterPut::Orphaned
                }
            }
            Some(false) if gone => {
                self.book.unreserve(run.handle);
                AfterPut::Abandoned
            }
            _ => AfterPut::Kept,
        }
    }

    /// The tick's count of `instance`'s rows: the live RUN rows this process's book does not
    /// count itself (other nodes', or an earlier process's). At most `peer_pages` pages per tick
    /// (IX-C REVIEW 15:30 CHANGE 4), resumed by cursor on a live forward walk (a row changed
    /// behind the cursor is counted on the next pass); a failed read starts the count over.
    async fn peer_runs(&self, rows: &ScopedStore, instance: &Arc<str>) -> Result<PeerCount, u32> {
        let mut scan = locked(&self.peer_scans)
            .remove(instance)
            .unwrap_or_default();
        for _ in 0..self.peer_pages {
            let page = rows
                .maintenance_page(WORK_SCHEMA.as_str(), &[], scan.cursor.as_ref())
                .await
                .map_err(|_| R_UNSUPPORTED)?;
            scan.rows += page.rows.len();
            for (key, bytes) in &page.rows {
                let Ok(run) = Reference::try_from(key.as_slice()) else {
                    continue;
                };
                let Some((work, Some(_))) =
                    Work::read_run(instance, run, bytes.expose(&crate::seal::lend()))
                else {
                    continue;
                };
                if work.live && !self.book.counts_live(instance, run) {
                    scan.live += 1;
                }
            }
            scan.cursor = page.next;
            if scan.cursor.is_none() {
                return Ok(PeerCount::Complete {
                    live: scan.live,
                    rows: scan.rows,
                });
            }
        }
        locked(&self.peer_scans).insert(Arc::clone(instance), scan);
        Ok(PeerCount::Partial)
    }

    /// RUN-ONCE D: the runs found past their ceiling since the last call, each once. The caller
    /// writes each one's receipt (usage unread, reason expired) and, on its commit, calls
    /// [`Self::settle_run`]; if the receipt does not commit, [`Self::expiry_failed`].
    #[must_use]
    pub fn expired_runs(&self) -> Vec<ExpiredRun> {
        std::mem::take(&mut locked(&*self.closing).due)
    }

    /// The receipt of an expired run did not commit: the next scan finds it again.
    pub fn expiry_failed(&self, instance: &Arc<str>, run: Reference) {
        locked(&*self.closing)
            .held
            .remove(&(Arc::clone(instance), run));
    }

    /// RUN-ONCE D: take every live run row of `pending` at or past its ceiling out of the scan (it
    /// is never polled again) and queue it once for its expired receipt.
    fn close_expired(
        &self,
        instance: &Arc<str>,
        pending: &mut VecDeque<(Vec<u8>, Secret<Vec<u8>>)>,
        now_ms: u64,
    ) {
        let mut closing = locked(&*self.closing);
        let closing = &mut *closing;
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "recovery scan, off the request path: the sweep runs over one store page of the instance's scanned run rows (refilled only once empty)"
            )
        )]
        pending.retain(|(key, bytes)| {
            let Ok(run) = Reference::try_from(key.as_slice()) else {
                return true;
            };
            let Some((work, Some(lifetime_s))) =
                Work::read_run(instance, run, bytes.expose(&crate::seal::lend()))
            else {
                return true;
            };
            // A settled run row keeps its run marker (another caller's GET of it is 404); it is
            // never expired again: it reads as settled work, as before.
            if !work.live {
                return true;
            }
            // Settled since this page was read (its receipt committed): stale live bytes never
            // poll it or hand it out again (review point 9: ONCE).
            if self
                .book
                .by_reference(instance, &run)
                .is_some_and(|(_, known)| !known.live)
            {
                return false;
            }
            if crate::host_work::run_close_ms(work.opened_ms, lifetime_s) > now_ms {
                return true;
            }
            if closing.held.insert((Arc::clone(instance), run)) {
                closing.due.push(ExpiredRun {
                    instance: Arc::clone(instance),
                    run,
                    lease: ExpiryLease {
                        closing: Arc::downgrade(&self.closing),
                        key: Some((Arc::clone(instance), run)),
                        armed: true,
                    },
                });
            }
            false
        });
    }

    /// RUN-ONCE E: core settles a run's work when the run's receipt commits (the tick's
    /// settle-on-commit hook, never a request), freeing its live slot. Idempotent: a settled or
    /// swept row answers Ok.
    ///
    /// # Errors
    /// `R_UNSUPPORTED` when the store did not confirm the settled row.
    pub async fn settle_run(&self, instance: &Arc<str>, run: Reference) -> Result<(), u32> {
        let rows = self.rows_of(instance).await?;
        let settled = match self.settle_row(rows, instance, run, None).await {
            // Swept already, or a run whose create was refused before its row was written.
            Err(R_NOT_FOUND) => Ok(()),
            other => other,
        };
        if settled.is_ok() {
            locked(&*self.closing)
                .held
                .remove(&(Arc::clone(instance), run));
        }
        settled
    }

    /// The most pages of one instance's rows the tick's live-run count reads per tick; a larger
    /// instance is counted across ticks, resuming by cursor (IX-C REVIEW 15:30 CHANGE 4).
    #[must_use]
    pub fn with_peer_pages(mut self, pages: usize) -> Self {
        self.peer_pages = pages.max(1);
        self
    }

    /// The wall clock this custody judges ceilings by (ms): the money tick's expiry uses it too.
    #[must_use]
    pub fn wall_now_ms(&self) -> u64 {
        (self.wall_ms)()
    }

    /// The bounds of every instance whose section writes no `work:` block (`work.max_live`, `work.retain_s`).
    #[must_use]
    pub fn with_bounds(mut self, bounds: WorkBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Each instance's own bounds, as its section wrote them: an instance named here is held to these, any other
    /// to [`Self::with_bounds`].
    #[must_use]
    pub fn with_instance_bounds(
        mut self,
        bounds: impl IntoIterator<Item = (Arc<str>, WorkBounds)>,
    ) -> Self {
        self.instance_bounds.clear();
        self.instance_bounds.extend(bounds);
        self
    }

    /// The bounds `instance` is held to.
    #[must_use]
    pub fn bounds_of(&self, instance: &str) -> WorkBounds {
        self.instance_bounds
            .get(instance)
            .copied()
            .unwrap_or(self.bounds)
    }

    /// Composition-root scheduler lifetime: true while the recovery scheduler runs.
    pub fn set_recovery_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// The instance's private work rows, with its book loaded from them (once).
    async fn rows(&self, plane: &Caller<'_>) -> Result<(ScopedStore, Arc<str>), u32> {
        let instance: Arc<str> = Arc::from(plane.name);
        let rows = self.rows_of(&instance).await?;
        Ok((rows, instance))
    }

    /// [`Self::rows`] by instance name (the tick has no caller).
    async fn rows_of(&self, instance: &Arc<str>) -> Result<ScopedStore, u32> {
        let rows =
            ScopedStore::host_private(Arc::clone(&self.store), instance, [WORK_SCHEMA.as_str()])
                .map_err(|_| R_UNSUPPORTED)?;
        self.book
            .load_native_terminal(&rows, instance)
            .await
            .map_err(|_| R_UNSUPPORTED)?;
        Ok(rows)
    }

    /// The row as stored, its work, and its run lifetime when it is a run row.
    async fn current_row(
        &self,
        rows: &ScopedStore,
        instance: &Arc<str>,
        key: Reference,
    ) -> Result<(Secret<Vec<u8>>, Work, Option<u32>), u32> {
        let Some(bytes) = rows
            .get(WORK_SCHEMA.as_str(), &key)
            .await
            .map_err(|_| R_UNSUPPORTED)?
        else {
            self.book.observe_row(instance, key, None);
            return Err(R_NOT_FOUND);
        };
        let (current, lifetime_s) =
            Work::read_run(instance, key, bytes.expose(&crate::seal::lend()))
                .ok_or(R_UNSUPPORTED)?;
        self.book.observe_row(instance, key, Some(&current));
        Ok((bytes, current, lifetime_s))
    }

    /// Settle the live row `key` with one conditional write over the observed bytes. `owner`
    /// Some = the plane's WORK_SETTLE (visible to that subject only; a RUN row is left to core,
    /// RUN-ONCE E); None = core's settle of a run on its receipt.
    async fn settle_row(
        &self,
        rows: ScopedStore,
        instance: &Arc<str>,
        key: Reference,
        owner: Option<&crate::host_work::Owner>,
    ) -> Result<(), u32> {
        let rows = rows.for_work_settlement(key).map_err(|_| R_UNSUPPORTED)?;
        let schema = WORK_SCHEMA.as_str();
        let mut may_write = true;
        loop {
            let (expected, mut current, lifetime_s) =
                self.current_row(&rows, instance, key).await?;
            if let Some(owner) = owner {
                if lifetime_s.is_some() && current.owner != *owner {
                    // Another caller's run misses by scope (design rule 9).
                    return Err(R_NOT_FOUND);
                }
                self.visible(&current, owner)?;
                // Core settles a run when its receipt commits; the plane's settle writes nothing.
                if lifetime_s.is_some() {
                    return Ok(());
                }
            }
            // Only the retained durable terminal row confirms a duplicate.
            if !current.live {
                return Ok(());
            }
            if !may_write || rows.work_pending().map_err(|_| R_UNSUPPORTED)? {
                return Err(R_UNSUPPORTED);
            }
            current.live = false;
            current.record.clear();
            current.recovery = None;
            current.settled_ms = (self.wall_ms)();
            // A settled RUN keeps its run marker (design point 9, ruling 15:30): another caller's
            // GET of it misses by scope (404), live or settled.
            let row = match lifetime_s {
                Some(lifetime_s) => current.settled_run_row(lifetime_s),
                None => current.row(),
            }
            .ok_or(R_INVALID)?;
            let request = Request {
                op: rows.record_op().await.map_err(|_| R_UNSUPPORTED)?,
                predicates: vec![Predicate {
                    schema: schema.into(),
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "once per settle write of one work row, keyed by its fixed-size reference"
                        )
                    )]
                    key: key.to_vec(),
                    expected: Expected::Exact(expected),
                }],
                mutations: vec![Mutation::Put {
                    schema: schema.into(),
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "once per settle write of one work row, keyed by its fixed-size reference"
                        )
                    )]
                    key: key.to_vec(),
                    value: Secret::new(row.into_vec()),
                }],
            };
            match rows.conditional_native(&request).await {
                Ok(Outcome::Applied) => {
                    self.book.observe_row(instance, key, Some(&current));
                    return Ok(());
                }
                // A peer changed the observed bytes. Only a durable terminal row
                // can now confirm success; never submit another write on this call.
                Ok(Outcome::ConditionConflict) => may_write = false,
                _ => return Err(R_UNSUPPORTED),
            }
        }
    }

    /// At saturation, observe published quota charges in coherent, bounded batches.
    async fn refresh_quota(
        &self,
        rows: &ScopedStore,
        instance: &Arc<str>,
        max_live: usize,
    ) -> Result<(), u32> {
        use crate::persistence::scoped::Error;
        use busbar_contract::persistence::Failure;
        use busbar_plugin_abi::{
            records::record_size,
            store::{AddressRec, ReadDone, ReadHead, ValueRec},
        };
        use std::mem::size_of;

        let published = self.book.published_at_bound(instance, max_live);
        let mut remaining = published.as_slice();
        let Some((first, _)) = remaining.first() else {
            return Ok(());
        };
        let schema = WORK_SCHEMA.as_str();
        // MIN-3 gives every Store at least 4 KiB of max_out. All WORK references in this
        // scope have the same framed key length. Bound request and maximum legitimate reply.
        let limits = self.store.limits();
        let bytes = limits.scan_bytes.min(4096);
        let key_len = rows
            .address_key_len(schema, first)
            .map_err(|_| R_UNSUPPORTED)?;
        let addresses = bytes
            .saturating_sub(record_size(size_of::<ReadHead>()).ok_or(R_UNSUPPORTED)?)
            / record_size(size_of::<AddressRec>() + key_len).ok_or(R_UNSUPPORTED)?;
        let values = bytes.saturating_sub(record_size(size_of::<ReadDone>()).ok_or(R_UNSUPPORTED)?)
            / record_size(size_of::<ValueRec>() + busbar_contract::bounded::MAX_RECORD_BYTES)
                .ok_or(R_UNSUPPORTED)?;
        // One original row remains readable on a Store that supports it individually.
        let mut window = limits.scan_items.min(addresses).min(values).max(1);
        // The window's read keys, one buffer reused across the windows.
        let mut keys = Vec::new();
        while !remaining.is_empty() {
            let (batch, rest) = remaining.split_at(window.min(remaining.len()));
            keys.clear();
            keys.extend(batch.iter().map(|(key, _)| (schema, key.as_slice())));
            let observations = match rows.read(&keys).await {
                Ok(values) => values,
                Err(Error::Backend(Failure::Refused | Failure::Overloaded)) if batch.len() > 1 => {
                    window = batch.len() / 2;
                    continue;
                }
                Err(_) => return Err(R_UNSUPPORTED),
            };
            // ScopedStore already checks clock authority and the exact number of returned
            // values. Publish only after every observation in this window decodes.
            let mut released = Vec::new();
            for ((key, owner), value) in batch.iter().zip(observations) {
                let current = match value {
                    None => None,
                    Some(raw) => {
                        let row = Work::read(instance, *key, raw.expose(&crate::seal::lend()))
                            .ok_or(R_UNSUPPORTED)?;
                        if row.live || row.owner != *owner {
                            continue;
                        }
                        Some(row)
                    }
                };
                released.push((*key, current));
            }
            for (key, row) in released {
                self.book.observe_row(instance, key, row.as_ref());
            }
            // Another opener may take any released slot before reserve_open.
            // Account for later batches in this snapshot as well.
            remaining = rest;
        }
        Ok(())
    }

    /// `work` is the verified subject's, and still retained (live, or settled within `retain_ms`).
    fn visible(&self, work: &Work, owner: &crate::host_work::Owner) -> Result<(), u32> {
        if work.owner != *owner {
            return Err(R_DENIED);
        }
        let retain_ms = self.bounds_of(&work.instance).retain_ms;
        if work.live || work.settled_ms.saturating_add(retain_ms) > (self.wall_ms)() {
            Ok(())
        } else {
            Err(R_NOT_FOUND)
        }
    }
}

/// The ID_SUBJECT text of the request's identity records: the principal a WORK row binds to.
pub(crate) fn subject_of(identity: &[u8]) -> Option<&str> {
    let mut records = Records::new(identity);
    while let Some(Ok(rec)) = records.next_rec() {
        if rec.tag == g::ID_SUBJECT {
            return rec.text().ok().filter(|s| !s.is_empty());
        }
    }
    None
}

impl DurableWork for StoreWork {
    fn open<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        target: &'a str,
    ) -> BoxFut<'a, Result<Box<str>, u32>> {
        Box::pin(async move {
            let subject = subject_of(principal).ok_or(R_DENIED)?;
            let record =
                busbar_contract::host_records::poll_record(target).map_err(|_| R_INVALID)?;
            if !self.ready.load(Ordering::Acquire) {
                return Err(R_UNSUPPORTED);
            }
            let binder = &self.binder;
            let now_ms = (self.wall_ms)();
            let recovery = binder(subject, now_ms / 1000).map_err(|_| R_UNSUPPORTED)?;
            let (rows, instance) = self.rows(plane).await?;
            let bounds = self.bounds_of(&instance);
            self.refresh_quota(&rows, &instance, bounds.max_live)
                .await?;
            let owner = self.store.work_domain();
            for gone in self.book.sweep(&instance, now_ms, bounds.retain_ms) {
                // Each delete has its own foreground reservation. When it returns or
                // its waiter drops, maintenance can collect that exact attempt.
                let cleanup = rows.clone().in_domain(&owner).map_err(|_| R_UNSUPPORTED)?;
                if cleanup.delete(WORK_SCHEMA.as_str(), &gone).await.is_ok() {
                    self.book.deleted_expired(&instance, &gone);
                }
            }
            let mut key: Reference = [0; 16];
            busbar_contract::crypto::fill(&mut key).map_err(|_| R_UNSUPPORTED)?;
            let work = Work {
                instance: Arc::clone(&instance),
                reference: key,
                kind: busbar_contract::kept::Text::fixed(KIND),
                owner: owner_of(Some(subject)),
                live: true,
                opened_ms: now_ms,
                settled_ms: 0,
                record,
                bound: None,
                // Opened by this process: the book counts it against `max_live`. No unit is in flight for it.
                opened_by: Some(0),
                recovery: Some(recovery),
            };
            let row = work.row().ok_or(R_INVALID)?;
            let rows = rows.in_domain(&owner).map_err(|_| R_UNSUPPORTED)?;
            let opening = self
                .book
                .reserve_open(work, bounds.max_live)
                .ok_or(R_RATE_LIMITED)?;
            let put = rows
                .put(
                    WORK_SCHEMA.as_str(),
                    &key,
                    busbar_contract::Secret::new(row.into_vec()),
                )
                .await;
            if matches!(put, Ok(Outcome::Applied)) {
                opening.publish();
                Ok(reference_text(&key).into())
            } else {
                // Unconfirmed custody never authorises the paid create.
                Err(R_UNSUPPORTED)
            }
        })
    }

    fn open_run<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        target: &'a str,
        lifetime_s: u32,
        payer: RunBinding,
        deadline: std::time::Instant,
    ) -> BoxFut<'a, Result<Box<str>, u32>> {
        Box::pin(async move {
            let opening = self.open_billed_run(plane, principal, target, lifetime_s, payer)?;
            // No recorded run, no paid send: past the deadline the create is refused fail-closed.
            opening.committed(deadline).await.map_err(|_| R_UNSUPPORTED)
        })
    }

    fn find<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(u32, Box<str>), u32>> {
        Box::pin(async move {
            let subject = subject_of(principal).ok_or(R_DENIED)?;
            let (rows, instance) = self.rows(plane).await?;
            let key = parse_reference(reference.as_bytes()).ok_or(R_NOT_FOUND)?;
            let (_, work, lifetime_s) = self.current_row(&rows, &instance, key).await?;
            let owner = owner_of(Some(subject));
            if lifetime_s.is_some() && work.owner != owner {
                // RUN-ONCE (design rule 9): another caller's GET of a run misses by scope, 404,
                // before anything of the run (its poll target, so its usage) is read out.
                return Err(R_NOT_FOUND);
            }
            self.visible(&work, &owner)?;
            if !work.live {
                return Ok((WORK_SETTLED, Box::default()));
            }
            let target = busbar_contract::host_records::poll_target(&work.record)
                .ok()
                .flatten()
                .unwrap_or_default();
            Ok((WORK_LIVE, target.into()))
        })
    }

    fn settle<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(), u32>> {
        Box::pin(async move {
            let subject = subject_of(principal).ok_or(R_DENIED)?;
            let owner = owner_of(Some(subject));
            let (rows, instance) = self.rows(plane).await?;
            let key = parse_reference(reference.as_bytes()).ok_or(R_NOT_FOUND)?;
            self.settle_row(rows, &instance, key, Some(&owner)).await
        })
    }

    /// One bounded batch of the instance's live, recovery-bound rows with a poll target, from a scan kept across
    /// calls (today's `KernelServices::recovery_work` over the same rows). A row a recovery session holds is skipped
    /// until its `RecoveryWork` drops. No store yet = nothing to recover.
    fn recoverable<'a>(
        &'a self,
        plane: &'a Caller<'_>,
    ) -> BoxFut<'a, Result<Vec<RecoveryWork>, &'static str>> {
        Box::pin(async move {
            let (rows, instance) = self
                .rows(plane)
                .await
                .map_err(|_| "recovery namespace unavailable")?;
            let mut scans = self.scans.lock().await;
            let scan = scans.entry(Arc::clone(&instance)).or_default();
            if scan.pending.is_empty() {
                let page = match rows
                    .page(WORK_SCHEMA.as_str(), &[], scan.cursor.as_ref())
                    .await
                {
                    Ok(page) => page,
                    Err(_) => {
                        scan.cursor = None;
                        return Err("recovery scan failed");
                    }
                };
                scan.cursor = page.next;
                scan.pending.extend(page.rows);
            }
            // RUN-ONCE D: a run at its ceiling is closed, never polled (a stale poll bills nothing).
            self.close_expired(&instance, &mut scan.pending, (self.wall_ms)());
            let active = &self.active;
            Ok(crate::off_path::host_services::recovery_batch(
                &instance,
                &mut scan.pending,
                RECOVERY_BATCH,
                |terminal| {
                    self.book
                        .observe_row(&instance, terminal.reference, Some(terminal))
                },
                |reference| active.claim(&instance, reference),
                |reference, binding, target| {
                    active.item(Arc::clone(&instance), reference, binding, target)
                },
            ))
        })
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_work_tests.rs"]
mod tests;
