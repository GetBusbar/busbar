// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SHUTDOWN DRAIN (SHUTDOWN-HANG F4). One owner, [`ShutdownDrain`], holds the budget from the
//! transition to Draining and bounds every wait on the way out; nothing in flight is ever
//! aborted (an overrun detaches it and the process exits through `process::exit`, as after
//! SIGKILL). Money is persisted from the first broadcast, beside the request drain, until just
//! before the seal phase. The exit is 0 when the writer retired, otherwise 75 (spend saved,
//! transfers cut) or 70 (spend unsaved) by one classification of custody at that moment, with the
//! evidence on stderr; never 1 from the drain itself.
//!
//! Operator intent first marks readiness false and allows the boot-captured deregistration
//! interval. The same owner keeps its full fixed drain budget for the subsequent transition;
//! Safety skips the interval and Force also expires the clock permanently.
//!
//! Phases, in order: [1] requests (cut C1), [S] settle (C2), [3] plane records and the admin
//! audit queue (C3), [2] the money driver's join (C3), [4] the seal phase (C3; SEALING-FIX adds
//! the predecessor sealer, fence settle and final page here), [5] journal flush, final audit
//! drain and the checks (deadline), [6] retirement (deadline).
//!
//! LINT-RULES R16 (`crates/busbar/tests/shutdown_waits.rs`) parses this file: every `.await` is a
//! drain call, inside a drain call's argument, inside `impl ShutdownDrain`/`impl DrainHandle`, or
//! inside a private helper referenced only from drain arguments; no `.abort()`; no blocking call
//! outside a `spawn_blocking` closure.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_kernel::governance::GovState;
use busbar_kernel::persistence::journal::runtime::RuntimeJournal;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;

pub(crate) use busbar_kernel::governance::drain::{Cut, DrainClock};

use crate::root::durability::NodeBook;
use crate::root::serve::{drain_records, Services, RECORD_DRAIN};

#[path = "export_shutdown.rs"]
mod export_settlement;
pub(crate) use export_settlement::ExportRetry;

/// Obtained only by a successful semantic drain and consumed by retirement.
/// Retaining the actual owners binds the final check to the drained generation.
pub(crate) struct Drained {
    governance: Option<Arc<GovState>>,
    runtime: Option<Arc<RuntimeJournal>>,
    export_observers: Arc<super::export_observer::ExportObservers>,
}

/// The phase a bounded wait belongs to, for the progress line and the detach count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Requests,
    Settle,
    Records,
    Money,
    MoneyFallback,
    Seal,
    Journal,
    Audit,
    Retire,
}

/// Every phase, in discriminant order: the progress line stores the current one as its index.
const PHASES: [Phase; 9] = [
    Phase::Requests,
    Phase::Settle,
    Phase::Records,
    Phase::Money,
    Phase::MoneyFallback,
    Phase::Seal,
    Phase::Journal,
    Phase::Audit,
    Phase::Retire,
];

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Requests => "requests",
            Phase::Settle => "settle",
            Phase::Records => "records",
            Phase::Money => "money",
            Phase::MoneyFallback => "money_fallback",
            Phase::Seal => "seal",
            Phase::Journal => "journal",
            Phase::Audit => "audit",
            Phase::Retire => "retire",
        }
    }
}

/// A bounded wait's result.
#[derive(Debug)]
pub(crate) enum Outcome<T> {
    Done(T),
    /// The phase's cut passed first.
    Cut,
    /// The deadline or a second signal fired first.
    Expired,
}

/// A bounded join's result: the task's answer, or the task itself, detached and still running.
pub(crate) enum Joined<T> {
    Done(Result<T, JoinError>),
    Detached(DrainHandle<T>),
}

/// The only owner of a shutdown-path task handle. It exposes no abort: an overrun detaches it.
pub(crate) struct DrainHandle<T> {
    inner: JoinHandle<T>,
}

impl<T: Send + 'static> DrainHandle<T> {
    pub(crate) fn spawn<F>(future: F) -> Self
    where
        F: Future<Output = T> + Send + 'static,
    {
        Self {
            inner: tokio::spawn(future),
        }
    }
}

impl<T> DrainHandle<T> {
    /// Takes custody of a task spawned at boot (the flusher, work recovery, the lease refresh).
    pub(crate) fn adopt(inner: JoinHandle<T>) -> Self {
        Self { inner }
    }

    /// A poll-free check; it never waits and never cancels.
    pub(crate) fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }
}

impl<T> Future for DrainHandle<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Persistence supplies the safety input. Worker/listener stops are published only at Draining.
pub(crate) struct ShutdownSignals {
    pub(crate) safety: tokio::sync::watch::Receiver<bool>,
    pub(crate) workers: tokio::sync::watch::Sender<bool>,
    pub(crate) support: tokio::sync::watch::Sender<bool>,
    pub(crate) listeners: tokio::sync::broadcast::Sender<()>,
}

impl ShutdownDrain {
    /// Start the sole pre-drain coordinator. Native writer renewal still follows retirement.
    pub(crate) fn start_deregister(
        &self,
        delay: Duration,
        probes: Arc<busbar_kernel::endpoints::ProbeState>,
        signals: ShutdownSignals,
    ) -> busbar_kernel::governance::drain::ShutdownRequest {
        self.start_deregister_with(
            delay,
            probes,
            signals,
            busbar_kernel::refresh::begin_stopping,
        )
    }

    fn start_deregister_with(
        &self,
        delay: Duration,
        probes: Arc<busbar_kernel::endpoints::ProbeState>,
        signals: ShutdownSignals,
        stop_refresh: impl FnOnce() + Send + 'static,
    ) -> busbar_kernel::governance::drain::ShutdownRequest {
        assert!(
            !self.coordinating.swap(true, Ordering::AcqRel),
            "one shutdown coordinator per drain"
        );
        assert!(
            delay <= Duration::from_secs(300),
            "validated deregistration delay"
        );
        let request = self.request.clone();
        let task_request = request.clone();
        let clock = Arc::clone(&self.clock);
        tokio::spawn(async move {
            use busbar_kernel::governance::drain::ShutdownIntent;
            let ShutdownSignals {
                mut safety,
                workers,
                support,
                listeners,
            } = signals;
            let mut intent = task_request.subscribe();
            let mut deregister_at = None;
            loop {
                if *safety.borrow_and_update() {
                    task_request.request(ShutdownIntent::Safety);
                }
                let level = *intent.borrow_and_update();
                if level != ShutdownIntent::Serving {
                    probes.begin_stopping();
                }
                match level {
                    ShutdownIntent::Force => {
                        clock.expire_now();
                        break;
                    }
                    ShutdownIntent::Safety => break,
                    ShutdownIntent::Operator => {
                        let at = *deregister_at.get_or_insert_with(|| Instant::now() + delay);
                        if Instant::now() >= at {
                            break;
                        }
                    }
                    ShutdownIntent::Serving => {}
                }
                let delay_elapsed = async {
                    if let Some(at) = deregister_at {
                        tokio::time::sleep_until(at).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::select! {
                    biased;
                    changed = safety.changed() => {
                        if changed.is_err() { task_request.request(ShutdownIntent::Safety); }
                    }
                    _ = intent.changed() => {}
                    () = delay_elapsed => {}
                }
            }
            // This synchronous transition alone owns stopping refresh, arming, and publication.
            // Stop reading safety before publishing workers: even a shared legacy sender cannot
            // feed this output back into the earlier operator propagation interval.
            drop(safety);
            stop_refresh();
            clock.arm(Instant::now() + clock.budget());
            support.send_replace(true);
            workers.send_replace(true);
            let _ = listeners.send(());
            let mut expired = clock.expired_rx();
            loop {
                if *intent.borrow_and_update() == ShutdownIntent::Force {
                    clock.expire_now();
                    return;
                }
                if clock.expired() {
                    return;
                }
                tokio::select! {
                    biased;
                    _ = intent.changed() => {}
                    _ = expired.wait_for(|expired| *expired) => return,
                }
            }
        });
        request
    }

    pub(crate) fn request_shutdown(
        &self,
        intent: busbar_kernel::governance::drain::ShutdownIntent,
    ) {
        self.request.request(intent);
    }
}

/// The progress line's period (SHUTDOWN-HANG F4 "Progress": once per second and on every phase
/// change).
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

/// The owners the progress line reads, registered once as `finish` takes them.
struct ProgressSources {
    gov: Option<Arc<GovState>>,
    late: Arc<Services>,
    journal: Option<Arc<RuntimeJournal>>,
    fence: Option<Arc<PredecessorFence>>,
}

/// The drain's shared counts: the bounded waits write them, the progress line reads them.
struct Progress {
    clock: Arc<DrainClock>,
    /// The node whose cores and native seams this drain closes.
    node: Arc<super::plane_node::Node>,
    phase: AtomicU8,
    detached: AtomicU64,
    /// Request joins detached at C1 that have not finished yet.
    open_joins: AtomicU64,
    ticking: AtomicBool,
    sources: OnceLock<ProgressSources>,
}

impl Progress {
    /// `shutdown drain: phase=<p> remaining={..} live_admissions=<n> open_units=<n>
    /// open_joins=<n> held_units=<n> predecessor_fence=<settled|retained:n> elapsed=<s>`. A count
    /// whose owner this build does not have yet (the sealing design's unstamped audit pages and
    /// held units) reads `n/a`, never a made-up 0.
    fn line(&self) -> String {
        let phase = PHASES
            .get(usize::from(self.phase.load(Ordering::Relaxed)))
            .copied()
            .unwrap_or(Phase::Requests);
        let sources = self.sources.get();
        let gov = sources.and_then(|s| s.gov.as_ref());
        let remaining = gov.map(|g| g.drain_remaining()).unwrap_or_default();
        let kernel = sources.and_then(|s| s.late.kernel());
        let records = kernel.as_ref().map_or(0, |k| k.pending().queued());
        // The kernel's door-era open units are deleted (cut); the native seams are the only producer.
        let open_units = self.node.native_open_unit_count();
        let journal = sources
            .and_then(|s| s.journal.as_ref())
            .map_or(0, |j| j.pending_records());
        let fence = match sources
            .and_then(|s| s.fence.as_ref())
            .map_or(0, |f| f.retained())
        {
            0 => "settled".to_string(),
            n => format!("retained:{n}"),
        };
        let elapsed = self
            .clock
            .armed_at()
            .and_then(|deadline| deadline.checked_sub(self.clock.budget()))
            .map(|armed| Instant::now().saturating_duration_since(armed))
            .unwrap_or_default();
        format!(
            "shutdown drain: phase={} remaining={{checkpoints={}, terminal_checkpoints={}, \
             corrections={}, budget_flights={}, metering={}, records={records}, \
             audit_unstamped=n/a, audit_queue={}, journal_records={journal}}} \
             live_admissions={} open_units={open_units} open_joins={} held_units=n/a \
             predecessor_fence={fence} elapsed={:.1}s",
            phase.name(),
            remaining.checkpoints,
            remaining.terminal_checkpoints,
            remaining.corrections,
            remaining.budget_flights,
            remaining.metering,
            if busbar_kernel::audit::auditlog::has_unsettled_audit() {
                "pending"
            } else {
                "empty"
            },
            gov.map_or(0, |g| g.admissions().live()),
            self.open_joins.load(Ordering::Relaxed),
            elapsed.as_secs_f64(),
        )
    }

    fn emit(&self) {
        tracing::info!("{}", self.line());
    }
}

/// The drain owner: the clock and the counts the exit reports.
pub(crate) struct ShutdownDrain {
    request: busbar_kernel::governance::drain::ShutdownRequest,
    coordinating: AtomicBool,
    clock: Arc<DrainClock>,
    progress: Arc<Progress>,
}

impl ShutdownDrain {
    /// The process's drain: it closes the process node, the one every serving generation binds.
    pub(crate) fn new(clock: Arc<DrainClock>) -> Self {
        Self::on_node(clock, super::plane_node::node())
    }

    /// A drain of `node`'s cores and native seams; production passes the process node.
    pub(crate) fn on_node(clock: Arc<DrainClock>, node: Arc<super::plane_node::Node>) -> Self {
        Self {
            request: Default::default(),
            coordinating: AtomicBool::new(false),
            progress: Arc::new(Progress {
                clock: Arc::clone(&clock),
                node,
                phase: AtomicU8::new(0),
                detached: AtomicU64::new(0),
                open_joins: AtomicU64::new(0),
                ticking: AtomicBool::new(false),
                sources: OnceLock::new(),
            }),
            clock,
        }
    }

    pub(crate) fn clock(&self) -> &Arc<DrainClock> {
        &self.clock
    }

    fn node(&self) -> &Arc<super::plane_node::Node> {
        &self.progress.node
    }

    pub(crate) fn detached(&self) -> u64 {
        self.progress.detached.load(Ordering::Relaxed)
    }

    /// The armed deadline's limit for `cut`, if armed.
    fn until(&self, cut: Cut) -> Option<Instant> {
        self.clock.armed_at().map(|at| self.clock.limit(at, cut))
    }

    /// The one body of every primitive. Unarmed, no limit exists: the future runs until it ends
    /// or the first broadcast arms the clock. Armed, it is cut at the phase's limit and returns
    /// at once on expiry (deadline or second signal).
    async fn limited<F: Future>(&self, cut: Cut, fut: F) -> Outcome<F::Output> {
        let mut fut = std::pin::pin!(fut);
        let mut expired = self.clock.expired_rx();
        let deadline = tokio::select! {
            biased;
            r = &mut fut => return Outcome::Done(r),
            at = self.clock.armed() => at,
        };
        let limit = self.clock.limit(deadline, cut);
        tokio::select! {
            biased;
            _ = expired.wait_for(|e| *e) => Outcome::Expired,
            r = tokio::time::timeout_at(limit, fut) => r.map_or(Outcome::Cut, Outcome::Done),
        }
    }

    /// For futures that own no write and only wait for a notification; dropping one cancels
    /// nothing.
    pub(crate) async fn wait<F: Future>(
        &self,
        phase: Phase,
        fut: F,
        cut: Cut,
    ) -> Outcome<F::Output> {
        let out = self.limited(cut, fut).await;
        if !matches!(out, Outcome::Done(_)) {
            tracing::info!(?phase, ?cut, "shutdown drain: phase cut");
        }
        out
    }

    /// A task's join under the phase's cut. On overrun the task is detached, never aborted.
    pub(crate) async fn bounded<T>(
        &self,
        phase: Phase,
        mut h: DrainHandle<T>,
        cut: Cut,
    ) -> Joined<T> {
        match self.limited(cut, &mut h).await {
            Outcome::Done(r) => Joined::Done(r),
            Outcome::Cut | Outcome::Expired => {
                self.progress.detached.fetch_add(1, Ordering::Relaxed);
                tracing::info!(?phase, ?cut, "shutdown drain: task detached at its cut");
                Joined::Detached(h)
            }
        }
    }

    pub(crate) async fn wait_requests<F: Future>(&self, fut: F) -> Outcome<F::Output> {
        self.wait(Phase::Requests, fut, Cut::Requests).await
    }

    pub(crate) async fn bounded_requests<T>(&self, h: DrainHandle<T>) -> Joined<T> {
        self.bounded(Phase::Requests, h, Cut::Requests).await
    }

    /// A phase change: recorded for the periodic line, and one line now.
    fn enter(&self, phase: Phase) {
        let index = PHASES.iter().position(|p| *p == phase).unwrap_or(0);
        self.progress
            .phase
            .store(u8::try_from(index).unwrap_or(0), Ordering::Relaxed);
        self.progress.emit();
    }

    /// The owners the progress line reads; the first registration stands.
    fn report_to(&self, sources: ProgressSources) {
        let _ = self.progress.sources.set(sources);
    }

    fn note_open_joins(&self, open: usize) {
        self.progress
            .open_joins
            .store(u64::try_from(open).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// Once the clock is armed: one progress line per second until the drain owner is dropped
    /// (the process exits first). The task holds no owner of its own, only a weak reference.
    fn start_progress(&self) {
        if self.progress.ticking.swap(true, Ordering::Relaxed) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let progress = Arc::downgrade(&self.progress);
        runtime.spawn(async move {
            let mut every =
                tokio::time::interval_at(Instant::now() + PROGRESS_EVERY, PROGRESS_EVERY);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                let Some(progress) = Weak::upgrade(&progress) else {
                    return;
                };
                progress.emit();
            }
        });
    }
}

/// The lease refresh runs until [6] fires this, immediately before `lease.release()`; every
/// non-retired exit leaves the writer lease to lapse on its own (SHUTDOWN-HANG F4 "Lease").
static RETIRE: LazyLock<tokio::sync::watch::Sender<bool>> =
    LazyLock::new(|| tokio::sync::watch::Sender::new(false));

/// The stop the node lease refresh watches.
pub(crate) fn retire_rx() -> tokio::sync::watch::Receiver<bool> {
    RETIRE.subscribe()
}

/// Everything the serve phase leaves to the drain. `finish` owns it from boot.
pub(crate) struct PostServe<'a> {
    /// The admin listener's serve future (listener mode).
    pub(crate) admin: Option<Pin<Box<dyn Future<Output = ()> + 'a>>>,
    /// The line server (line mode); its code is the exit code of a clean retirement.
    pub(crate) lines: Option<Pin<Box<dyn Future<Output = i32> + 'a>>>,
    /// Data runtimes and transport-plugin listener threads: requests like any other.
    pub(crate) threads: Vec<std::thread::JoinHandle<bool>>,
    pub(crate) work_recovery: JoinHandle<()>,
    pub(crate) generation_workers: Arc<super::min3_candidate::Workers>,
    pub(crate) exports: super::exports::ports::Exports,
    pub(crate) export_captures: Arc<busbar_kernel::export::plugin::Exports>,
    pub(crate) export_observers: Arc<super::export_observer::ExportObservers>,
    pub(crate) export_observer_retry: ExportRetry,
    /// The control runtime's detached-task drain.
    pub(crate) control_drain: Pin<Box<dyn Future<Output = bool> + 'a>>,
    pub(crate) node_lease: Option<crate::root::boot::NodeLeaseTask>,
    pub(crate) core_flusher: JoinHandle<()>,
    /// The flusher: in drain mode it is the money driver [M].
    pub(crate) flusher: Option<JoinHandle<()>>,
    pub(crate) governance: Option<Arc<GovState>>,
    pub(crate) late: Arc<Services>,
    pub(crate) book: Option<NodeBook>,
    pub(crate) startup: busbar_kernel::persistence::startup::Startup,
    /// The start-up predecessor task (F5) and its fence owner, joined and settled in [4].
    pub(crate) predecessor: Option<(JoinHandle<()>, Arc<PredecessorFence>)>,
}

use busbar_kernel::persistence::boot_identity::{undrained_records, PredecessorFence};

/// One synchronous read of the process-wide record ledger, printed on every exit path: the
/// records this process offered that no flush confirmed, closes that may still apply, and
/// records the queue refused.
fn print_exit_snapshot() {
    let report = undrained_records().exit_report();
    for seen in &report.unconfirmed {
        eprintln!("busbar: drain_incomplete_unconfirmed {}", seen.resource());
    }
    for seen in &report.unrecorded {
        eprintln!("busbar: drain_incomplete_unrecorded {}", seen.resource());
    }
}

/// The idle wait of the settle loop.
const DRAIN_PASS_IDLE: Duration = busbar_kernel::governance::DRAIN_PASS_IDLE;

/// The one shutdown sequence of both serve modes. Returns the process exit code.
pub(crate) async fn finish(post: PostServe<'_>, drain: &ShutdownDrain) -> i32 {
    let PostServe {
        admin,
        lines,
        threads,
        work_recovery,
        generation_workers,
        exports,
        export_captures,
        export_observers,
        export_observer_retry,
        control_drain,
        node_lease,
        core_flusher,
        flusher,
        governance,
        late,
        book,
        startup,
        predecessor,
    } = post;
    drain.report_to(ProgressSources {
        gov: governance.clone(),
        late: Arc::clone(&late),
        journal: book.as_ref().map(|book| book.runtime_journal.clone()),
        fence: predecessor.as_ref().map(|(_, fence)| Arc::clone(fence)),
    });
    let mut failures: Vec<String> = Vec::new();
    let mut capture_quiescent = true;

    // Serving: before the first broadcast these are ordinary awaits of the serve futures.
    let mut line_code = 0;
    if let Some(lines) = lines {
        match drain.wait_requests(lines).await {
            Outcome::Done(code) => line_code = code,
            _ => {
                capture_quiescent = false;
                failures.push("line serving did not end by the request cut".into());
            }
        }
        drain.request_shutdown(busbar_kernel::governance::drain::ShutdownIntent::Safety);
    }
    if let Some(admin) = admin {
        let served = drain.wait_requests(admin).await;
        if !matches!(served, Outcome::Done(())) {
            capture_quiescent = false;
            failures.push("admin listener did not drain by the request cut".into());
        }
    }
    busbar_kernel::audit::events::engine_event(busbar_kernel::audit::events::node_drain());
    drain.request_shutdown(busbar_kernel::governance::drain::ShutdownIntent::Safety);
    let _ = drain.wait_requests(drain.clock().armed()).await;
    drain.start_progress();
    let gov = governance.as_ref();

    // [1] Requests, all under C1: every request-serving join, then plane cleanup.
    drain.enter(Phase::Requests);
    // The process upkeep's native sweep (`LeaseTick`) ends at the listeners' stop, and every
    // installed native entry holds its request's governed admission until a drive retires it.
    // From here the drain drives them itself, through requests and settle, so a call that
    // finishes during the drain gives its admission back and the settle wait for no live
    // admission can be met; it stops before the audit phase's own custody drive below.
    let (native_stop, native_stopped) = tokio::sync::watch::channel(false);
    // Spawned by the node and adopted, like the other early-started joins: the join below is
    // the one wait, bounded by `drain.bounded` under the seal cut.
    let native_upkeep = DrainHandle::adopt(drain.node().spawn_native_upkeep(native_stopped));
    match drain.wait_requests(generation_workers.stop()).await {
        Outcome::Done(Ok(())) => {}
        Outcome::Done(Err(error)) => {
            capture_quiescent = false;
            failures.push(format!("generation workers did not stop: {error}"))
        }
        _ => {
            capture_quiescent = false;
            failures.push("generation workers did not stop by the request cut".into());
        }
    }
    let mut detached_joins = Vec::new();
    let threads = DrainHandle::adopt(tokio::task::spawn_blocking(move || {
        let mut failures = Vec::new();
        for worker in threads {
            let name = worker.thread().name().unwrap_or("unnamed").to_owned();
            match worker.join() {
                Ok(true) => {}
                Ok(false) => {
                    failures.push(format!("worker {name} exceeded its detached-work grace"))
                }
                Err(_) => failures.push(format!("worker {name} panicked")),
            }
        }
        failures
    }));
    let recovery = DrainHandle::adopt(work_recovery);
    let controlled = drain.wait_requests(control_drain).await;
    if !matches!(controlled, Outcome::Done(true)) {
        capture_quiescent = false;
        failures.push(
            match controlled {
                Outcome::Done(false) => "control tasks exceeded their detached-work grace",
                _ => "control tasks did not drain by the request cut",
            }
            .into(),
        );
    }
    match drain.bounded_requests(threads).await {
        Joined::Done(Ok(worker_failures)) => {
            capture_quiescent &= worker_failures.is_empty();
            failures.extend(worker_failures);
        }
        Joined::Done(Err(error)) => {
            capture_quiescent = false;
            failures.push(format!("request thread join driver failed: {error}"));
        }
        Joined::Detached(handle) => detached_joins.push(handle),
    }
    match drain.bounded_requests(recovery).await {
        Joined::Done(Ok(())) => {}
        Joined::Done(Err(error)) => {
            capture_quiescent = false;
            failures.push(format!("work recovery did not stop: {error}"));
        }
        Joined::Detached(_) => {
            capture_quiescent = false;
            failures.push("work recovery did not stop by the request cut".into())
        }
    }
    let cleanup = drain
        .wait(
            Phase::Requests,
            async {
                let mut failed = Vec::new();
                if let Some(rate_cards) = crate::root::kernel::ROOT_RATE_CARD.rate_card_store() {
                    if let Err(error) = rate_cards.stop_background().await {
                        failed.push(format!("price publisher did not stop: {error}"));
                    }
                }
                failed
            },
            Cut::Requests,
        )
        .await;
    match cleanup {
        Outcome::Done(failed) => {
            capture_quiescent &= failed.is_empty();
            failures.extend(failed);
        }
        _ => {
            capture_quiescent = false;
            failures.push("plane cleanup did not finish by the request cut".into());
        }
    }
    drain.note_open_joins(detached_joins.len());
    drain.clock().set_requests_done();
    if let Some(gov) = gov {
        gov.admissions().close();
    }

    // [S] Settle, until C2: planes idle, no governed admission alive, every detached request
    // join ended, and every ended unit settled by [M].
    drain.enter(Phase::Settle);
    let settle = drain
        .wait(
            Phase::Settle,
            async {
                let mut passes = drain.clock().passes_rx();
                loop {
                    drain.note_open_joins(
                        detached_joins.iter().filter(|h| !h.is_finished()).count(),
                    );
                    if gov.is_none_or(|g| g.admissions().live() == 0)
                        && detached_joins.iter().all(DrainHandle::is_finished)
                        && !gov.is_some_and(|g| g.has_unsettled_persistence())
                    {
                        break;
                    }
                    tokio::select! {
                        _ = passes.changed() => {}
                        _ = tokio::time::sleep(DRAIN_PASS_IDLE) => {}
                    }
                }
            },
            Cut::Settle,
        )
        .await;
    let settled = matches!(settle, Outcome::Done(()));
    // Capture producers are request work: a live admission or a running request join. Money still
    // unsettled at C2 is the money driver's and is classified at exit; it never keeps the journal
    // from its final flush.
    capture_quiescent &= gov.is_none_or(|g| g.admissions().live() == 0)
        && detached_joins.iter().all(DrainHandle::is_finished);
    for handle in detached_joins {
        if handle.is_finished() {
            match drain.bounded(Phase::Settle, handle, Cut::Settle).await {
                Joined::Done(Ok(worker_failures)) => {
                    capture_quiescent &= worker_failures.is_empty();
                    failures.extend(worker_failures);
                }
                Joined::Done(Err(error)) => {
                    capture_quiescent = false;
                    failures.push(format!("request thread join driver failed: {error}"));
                }
                Joined::Detached(_) => {
                    capture_quiescent = false;
                    failures.push("request thread results unavailable at the settle cut".into());
                }
            }
        }
    }
    if !settled {
        failures.push("requests or governed units still running at the settle cut".into());
    }

    // [3] Plane records and the admin audit queue, until C3.
    drain.enter(Phase::Records);
    let c3 = drain.until(Cut::Seal);
    let records = drain
        .wait(
            Phase::Records,
            drain_records(
                &late,
                c3.map_or(RECORD_DRAIN, |at| {
                    at.saturating_duration_since(Instant::now())
                }),
            ),
            Cut::Seal,
        )
        .await;
    if !matches!(records, Outcome::Done(true)) {
        failures.push("plane record writes remain queued".into());
    }
    // The plane node never drops its drivers, so the counts each plane instance's stated-audit limiter still
    // holds are written now, after the settle cut and ahead of the audit queue's drain (designer 2B point 4).
    busbar_kernel::plane_driver::stated_audit::write_open_counts();
    if let Some(error) = audit_failure(
        drain
            .bounded(
                Phase::Audit,
                DrainHandle::spawn(drain_audit_queue()),
                Cut::Seal,
            )
            .await,
    ) {
        failures.push(error);
    }
    // The drain's own native upkeep ends at its next pass boundary, so the custody drive below
    // is the only driver of the installed entries.
    let _ = native_stop.send(true);
    if let Joined::Done(Err(error)) = drain.bounded(Phase::Audit, native_upkeep, Cut::Seal).await {
        failures.push(format!("native DATA upkeep failed: {error}"));
    }
    // Native DATA audit r2: Node drives its own installed native entries before the journal
    // and notary close. An entry still unresolved at the cut stays installed and is reported.
    match drain
        .bounded(
            Phase::Audit,
            DrainHandle::spawn(drain_native_custody(Arc::clone(drain.node()))),
            Cut::Seal,
        )
        .await
    {
        Joined::Done(Ok(())) => {}
        Joined::Done(Err(error)) => {
            failures.push(format!("native DATA custody driver failed: {error}"))
        }
        Joined::Detached(_) => {
            let node = drain.node();
            failures.push(format!(
                "native DATA custody unresolved at the cut: {} native of {} retained terminal entries",
                node.native_pending(),
                node.terminal_pending(),
            ));
        }
    }

    // [2] money_stop, then the money driver's join, until C3. A panicked driver is replaced by
    // the fallback; nothing is aborted.
    drain.clock().stop_money();
    drain.enter(Phase::Money);
    if let Some(flusher) = flusher {
        match drain
            .bounded(Phase::Money, DrainHandle::adopt(flusher), Cut::Seal)
            .await
        {
            Joined::Done(Ok(())) => {}
            Joined::Done(Err(error)) => {
                failures.push(format!(
                    "background accounting flusher did not complete: {error}"
                ));
                if let Some(gov) = &governance {
                    match drain
                        .bounded(
                            Phase::MoneyFallback,
                            DrainHandle::spawn(money_fallback(gov.clone(), drain.clock().clone())),
                            Cut::Seal,
                        )
                        .await
                    {
                        Joined::Done(Ok(failed)) => failures.extend(failed),
                        Joined::Done(Err(error)) => {
                            failures.push(format!("money fallback failed: {error}"))
                        }
                        Joined::Detached(_) => {
                            failures.push("money fallback did not finish by the seal cut".into())
                        }
                    }
                }
            }
            Joined::Detached(_) => {
                failures.push("money driver did not finish by the seal cut".into());
            }
        }
    }

    // [4] The seal phase, until C3: the predecessor task's join (it was told to stop at the
    // first broadcast and stops at its next step boundary), then the fence settle, which
    // re-drives what it left retained and submits nothing new. Both detach on overrun.
    // SEALING-FIX: the notary stops here (it finishes the step it is in; a staged stamp still
    // commits with the journal's final flush), bounded by Cut::Seal; the final page follows it.
    drain.enter(Phase::Seal);
    if let Some(task) = book
        .as_ref()
        .and_then(|book| book.audit.as_ref())
        .and_then(|audit| audit.take_notary())
    {
        let progress = std::sync::Arc::clone(task.progress());
        let cut_retained = &progress.journal_cut_retained;
        match drain
            .bounded(Phase::Seal, DrainHandle::adopt(task.stop()), Cut::Seal)
            .await
        {
            Joined::Done(Ok(end)) => {
                eprintln!(
                    "busbar: shutdown audit_stamped_through={} audit_committed_through={}",
                    end.stamped_through, end.committed_through
                );
                if end.final_staged == Some(false) {
                    eprintln!("busbar: shutdown audit_final=signer_failed");
                }
                if let Some(why) = end.halted {
                    eprintln!("busbar: shutdown audit_notary=halted:{why}");
                }
                // SEALING-FIX §3.9: a retained cut keeps its store attempt, so [6] refuses
                // retirement with `PendingWork` (exit 75); an Ephemeral store loses nothing.
                if let Some(cut) = end.journal_cut.label() {
                    eprintln!("busbar: shutdown journal_cut={cut}");
                }
            }
            // Lines are durable and linked; the next process on the host seals the tail.
            Joined::Done(Err(_)) => eprintln!("busbar: shutdown audit_notary=panicked"),
            Joined::Detached(_) => {
                eprintln!("busbar: shutdown audit_notary=detached");
                if cut_retained.load(std::sync::atomic::Ordering::Relaxed) {
                    eprintln!("busbar: shutdown journal_cut=retained");
                }
            }
        }
    }
    if let Some((task, fence)) = predecessor {
        if let Joined::Detached(_) = drain
            .bounded(Phase::Seal, DrainHandle::adopt(task), Cut::Seal)
            .await
        {
            failures.push("the start-up predecessor task did not stop by the seal cut".into());
        }
        let settling = Arc::clone(&fence);
        if let Joined::Detached(_) = drain
            .bounded(
                Phase::Seal,
                DrainHandle::spawn(async move { settling.settle().await }),
                Cut::Seal,
            )
            .await
        {
            eprintln!(
                "busbar: shutdown predecessor_fence=retained:{}",
                fence.retained()
            );
        }
    }

    // Fence the actual generation's capture intake, then join every accepted read amendment.
    // A cancelled notification wait leaves the capture task and its native write owned.
    export_captures.close_capture();
    match drain
        .wait(Phase::Audit, export_captures.drain_capture(), Cut::Deadline)
        .await
    {
        Outcome::Done(report) => {
            if report.interrupted {
                failures.push("export capture amendment work was interrupted".into());
            }
        }
        _ => {
            capture_quiescent = false;
            failures
                .push("export capture producers did not quiesce by the shutdown deadline".into());
        }
    }

    // Stop export intake and observe its concrete workers before closing native audit staging.
    // Reuse the original shutdown deadline; no exporter receives a fresh budget.
    let export_deadline = drain
        .until(Cut::Deadline)
        .unwrap_or_else(Instant::now)
        .into_std();
    let mut pumps_quiescent = false;
    match drain
        .bounded(
            Phase::Audit,
            DrainHandle::adopt(tokio::task::spawn_blocking(move || {
                exports.stop_until(export_deadline)
            })),
            Cut::Deadline,
        )
        .await
    {
        Joined::Done(Ok(reports)) => {
            pumps_quiescent = reports.iter().all(|(_, report)| {
                report.worker_stopped && report.queued == 0 && report.in_flight == 0
            });
            for (name, report) in reports {
                if !report.clean() {
                    failures.push(format!("export.{name} did not drain cleanly: {report:?}"));
                }
            }
        }
        Joined::Done(Err(error)) => failures.push(format!("export stop driver failed: {error}")),
        Joined::Detached(_) => {
            failures.push("export workers did not quiesce by the shutdown deadline".into())
        }
    }

    // A failed join is not evidence that its capture callbacks stopped. Preserve intake and
    // the native journal owner for such producers; never seal underneath a detached pump.
    if !capture_quiescent || !pumps_quiescent {
        failures.extend(export_settlement::failures(&export_observers));
        return incomplete(drain, gov, &late, "export_producers", &failures);
    }
    export_observers.stop_intake();
    let mut observations_confirmed = false;
    match drain
        .bounded(
            Phase::Audit,
            DrainHandle::spawn(settle_export_observations(
                Arc::clone(&export_observers),
                Arc::clone(drain.clock()),
            )),
            Cut::Deadline,
        )
        .await
    {
        Joined::Done(Ok(Ok(()))) => observations_confirmed = true,
        Joined::Done(Ok(Err(error))) => failures.push(error),
        Joined::Done(Err(error)) => {
            failures.push(format!(
                "export observation settlement driver failed: {error}"
            ));
        }
        Joined::Detached(_) => {
            failures.push("export loss receipts remain unresolved at the shutdown deadline".into());
        }
    }
    let mut retry_stopped = false;
    match drain
        .bounded(
            Phase::Audit,
            DrainHandle::adopt(export_observer_retry.stop()),
            Cut::Deadline,
        )
        .await
    {
        Joined::Done(Ok(())) => retry_stopped = true,
        Joined::Done(Err(error)) => {
            failures.push(format!("export observation retry worker failed: {error}"));
        }
        Joined::Detached(_) => {
            failures.push("export observation retry worker did not stop by the deadline".into());
        }
    }
    if !observations_confirmed || !retry_stopped || !export_observers.is_settled() {
        failures.extend(export_settlement::failures(&export_observers));
        return incomplete(drain, gov, &late, "export_observations", &failures);
    }

    // [5] Close staging, flush the journal, drain the admin audit queue, then the checks.
    drain.enter(Phase::Journal);
    match drain
        .bounded(
            Phase::Journal,
            DrainHandle::adopt(core_flusher),
            Cut::Deadline,
        )
        .await
    {
        Joined::Done(Ok(())) => {}
        Joined::Done(Err(error)) => {
            failures.push(format!("periodic core audit flusher failed: {error}"))
        }
        Joined::Detached(_) => {
            failures.push("periodic core audit flusher still owns staging at the deadline".into());
            return incomplete(drain, gov, &late, "core_flusher", &failures);
        }
    }
    let runtime = book.as_ref().map(|book| book.runtime_journal.clone());
    if let Some(runtime) = &runtime {
        // The cores' last lines are staged while staging is still open: a line handed over just
        // before shutdown is committed by the flush below, not left in its core.
        let node = Arc::clone(drain.node());
        match drain
            .bounded(
                Phase::Journal,
                DrainHandle::spawn(async move { node.flush_cores().await }),
                Cut::Deadline,
            )
            .await
        {
            Joined::Done(Ok(Ok(()))) => {}
            Joined::Done(Ok(Err(error))) => {
                failures.push(format!("audit lines of the cores were not staged: {error}"))
            }
            Joined::Done(Err(error)) => {
                failures.push(format!("final audit flush of the cores failed: {error}"))
            }
            Joined::Detached(_) => {
                failures.push("final audit flush of the cores reached the deadline".into());
                return incomplete(drain, gov, &late, "core_flush", &failures);
            }
        }
        if let Err(error) = runtime.stop_staging() {
            failures.push(format!("journal staging did not close: {error:?}"));
        }
        let journal = runtime.clone();
        match drain
            .bounded(
                Phase::Journal,
                DrainHandle::spawn(async move { journal.flush().await }),
                Cut::Deadline,
            )
            .await
        {
            Joined::Done(Ok(Ok(()))) => {}
            Joined::Done(Ok(Err(error))) => {
                failures.push(format!("journal originals remain unresolved: {error:?}"))
            }
            Joined::Done(Err(error)) => {
                failures.push(format!("journal final driver failed: {error}"))
            }
            Joined::Detached(_) => failures
                .push("journal flush deadline reached; exact originals remain retained".into()),
        }
        if runtime.pending_records() != 0 {
            failures.push("native journal still owns unpublished originals".into());
        }
    }
    // A late audit producer must leave a visible failure after journal closure. The record
    // ledger's retry task closes first, so only this sequence retries; a record is confirmed
    // only by a drain that began after it (its mark). A record refused while the queue was
    // full gets a second round once the first drain has emptied it.
    let ledger = undrained_records();
    ledger.close_retry_task();
    ledger.retry_unrecorded();
    let mark = ledger.mark();
    let audit = audit_failure(
        drain
            .bounded(
                Phase::Audit,
                DrainHandle::spawn(drain_audit_queue()),
                Cut::Deadline,
            )
            .await,
    );
    match audit {
        Some(error) => failures.push(format!("final audit drain: {error}")),
        None => {
            if !busbar_kernel::audit::auditlog::has_unsettled_audit() {
                ledger.confirm_before(mark);
            }
            if ledger.has_unrecorded() {
                ledger.retry_unrecorded();
                let second = ledger.mark();
                let again = audit_failure(
                    drain
                        .bounded(
                            Phase::Audit,
                            DrainHandle::spawn(drain_audit_queue()),
                            Cut::Deadline,
                        )
                        .await,
                );
                match again {
                    Some(error) => failures.push(format!("final audit drain: {error}")),
                    None => ledger.confirm_before(second),
                }
            }
        }
    }
    if busbar_kernel::audit::auditlog::has_unsettled_audit() {
        failures.push("administrative audit still owns queued or active originals".into());
    }
    if gov.is_some_and(|gov| gov.has_unsettled_persistence()) {
        failures.push("governance still owns unsettled persistence".into());
    }
    if !export_observers.is_settled() {
        failures.extend(export_settlement::failures(&export_observers));
    }
    if drain.clock().expired() {
        return incomplete(drain, gov, &late, "deadline", &failures);
    }
    if !settled || !failures.is_empty() {
        return incomplete(drain, gov, &late, "undrained", &failures);
    }

    // [6] Retire: the lease is released inside, after the refresh is stopped.
    drain.enter(Phase::Retire);
    let drained = Drained {
        governance: governance.clone(),
        runtime,
        export_observers,
    };
    match drain
        .bounded(
            Phase::Retire,
            DrainHandle::spawn(retire_storage(startup, book, drained)),
            Cut::Deadline,
        )
        .await
    {
        Joined::Done(Ok(Ok(()))) => {}
        Joined::Done(Ok(Err(error))) => {
            return incomplete(drain, gov, &late, "retire_refused", &[error]);
        }
        Joined::Done(Err(error)) => {
            return incomplete(drain, gov, &late, "retire_refused", &[error.to_string()]);
        }
        Joined::Detached(_) => {
            return incomplete(
                drain,
                gov,
                &late,
                "deadline",
                &["retirement unconfirmed".to_string()],
            );
        }
    }
    if let Some(lease) = node_lease {
        match drain
            .bounded(Phase::Retire, DrainHandle::adopt(lease), Cut::Deadline)
            .await
        {
            Joined::Done(Ok(Ok(()))) => {}
            Joined::Done(Ok(Err(error))) => {
                tracing::error!(%error, "node lease refresh failed before retirement");
            }
            Joined::Done(Err(error)) => {
                tracing::error!(%error, "node lease task failed before retirement");
            }
            Joined::Detached(_) => {}
        }
    }
    print_exit_snapshot();
    line_code
}

/// A non-retired exit: one classification of custody at this moment, its evidence on stderr.
fn incomplete(
    drain: &ShutdownDrain,
    gov: Option<&Arc<GovState>>,
    late: &Services,
    cause: &'static str,
    failures: &[String],
) -> i32 {
    let custody = gov.map(|g| g.spend_custody()).unwrap_or_default();
    let code = custody.exit_code();
    let live = gov.map_or(0, |g| g.admissions().live());
    busbar_kernel::diag_warn!(
        busbar_kernel::diagnostics::SHUTDOWN_DRAIN_INCOMPLETE,
        cause,
        code,
        live_admissions = live,
        detached = drain.detached(),
        unpersisted = custody.unpersisted.len(),
        in_doubt = custody.in_doubt.len(),
        custody_only = custody.custody_only.len(),
        "shutdown drain incomplete"
    );
    eprintln!(
        "busbar: shutdown drain incomplete: cause={cause} code={code} live_admissions={live} detached={}",
        drain.detached()
    );
    for failure in failures {
        eprintln!("busbar: shutdown: {failure}");
    }
    for (list, items) in [
        ("unpersisted", &custody.unpersisted),
        ("in_doubt", &custody.in_doubt),
        ("custody_only", &custody.custody_only),
    ] {
        for item in items {
            eprintln!("busbar: shutdown {list} {} {}", item.kind, item.detail);
        }
    }
    if custody.spend_unsaved() {
        busbar_kernel::diag_error!(
            busbar_kernel::diagnostics::SHUTDOWN_SPEND_UNPERSISTED,
            unpersisted = custody.unpersisted.len(),
            in_doubt = custody.in_doubt.len(),
            "completed spend is not in durable custody; listed on stderr as evidence"
        );
    }
    for line in open_at_exit_lines(gov, late, drain.node()) {
        eprintln!("busbar: shutdown {line}");
    }
    print_exit_snapshot();
    code
}

/// Every unit still running at exit, one `open_at_exit { .. }` line each, joined with the unit
/// checkpoint book by checkpoint id (a unit with no checkpoint reads `none`), then the
/// admissions alive without an open unit (SHUTDOWN-HANG F4 "Running requests at exit"). One
/// walk, at exit; a running unit never changes the exit code.
fn open_at_exit_lines(
    gov: Option<&Arc<GovState>>,
    _late: &Services,
    node: &super::plane_node::Node,
) -> Vec<String> {
    use std::fmt::Write as _;
    let Some(gov) = gov else {
        return Vec::new();
    };
    // The native path: the money seams of the serving generations are bound to the Node (the
    // kernel's door-era open-unit evidence is deleted).
    let exit = gov.open_at_exit(node.native_open_units());
    let revision = |n: Option<u64>| n.map_or_else(|| "none".to_string(), |n| n.to_string());
    let mut lines = Vec::with_capacity(exit.units.len() + 1);
    for unit in &exit.units {
        let open = &unit.evidence;
        let mut reported = String::new();
        for (at, count) in open.reported.iter().enumerate() {
            let class = open
                .money
                .classes
                .get(count.class as usize)
                .map_or("?", String::as_str);
            let _ = write!(
                reported,
                "{}{class}={}",
                if at == 0 { "" } else { " " },
                count.amount
            );
        }
        lines.push(format!(
            "open_at_exit {{ unit: {}, checkpoint: {}, principal: {}, group: {}, lane: {}, \
             arrived: {}, reported: [{reported}], ledgered: {}, finished: {}, governed: {}, \
             persisted_revision: {}, staged_revision: {} }}",
            open.unit.get(),
            hex::encode(open.checkpoint),
            open.money.key.id,
            open.money.key.group.as_deref().unwrap_or("none"),
            open.money.lane,
            open.money.arrived,
            open.ledgered,
            open.finished,
            open.grant.is_some(),
            revision(unit.persisted_revision),
            revision(unit.staged_revision),
        ));
    }
    lines.push(match exit.admitted_not_open() {
        Some(n) => format!(
            "admitted_not_open={n} live={} distinct_grants={}",
            exit.live, exit.distinct_grants
        ),
        None => format!(
            "admission_count_mismatch live={} distinct_grants={}",
            exit.live, exit.distinct_grants
        ),
    });
    lines
}

fn audit_failure(joined: Joined<Result<(), String>>) -> Option<String> {
    match joined {
        Joined::Done(Ok(Ok(()))) => None,
        Joined::Done(Ok(Err(error))) => Some(error),
        Joined::Done(Err(error)) => Some(format!("administrative audit driver failed: {error}")),
        Joined::Detached(_) => Some("administrative audit drain did not finish by its cut".into()),
    }
}

/// The panic fallback for [M]: today's three drives, budgets final and metering final first,
/// then the unit drive under the paced C3 halt. It never closes staging or flushes the journal,
/// so the seal phase can still stage its final page.
async fn money_fallback(gov: Arc<GovState>, clock: Arc<DrainClock>) -> Vec<String> {
    let mut failures = Vec::new();
    let c3 = clock
        .armed_at()
        .map_or_else(Instant::now, |at| clock.limit(at, Cut::Seal));
    let budget_owner = gov.clone();
    match tokio::spawn(async move { budget_owner.flush_budgets_final().await }).await {
        Ok(flushed) => tracing::info!(flushed, "budget shutdown flush completed"),
        Err(error) => failures.push(format!("budget final driver failed: {error}")),
    }
    let metering_owner = gov.clone();
    match tokio::spawn(async move { metering_owner.flush_metering_final().await }).await {
        Ok(flushed) => tracing::info!(flushed, "metering shutdown flush completed"),
        Err(error) => failures.push(format!("metering final driver failed: {error}")),
    }
    let paced = PacedHalt::new(clock, c3);
    match tokio::spawn(async move { gov.flush_unit_checkpoints_until(&|| paced.halt()).await })
        .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => failures.push(format!("unit checkpoints remain unresolved: {error}")),
        Err(error) => failures.push(format!("unit checkpoint driver failed: {error}")),
    }
    failures
}

/// Stops before a batch that, at the previous batch's pace, would end after C3. A batch slower
/// than the one before it can still cross C3; [2] then detaches the fallback (stated limit).
pub(crate) struct PacedHalt {
    clock: Arc<DrainClock>,
    c3: Instant,
    origin: Instant,
    /// Nanoseconds since `origin` of the previous read; `u64::MAX` before the first.
    last_ns: AtomicU64,
}

impl PacedHalt {
    pub(crate) fn new(clock: Arc<DrainClock>, c3: Instant) -> Self {
        Self {
            clock,
            c3,
            origin: Instant::now(),
            last_ns: AtomicU64::new(u64::MAX),
        }
    }

    pub(crate) fn halt(&self) -> bool {
        let now = Instant::now();
        let at = u64::try_from(now.duration_since(self.origin).as_nanos()).unwrap_or(u64::MAX);
        let prev = self.last_ns.swap(at, Ordering::Relaxed);
        let step = if prev == u64::MAX {
            Duration::ZERO
        } else {
            Duration::from_nanos(at.saturating_sub(prev))
        };
        self.clock.expired() || now + step >= self.c3
    }
}

/// Runs as a drain-owned task: an in-flight native write is detached, never cancelled, at
/// the caller's cut. Checking that same clock between attempts prevents a new retry budget.
async fn settle_export_observations(
    observers: Arc<super::export_observer::ExportObservers>,
    clock: Arc<DrainClock>,
) -> Result<(), String> {
    let deadline = clock
        .armed_at()
        .ok_or("export settlement requires the armed shutdown clock")?;
    let mut last_error = None;
    loop {
        if clock.expired() || tokio::time::Instant::now() >= deadline {
            return Err(last_error.unwrap_or_else(|| {
                "export observation settlement reached the shutdown deadline".into()
            }));
        }
        observers.step();
        if observers.late_callbacks() != 0 {
            return Err("export producer callback arrived after intake closure".into());
        }
        if observers.is_settled() {
            if clock.expired() || tokio::time::Instant::now() >= deadline {
                return Err("export observation pass completed after the shutdown deadline".into());
            }
            return Ok(());
        }
        if let Err(error) = busbar_kernel::audit::auditlog::flush_pending().await {
            last_error = Some(format!("export loss audit remains unresolved: {error}"));
        }
        observers.step();
        if observers.is_settled() {
            // Confirmation after the shared cut cannot establish a timely clean shutdown.
            if clock.expired() || tokio::time::Instant::now() >= deadline {
                return Err("export loss confirmation arrived after the shutdown deadline".into());
            }
            return Ok(());
        }
        tokio::time::sleep(busbar_kernel::governance::DRAIN_PASS_IDLE).await;
    }
}

/// Drive the process Node's installed native DATA entries until none remains. A pass that
/// retires nothing waits one idle interval; the caller's cut bounds the whole drain.
async fn drain_native_custody(node: Arc<super::plane_node::Node>) {
    let mut cursor = None;
    while node.native_pending() != 0 {
        let retired = node.drive_native(&mut cursor).await;
        if retired == 0 && cursor.is_none() {
            tokio::time::sleep(DRAIN_PASS_IDLE).await;
        }
    }
}

async fn drain_audit_queue() -> Result<(), String> {
    // Every count the 5047/5051 limiter still holds is written before the last drain, so a restart
    // loses none.
    busbar_core_connector::egress_audit::flush_held(true);
    // Every audit count the node's audit gate still owes (login and token-exchange refusals) is
    // queued before the last drain: the login guard's last pass in the refresher.
    busbar_kernel::refresh::last_pass();
    if !busbar_kernel::audit::auditlog::has_unsettled_audit() {
        return Ok(());
    }
    match tokio::spawn(busbar_kernel::audit::auditlog::flush_pending()).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(format!(
            "administrative audit originals remain unresolved: {error}"
        )),
        Err(error) => Err(format!("administrative audit driver failed: {error}")),
    }
}

/// Native retirement requires the successful drain result from this same book.
/// The startup owner additionally refuses retirement while CoreStore retains any
/// uncertain physical attempt, including attempts owned outside governance.
async fn retire_storage(
    mut startup: busbar_kernel::persistence::startup::Startup,
    book: Option<NodeBook>,
    drained: Drained,
) -> Result<(), String> {
    use busbar_kernel::persistence::startup::Progress;
    if !drained.export_observers.is_settled() {
        return Err("export observers changed after their final drain".into());
    }
    let core = startup
        .store()
        .ok_or("Store was not admitted for retirement")?;
    if let Some(gov) = &drained.governance {
        if !Arc::ptr_eq(
            &core,
            &gov.core_store_handle().map_err(|error| error.to_string())?,
        ) {
            return Err("shutdown drain belongs to another governance Store".into());
        }
        if gov.has_unsettled_persistence() {
            return Err("governance acquired unsettled persistence after its final drain".into());
        }
    }
    match (&book, &drained.runtime) {
        (Some(book), Some(runtime)) if Arc::ptr_eq(&book.runtime_journal, runtime) => {
            if !runtime.is_bound_to(&core) {
                return Err("shutdown journal belongs to another Store".into());
            }
            if runtime.pending_records() != 0 {
                return Err(
                    "native journal still owns unpublished originals; writer was not retired"
                        .into(),
                );
            }
            if let Some(lease) = &book.node_lease {
                RETIRE.send_replace(true);
                lease.release().await?;
            }
        }
        (None, None) => {}
        _ => return Err("shutdown drain belongs to another journal generation".into()),
    }
    if busbar_kernel::audit::auditlog::has_unsettled_audit() {
        return Err("administrative audit acquired originals after its final drain".into());
    }
    if !drained.export_observers.is_settled() {
        return Err("export producer callback arrived before writer retirement".into());
    }
    // Refuse before `begin_retirement` stops Store admission: a refused retirement keeps the
    // writer admitted so a detached owner can still reconcile its retained attempt exactly.
    let pending = core
        .pending_operations()
        .map_err(|error| format!("Store writer retirement refused: {error:?}"))?;
    if pending != 0 {
        return Err(format!(
            "Store writer retirement refused: PendingWork ({pending} retained operations)"
        ));
    }
    startup
        .begin_retirement()
        .map_err(|error| format!("Store writer retirement refused: {error:?}"))?;
    loop {
        match startup
            .advance()
            .await
            .map_err(|error| format!("Store writer retirement: {error:?}"))?
        {
            Progress::Advanced => {}
            Progress::Retired => return Ok(()),
            _ => return Err("Store writer retirement remains unconfirmed".into()),
        }
    }
}

#[cfg(test)]
#[path = "tests/shutdown.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/shutdown_drain.rs"]
mod drain_tests;

#[cfg(test)]
#[path = "tests/export_shutdown.rs"]
mod export_tests;

#[cfg(test)]
#[path = "tests/shutdown_deregister.rs"]
mod deregister_tests;
