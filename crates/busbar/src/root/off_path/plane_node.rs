// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The node's end post, built once when the node starts; the exit walk's read of its native money
//! seams; and the flusher's per-interval aggregate refusal lines.

use std::sync::{Arc, Mutex, Weak};

use busbar_contract::caps::{OriginKind, Outcome};
use busbar_kernel_audit::{
    AuditInputs, Controls, FinishClass as RecordFinish, OpClassId as RecordOpClass, OutcomeFacts,
    Subject, Usage as RecordUsage, What,
};
use foldhash::HashMap;

use crate::root::durability::core_audit::RefusalCount;
use crate::root::plane_node::{
    policy_in_force, rate_card_in_force, Node, NodeEndPost, REFUSALS_OP_CLASS,
};

impl NodeEndPost {
    /// The end post over `node`, with its open-unit shards.
    #[must_use]
    pub fn new(node: Arc<Node>) -> Self {
        let open = (0..busbar_kernel::inflight::SHARDS)
            .map(|_| Mutex::new(HashMap::default()))
            .collect();
        NodeEndPost {
            node: Arc::downgrade(&node),
            open,
        }
    }
}

/// The exit walk's read of the native money seams: called only by `shutdown` (the drain's progress line
/// and the open-units report at exit), never per request.
impl Node {
    /// The bound seams that are still alive, read outside every money lock.
    fn native_money_live(&self) -> Vec<Arc<busbar_kernel::plane_driver::PlaneMoney>> {
        self.native_money
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .collect()
    }

    /// SHUTDOWN-HANG F4 on the native path: every unit still open in a native serving
    /// generation's money seam, read once at exit, off the request path. Each seam is walked
    /// once; the evidence shares the unit's money facts and holds a clone of its grant.
    pub(crate) fn native_open_units(&self) -> Vec<busbar_kernel::plane_driver::OpenUnitEvidence> {
        let mut out = Vec::new();
        for money in self.native_money_live() {
            busbar_kernel::plane_driver::MoneySeam::open_units(money.as_ref(), &mut out);
        }
        out
    }

    /// How many native units are open, for the drain's progress line: a count, no evidence.
    pub(crate) fn native_open_unit_count(&self) -> usize {
        self.native_money_live()
            .iter()
            .map(|money| money.open_units())
            .sum()
    }
}

/// The flusher's aggregate refusal lines (design 2, A3). [`Node::flush_cores`] stages them once per
/// flush (a tick of `advanced.usage_flush_interval_ms`, or an administrative wake), one per
/// (listener, reason) counted in the interval: per interval, never per request.
impl Node {
    /// Stage one aggregate line per refusal count of the interval `from_ms`..`to_ms` into `held`,
    /// after the flush's unit lines. A count that is not staged (an earlier stage of this flush was
    /// `refused`, the node clock is unusable, or the journal refuses this stage) is handed back in
    /// `unstaged`, in order, for the next flush.
    pub(crate) fn stage_refusal_lines(
        &self,
        held: &mut crate::root::durability::Durability,
        refusals: Vec<RefusalCount>,
        refused: bool,
        (from_ms, to_ms): (u64, u64),
        unstaged: &mut Vec<RefusalCount>,
    ) {
        for count in refusals {
            let staged = !refused
                && self.checked_mono().is_ok_and(|mono| {
                    let inputs = self.refusal_line(&count, from_ms, to_ms, mono);
                    let pass = busbar_kernel::teller::verb_audit_pass(&self.kernel);
                    held.stage_line(inputs, pass, &self.durability_token)
                        .is_ok()
                });
            if !staged {
                unstaged.push(count);
            }
        }
    }

    /// The one aggregate line for `count` refusals of one (listener, reason) between `from_ms`
    /// and `to_ms`: subject `Aggregate`, op class `refusals`, the listener in `destination`, the
    /// count in `attempts_total`, the interval's start in `wall_ms` and its end in `wall`.
    fn refusal_line(
        &self,
        count: &crate::root::durability::core_audit::RefusalCount,
        from_ms: u64,
        to_ms: u64,
        mono: u64,
    ) -> AuditInputs {
        let rate_card = crate::root::kernel::ROOT_RATE_CARD.pin();
        AuditInputs {
            subject: Subject::Aggregate,
            what: What {
                unit_key: self.mint(),
                incarnation: 0,
                op_class: RecordOpClass::new(REFUSALS_OP_CLASS),
                destination: Some(busbar_contract::kept::Text::Shared(std::sync::Arc::from(
                    count.listener.as_ref(),
                ))),
                parent: None,
                pre_hook_head: None,
                post_hook_head: None,
            },
            wall: to_ms / 1_000,
            mono,
            origin: self.kernel.origin(OriginKind::Arrival),
            outcome: OutcomeFacts {
                unit_end: Outcome::Refused(count.step, count.reason),
                step: Some(count.step),
                finish: RecordFinish::Error,
                hook_failed: false,
                emission_delta: 0,
                stale_policy: false,
            },
            usage: RecordUsage {
                lines: Vec::new(),
                tier_bp: 10_000,
                fee_count: 0,
                rate_card_version: rate_card_in_force(rate_card.as_ref(), to_ms),
                bucket_chain_ref: String::new(),
            },
            controls: Controls {
                policy_epoch: policy_in_force(rate_card.as_ref(), to_ms),
                ..Controls::default()
            },
            correlation_label: None,
            unit: busbar_kernel_audit::UnitFacts {
                status: count.status,
                attempts_total: u32::try_from(count.count).unwrap_or(u32::MAX),
                boot_nonce: busbar_kernel::snapshot::boot_nonce(),
                ..busbar_kernel_audit::UnitFacts::at(from_ms)
            },
        }
    }
}

/// THE FLUSH AND ITS FLUSHER (design 2, A3): the node's background worker (started once, by `main`)
/// pulls every core once per interval of `advanced.usage_flush_interval_ms`, or when an
/// administrative change or a metered request under `advanced.wait_for_commit` wakes it; the drain
/// runs one last flush. Per interval, never per request.
impl Node {
    /// ONE FLUSH (design 2, A3): pull every core, link each line into the chain in monotonic
    /// order, write one aggregate line per non-zero (listener, reason) refusal count of the
    /// interval, and commit the group with everything else the journal holds. The notary signs the
    /// head this publishes. What could not be staged or committed is carried to the next flush;
    /// waiters are released only by a commit that holds their item.
    pub(crate) async fn flush_cores(&self) -> Result<(), String> {
        let (Some(book), Some(journal)) = (self.book.get(), self.lane.get()) else {
            return Ok(());
        };
        let (from_ms, to_ms) = self.cores.interval(self.clock.now());
        let mut pulled = self.cores.pull();
        // Judged without this flusher's own stall report, which must never stop its recovery.
        if let Some(why) = journal.refuses_staging() {
            self.cores.carry(pulled);
            return Err(why);
        }
        let refusals = std::mem::take(&mut pulled.refusals);
        // A stage the journal refuses after `refuses_staging` passed (its buffer filled during
        // this pull, say) hands its line back: it and every line after it are kept, in order, for
        // the next flush, and nothing of this pull is settled. A line is never dropped, so a later
        // commit can never settle the waiter of a line it does not hold.
        let mut refused = false;
        let mut unstaged = Vec::new();
        {
            busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
            let mut held = book
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let pass = busbar_kernel::teller::verb_audit_pass(&self.kernel);
            for prepared in std::mem::take(&mut pulled.kept) {
                if refused {
                    pulled.kept.push(prepared);
                    continue;
                }
                if let Err(back) = held.stage_kept(prepared, &pass, &self.durability_token) {
                    refused = true;
                    pulled.kept.push(*back);
                }
            }
            for (core, inputs) in std::mem::take(&mut pulled.lines) {
                if refused {
                    unstaged.push((core, inputs));
                    continue;
                }
                let prepared = held.prepare_line(inputs);
                if let Err(back) = held.stage_kept(prepared, &pass, &self.durability_token) {
                    refused = true;
                    pulled.kept.push(*back);
                }
            }
            self.stage_refusal_lines(
                &mut held,
                refusals,
                refused,
                (from_ms, to_ms),
                &mut pulled.refusals,
            );
        }
        let flushed = journal.flush().await;
        if refused || !pulled.refusals.is_empty() {
            let kept = pulled.kept.len() + unstaged.len();
            pulled.lines = unstaged;
            self.cores.carry(pulled);
            return Err(format!(
                "audit staging refused ({kept} lines kept for the next flush)"
            ));
        }
        match flushed {
            Ok(()) => {
                for (core, through) in pulled.cores {
                    core.records().settled(through);
                }
                self.cores.good(tokio::time::Instant::now());
                Ok(())
            }
            Err(error) => {
                // Staged lines stay with the journal, which retries them; their waiters are
                // released by the next flush that commits.
                self.cores.carry(pulled);
                Err(crate::root::cold::native_journal_refused(&error))
            }
        }
    }

    /// THE FLUSHER (design 2, A3): pulls every core every `advanced.usage_flush_interval_ms`
    /// (read at each tick: a live change applies at the next one), or at once when an
    /// administrative change or a metered request under `advanced.wait_for_commit` asks. A request
    /// never wakes it otherwise. A flush that fails is retried at the next tick; the first failure
    /// after a good flush is logged, and the stall is reported once it passes the stall limit.
    pub(crate) async fn run_core_flusher(self: Arc<Self>) {
        let shutdown = busbar_kernel::detached::worker_shutdown();
        self.cores.started(tokio::time::Instant::now());
        // THE SWITCH (designer 1 point 2): money ticks on its OWN loop, never behind an audit
        // await; this loop is the audit flush only. This loop stops flushing at the worker stop;
        // money keeps ticking through the drain until the final pass seals (FX-B5).
        let money = tokio::spawn(Arc::clone(&self).run_money_flusher(shutdown.clone()));
        // ITS OWN WATCH (15:33 point 7): a task of its own, never this loop's select, so a hung
        // audit flush or a panic of this loop neither delays nor drops the money flusher's judge.
        let money =
            tokio::spawn(
                Arc::clone(&self).watch_money_flusher(money, shutdown.clone(), || {
                    crate::root::exit::exit(70);
                }),
            );
        let mut failing = false;
        let mut reported = false;
        loop {
            // The one effective flush interval, read at each wait (CHANGE 2: no clamp of its own).
            let every = busbar_kernel::config::limits::flush_interval();
            let stopping = tokio::select! {
                biased;
                () = busbar_kernel::detached::shutdown_fired(shutdown.clone()) => true,
                () = self.cores.wake().notified() => false,
                () = tokio::time::sleep(every) => false,
            };
            // THE SWITCH (B13): the graceful stop's final batch (`final_pass` under `FinalFlush`)
            // is the ONE last flush. Stopping, or once the final flush has sealed, this loop never
            // flushes again: a second flusher racing the final pass could commit after the exit
            // decided what was saved.
            if stopping || !self.final_flush.admits_flush() {
                // A queued admin audit row is handed to the audit log once more on the way out, so
                // the final pass's audit flush can still carry it (never awaited).
                busbar_kernel::audit::auditlog::drain_queued_audit();
                // THE HAND-OVER (FX-B5): the money loop keeps committing through the drain ([1]
                // requests, [S] settle, [3], [4]) and stops at its first boundary after the final
                // flush seals (never cancelled mid-commit). This join is therefore the hand-over:
                // the final pass waits for it (`final_batch`), so the money flusher and the final
                // pass never commit concurrently. Its watch judges its end (a panic while stopping
                // is logged there; the exit is decided by shutdown::incomplete through
                // `tails.holds()`).
                if let Err(error) = money.await {
                    tracing::error!(%error, "the money flusher's watch failed while stopping");
                }
                return;
            }
            match self.flush_cores().await {
                Ok(()) => {
                    if let Some(journal) = self.lane.get() {
                        journal.set_flusher_stalled(false);
                    }
                    if failing {
                        tracing::info!("audit flusher committed again; durable service resumed");
                    }
                    // ADMIN-API-1.6 section 17: the outage a `store.disconnected` row opened ends here.
                    if reported {
                        busbar_kernel::audit::events::engine_event(
                            busbar_kernel::audit::events::store_connected(),
                        );
                    }
                    (failing, reported) = (false, false);
                }
                Err(why) => {
                    if !failing {
                        tracing::warn!(reason = %why, "audit flusher could not commit; retrying each tick");
                    }
                    failing = true;
                    let stalled = self.cores.stalled(tokio::time::Instant::now());
                    if stalled {
                        // The one flag the billable open's gate reads (`refuses_money`).
                        if let Some(journal) = self.lane.get() {
                            journal.set_flusher_stalled(true);
                        }
                    }
                    if !reported && stalled {
                        busbar_kernel::diag_error!(
                            busbar_kernel::diagnostics::DURABILITY_STALLED,
                            reason = %why,
                            "records have not been committed for longer than the stall limit; \
                             requests that need a record are refused"
                        );
                        busbar_kernel::audit::events::engine_event(
                            busbar_kernel::audit::events::store_disconnected(),
                        );
                        reported = true;
                    }
                }
            }
            // PLUGIN-FAULT-POLICY v3: an open store instance whose cooldown passed is probed here, by one
            // background `clock` call on its own task (never a request, and never awaited by this tick).
            // A stopping tick returned above, so this tick is never one.
            busbar_plugin_loader::instance::probe_open_stores();
            // An admin audit row queued on a thread with no runtime (the plugin watchdog's) is
            // drained here, within one interval of being queued, and by the stop branch above.
            busbar_kernel::audit::auditlog::drain_queued_audit();
        }
    }

    /// THE MONEY FLUSHER'S OWN WATCH (designer 1A point 2b, 15:33 point 7): run as its own task,
    /// so neither a hung audit flush nor a core-flusher panic delays or drops it. The money flusher
    /// never ends outside shutdown or the sealed final flush; if it does (a panic, an abort, a
    /// return), money can no longer be committed and `dead` runs (production: exit 70, saved state
    /// unknown), never serving on with a dead writer. A stop is not a death: the exit is decided by
    /// shutdown through `tails.holds()`; a panic while stopping is logged. A flusher that panics in
    /// the instant before shutdown is signalled is therefore logged as a stop, not exited 70 here
    /// (designer 1A, 16:00 CHANGE 4, accepted): the exit is still held by `tails.holds()`, which
    /// the shutdown walk reads, so the unsaved tails it left behind still decide the exit code.
    pub(crate) async fn watch_money_flusher(
        self: Arc<Self>,
        money: tokio::task::JoinHandle<()>,
        shutdown: Option<tokio::sync::watch::Receiver<bool>>,
        dead: impl FnOnce() + Send,
    ) {
        let ended = money.await;
        if !self.tails.attached() {
            return;
        }
        let stopping =
            shutdown.as_ref().is_some_and(|rx| *rx.borrow()) || !self.final_flush.admits_flush();
        if stopping {
            if let Err(error) = ended {
                tracing::error!(%error, "the money flusher failed while stopping");
            }
            return;
        }
        tracing::error!(
            ended = ?ended.as_ref().map(|_| "returned"),
            "the money flusher ended outside shutdown; money cannot be committed; exiting 70"
        );
        dead();
    }

    /// THE MONEY FLUSHER (owner rule AUDIT-FINAL, designer 1 point 2): every
    /// `advanced.usage_flush_interval_ms` (read at each tick), money's own per-node writer commits
    /// every tail handed since the last tick. It never awaits the audit flush, works with no
    /// journal bound, and keeps its own stall latch (`TailBook::refuses_money`).
    ///
    /// It TICKS FIRST (FX-B5): the latch's last commit was stamped when the latch was made at
    /// boot, so a flusher that slept first would leave a slow boot's age on the first billable
    /// open and trip the latch on a healthy store; the first tick (an empty one writes nothing)
    /// restarts that clock as the flusher starts.
    ///
    /// It KEEPS TICKING THROUGH THE DRAIN (FX-B5): the worker stop fires before the drain's
    /// requests, settle and seal phases, and every tail handed in them is committed here, so a
    /// kill inside the drain loses only the tails since the last tick, and a drain longer than
    /// the stall limit raises no BUSBAR-2060. It returns BEFORE a tick once the final flush
    /// sealed (B13): the final batch is the one last money commit, and the final pass starts only
    /// after this task ended (the hand-over: `final_batch` joins the core flusher, which joins
    /// this task), so the two never commit concurrently.
    async fn run_money_flusher(
        self: Arc<Self>,
        shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    ) {
        if !self.tails.attached() {
            return;
        }
        let mut changes = busbar_kernel::config::limits::flush_interval_changes();
        loop {
            if !self.final_flush.admits_flush() {
                return;
            }
            // The tick timer's latch judgement, then the tick.
            self.tails.observe();
            let _committed = self.tails.commit().await;
            // The one effective interval (15:33 point 4), the one the latch's limit reads.
            let every = busbar_kernel::config::limits::flush_interval();
            // A config publish that changes it wakes this wait (16:00 FREEZE ITEM): the latch keeps
            // the old (longer) stall limit until the next committed batch and applies the new one
            // from it (`MoneyLatch::limit_ms`, designer full read 23:15 area 2). So the flusher
            // ticks at once, making that commit now rather than at the end of an old, longer
            // sleep, and then sleeps the new period.
            tokio::select! {
                biased;
                changed = changes.changed() => {
                    if changed.is_err() {
                        // The sender is process-wide and never dropped; never spin if it were.
                        std::future::pending::<()>().await;
                    }
                }
                () = tokio::time::sleep(every) => {}
                // The hand-over is prompt: once the worker stop fired, a sealed final flush ends
                // this wait within one poll, never a whole (possibly long) interval later.
                () = self.sealed(shutdown.clone()) => {}
            }
        }
    }

    /// Ends once the final flush has sealed, polled only after the worker stop fired (during the
    /// drain, never while serving): the money flusher's wait ends within `SEAL_POLL` of the seal.
    async fn sealed(&self, shutdown: Option<tokio::sync::watch::Receiver<bool>>) {
        busbar_kernel::detached::shutdown_fired(shutdown).await;
        while self.final_flush.admits_flush() {
            tokio::time::sleep(SEAL_POLL).await;
        }
    }

    /// THE GRACEFUL STOP'S ONE FINAL BATCH WITH ITS HAND-OVER (FX-B5): `FinalFlush::run` seals
    /// (from then on the money flusher stops at its next boundary and never ticks again), and its
    /// FIRST pass joins `core_flusher` before anything is committed. The core flusher stopped its
    /// audit flushes at the worker stop and ends only once the money flusher it joins has ended,
    /// so the final pass never commits beside a periodic flusher. A core flusher that failed is
    /// answered as the second value (a failure the stop reports; the pass still runs); one that
    /// never ends holds the run, which the caller's drain bound detaches.
    pub(crate) async fn final_batch<R, RF>(
        self: Arc<Self>,
        core_flusher: tokio::task::JoinHandle<()>,
        retire: R,
        until: tokio::time::Instant,
        retry: std::time::Duration,
    ) -> (
        busbar_kernel::governance::batch::final_flush::Ended,
        Option<String>,
    )
    where
        R: FnOnce() -> RF,
        RF: std::future::Future<Output = Result<(), String>>,
    {
        let failed: Arc<std::sync::OnceLock<String>> = Arc::default();
        let mut flusher = Some(core_flusher);
        let passes = Arc::clone(&self);
        let seen = Arc::clone(&failed);
        let ended = self
            .final_flush
            .run(
                || (),
                move || {
                    let flusher = flusher.take();
                    let node = Arc::clone(&passes);
                    let seen = Arc::clone(&seen);
                    async move {
                        if let Some(flusher) = flusher {
                            if let Err(error) = flusher.await {
                                let _ = seen
                                    .set(format!("periodic core audit flusher failed: {error}"));
                            }
                        }
                        node.final_pass().await
                    }
                },
                retire,
                until,
                retry,
            )
            .await;
        (ended, failed.get().cloned())
    }

    /// THE GRACEFUL STOP'S FINAL PASS (B6 `FlushPass`): the audit flush when audit is on, then the
    /// money commit of every tail still held. Applied only when the money commit took every tail
    /// AND the audit flush staged and committed every line; fenced when either lost its writer
    /// authority (nothing later can apply); anything else is unavailable, retried by
    /// `FinalFlush::run` until its bound.
    pub(crate) async fn final_pass(
        &self,
    ) -> busbar_kernel::governance::batch::final_flush::FlushPass {
        use busbar_kernel::governance::batch::final_flush::FlushPass;
        use busbar_kernel::persistence::journal::runtime::RuntimeError;
        let (audit, money) = tokio::join!(self.flush_cores(), self.tails.commit());
        // IX-J CHANGE 1 (designer 1A-switch 19:07): the run work this pass's money decided (a
        // create's committed binding: its work row; a receipted run: its settle) is done here,
        // bounded by the stall limit, never left to the lane's server the exit does not wait for.
        // Work rows are not money: running out of the bound changes no pass verdict.
        if matches!(money, FlushPass::Applied) {
            if let Some(limit) = self.tails.latch().map(|latch| latch.limit()) {
                if !self.tails.run_lanes(limit).await {
                    tracing::warn!(
                        ?limit,
                        "the run work of the final money pass did not finish within the stall \
                         limit; its runs are closed by their ceilings"
                    );
                }
            }
        }
        let audit_fenced = self
            .lane
            .get()
            .and_then(|journal| journal.failed())
            .is_some_and(|failed| matches!(failed, RuntimeError::Authority));
        // MW maps a sticky refusal to Fenced (terminal), never Unavailable.
        match (audit, money) {
            (_, FlushPass::Fenced(why)) => FlushPass::Fenced(format!("money commit: {why}")),
            _ if audit_fenced => {
                FlushPass::Fenced("the audit journal lost its writer authority".into())
            }
            (Ok(()), FlushPass::Applied) if !self.tails.holds() => FlushPass::Applied,
            (Ok(()), FlushPass::Applied) => {
                FlushPass::Unavailable("money tails were handed during the final pass".into())
            }
            (Err(why), _) => FlushPass::Unavailable(why),
            (Ok(()), FlushPass::Unavailable(why)) => {
                FlushPass::Unavailable(format!("money commit: {why}"))
            }
        }
    }
}

/// How often the draining money flusher looks for the final flush's seal (FX-B5 hand-over).
const SEAL_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// Each native serving generation binds its money seam once, where the generation is composed
/// (a start or a reload), never per request.
impl Node {
    /// Bind one native serving generation's money seam for the exit walk. Called where the
    /// generation is composed, before any of its units opens. Binding the same seam again is a
    /// no-op; seams already destroyed are dropped here, so the list is as long as the generations
    /// that still hold a unit.
    pub(crate) fn bind_native_money(&self, money: &Arc<busbar_kernel::plane_driver::PlaneMoney>) {
        let mut held = self
            .native_money
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.retain(|seen| seen.strong_count() != 0);
        if !held
            .iter()
            .any(|seen| std::ptr::eq(seen.as_ptr(), Arc::as_ptr(money)))
        {
            held.push(Arc::downgrade(money));
        }
    }
}
