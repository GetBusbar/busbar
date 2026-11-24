// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NODE'S MONEY TAILS (M10 cold path, THE SWITCH). Every finished unit's money is a
//! [`MoneyTail`] the kernel seam builds from exactly what the in-memory appliers applied
//! (`governance::batch::seam`; net at end: one tail per finished unit). The seam hands each one
//! here ([`TailBook::hand`], installed once at boot as the seam's sink) into a PER-CORE outbox
//! (one shard per request thread: no process-wide lock per tail). Each tick the core flusher hands
//! every tail taken since the last tick to MONEY'S OWN per-node writer ([`TailBook::commit`] over
//! MW's [`MoneyWriter::tick`]). Owner rule AUDIT-FINAL: money is decoupled from audit: its
//! candidate has its own watermark row, it never waits on the audit flush, and it works with no
//! journal at all.
//!
//! MONEY'S OWN LATCH ([`TailBook::refuses_money`], read by the node's money gate): billable work
//! is refused, counted, once the writer has not applied a tick for longer than the one stall limit
//! (`core_audit::stall_limit`: max(2 s, 3 intervals)), or once the outbox holds
//! [`MAX_PENDING_TAILS`] tails; it clears by itself after the next applied tick.
//!
//! EXACTLY ONCE is the writer's (MW): a tail handed to `tick` is the writer's until committed (it
//! keeps it across an uncertain or refused tick and re-drives the identical attempt). This book
//! never hands a tail twice: a tail is either pending here or held by the writer.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use busbar_kernel::governance::batch::final_flush::commit::{MoneyWriter, TickEnd};
use busbar_kernel::governance::batch::seam::{self, Built};
use busbar_kernel::governance::batch::MoneyTail;

/// Outbox shards: one per request thread, round robin.
const SHARDS: usize = 64;
/// The outbox bound: past it billable work is refused (counted) until a tick drains it. Never a
/// reason to drop a tail already handed.
pub(crate) const MAX_PENDING_TAILS: usize = 262_144;

thread_local! {
    /// This thread's outbox shard, assigned at its first tail.
    static SHARD: Cell<Option<usize>> = const { Cell::new(None) };
}
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

fn shard_of_this_thread() -> usize {
    SHARD.with(|shard| {
        shard.get().unwrap_or_else(|| {
            let at = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS;
            shard.set(Some(at));
            at
        })
    })
}

/// One node's money tails on their way to its own money writer.
pub(crate) struct TailBook {
    /// The node's money writer (bound once at boot, before the seam's sink is installed). Its
    /// `tick` takes `&mut`: the core flusher tick and the final batch take turns on this lock.
    writer: OnceLock<tokio::sync::Mutex<MoneyWriter>>,
    /// Handed by the seam since the last tick: per-core shards, each oldest first.
    pending: Box<[Mutex<Vec<MoneyTail>>]>,
    /// Tails pending here (the outbox bound's count).
    pending_count: AtomicUsize,
    /// Tails the writer holds, not yet committed (as of its last tick).
    held_by_writer: AtomicUsize,
    /// A tick is running: its tails are neither pending here nor known committed.
    ticking: AtomicUsize,
    /// Tails the seam built as refused (its own counter and alarm are the seam's): never carried.
    refused: AtomicU64,
    /// The generation the previous applied tick closed (the committed watermark's next value).
    applied_generation: AtomicU64,
    /// Since when no tick applied (none while healthy).
    failing_since: Mutex<Option<tokio::time::Instant>>,
    /// The money latch: set past the stall limit, cleared by the next applied tick.
    stalled: AtomicBool,
    /// The outbox bound ([`MAX_PENDING_TAILS`]; smaller only in tests).
    bound: usize,
}

impl Default for TailBook {
    fn default() -> Self {
        Self {
            writer: OnceLock::new(),
            pending: (0..SHARDS).map(|_| Mutex::new(Vec::new())).collect(),
            pending_count: AtomicUsize::new(0),
            held_by_writer: AtomicUsize::new(0),
            ticking: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            applied_generation: AtomicU64::new(0),
            failing_since: Mutex::new(None),
            stalled: AtomicBool::new(false),
            bound: MAX_PENDING_TAILS,
        }
    }
}

#[cfg(test)]
impl TailBook {
    /// A book whose outbox refuses at `bound` tails (the latch test's small bound).
    pub(crate) fn with_bound(bound: usize) -> Self {
        Self {
            bound,
            ..Self::default()
        }
    }
}

impl std::fmt::Debug for TailBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailBook").finish_non_exhaustive()
    }
}

/// How one money tick ended, in the final batch's terms.
#[derive(Debug)]
pub(crate) enum MoneyCommitted {
    /// Every tail handed so far is committed (or there was none).
    Applied,
    /// This node no longer holds writer authority: nothing later can apply.
    Fenced(String),
    /// Not committed now; the writer keeps the tails for the next tick.
    Unavailable(String),
}

impl TailBook {
    /// Bind the node's money writer (boot, once, before the seam's sink is installed).
    pub(crate) fn bind(&self, writer: MoneyWriter) -> Result<(), &'static str> {
        self.writer
            .set(tokio::sync::Mutex::new(writer))
            .map_err(|_| "the node's money writer is already bound")
    }

    /// Whether the node carries money on the cold path (its money writer is bound).
    #[must_use]
    pub(crate) fn attached(&self) -> bool {
        self.writer.get().is_some()
    }

    /// THE SEAM'S SINK: one finished tail, into this thread's outbox shard. A refused tail is
    /// counted here as well as by the seam (its unit's money could not be built; the seam alarmed it).
    pub(crate) fn hand(&self, built: Built) {
        match built.tail {
            Ok(tail) if !tail.is_empty() => {
                self.pending[shard_of_this_thread()]
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(tail);
                self.pending_count.fetch_add(1, Ordering::AcqRel);
            }
            Ok(_) => {}
            Err(_) => {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The tails the seam refused to build (each also counted and alarmed by the seam).
    #[must_use]
    pub(crate) fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    fn take(&self) -> Vec<MoneyTail> {
        let mut out = Vec::new();
        for shard in self.pending.iter() {
            let mut held = shard.lock().unwrap_or_else(PoisonError::into_inner);
            out.append(&mut held);
        }
        self.pending_count.fetch_sub(out.len(), Ordering::AcqRel);
        out
    }

    /// MONEY'S OWN LATCH, read by every billable open: `Some(reason)` past the one stall limit
    /// with no applied tick, or with the outbox at its bound. Two relaxed loads when healthy.
    #[must_use]
    pub(crate) fn refuses_money(&self) -> Option<&'static str> {
        if self.stalled.load(Ordering::Relaxed) {
            return Some("money has not been committed within the stall limit");
        }
        if self.pending_count.load(Ordering::Relaxed) >= self.bound {
            return Some("the money outbox is full");
        }
        None
    }

    /// ONE MONEY TICK (MW `MoneyWriter::tick`): a new money generation begins, every pending tail
    /// goes to the writer, which commits everything it holds as consecutive chunks. On a tick that
    /// applied everything, the generation the PREVIOUS applied tick closed becomes governance's
    /// committed watermark (RT F3: one tick of lag covers a cell stamped just before this tick's
    /// generation began whose tail was handed after the take). Never awaits the audit flush.
    pub(crate) async fn commit(&self) -> MoneyCommitted {
        let Some(writer) = self.writer.get() else {
            return MoneyCommitted::Applied;
        };
        let mut writer = writer.lock().await;
        self.ticking.fetch_add(1, Ordering::AcqRel);
        let started = tokio::time::Instant::now();
        let closed = seam::advance_generation();
        // A commit that never answers must trip the latch as a refusal does: while the tick is
        // pending, the stall is judged every tenth of the limit, and the tick is NEVER cancelled (its attempt
        // stays retained and goes on when the store answers).
        let outcome = {
            let tick = writer.tick(self.take());
            tokio::pin!(tick);
            loop {
                tokio::select! {
                    biased;
                    outcome = &mut tick => break outcome,
                    () = tokio::time::sleep(super::core_audit::stall_limit() / 10) => {
                        self.judge_stall(started, &"the money commit has not answered");
                    }
                }
            }
        };
        self.held_by_writer
            .store(writer.pending(), Ordering::Release);
        self.ticking.fetch_sub(1, Ordering::AcqRel);
        match outcome.end {
            TickEnd::Applied => {
                let committed = self.applied_generation.swap(closed, Ordering::AcqRel);
                seam::mark_committed(committed);
                *self
                    .failing_since
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                self.stalled.store(false, Ordering::Relaxed);
                MoneyCommitted::Applied
            }
            end => {
                self.judge_stall(started, &end);
                match end {
                    TickEnd::Fenced(why) => MoneyCommitted::Fenced(why),
                    TickEnd::Uncertain(why) | TickEnd::Refused(why) => {
                        MoneyCommitted::Unavailable(why)
                    }
                    TickEnd::Applied => MoneyCommitted::Applied,
                }
            }
        }
    }

    /// The money latch's one judgement: failing since the first unapplied tick began (`started`
    /// if none is recorded yet); past the one stall limit the latch sets and the stall is coded
    /// once per episode.
    fn judge_stall(&self, started: tokio::time::Instant, reason: &dyn std::fmt::Debug) {
        let now = tokio::time::Instant::now();
        let since = *self
            .failing_since
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(started);
        if now.saturating_duration_since(since) > super::core_audit::stall_limit()
            && !self.stalled.swap(true, Ordering::Relaxed)
        {
            busbar_kernel::diag_error!(
                busbar_kernel::diagnostics::DURABILITY_STALLED,
                reason = ?reason,
                "money has not been committed for longer than the stall limit; billable \
                 requests are refused"
            );
        }
    }

    /// Whether any money is not yet committed: handed and pending here, in a running tick, or
    /// held by the writer after a tick that did not apply. The exit's one "unsaved money" question,
    /// read on every exit.
    #[must_use]
    pub(crate) fn holds(&self) -> bool {
        self.pending_count.load(Ordering::Acquire) != 0
            || self.ticking.load(Ordering::Acquire) != 0
            || self.held_by_writer.load(Ordering::Acquire) != 0
    }
}

#[cfg(test)]
#[path = "../tests/money_tails.rs"]
mod tests;
