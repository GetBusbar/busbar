// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NODE'S MONEY TAILS (M10 cold path, THE SWITCH). Every finished unit's money is a
//! [`MoneyTail`] the kernel seam builds from exactly what the in-memory appliers applied
//! (`governance::batch::seam`; net at end: one tail per finished unit). The seam hands each one
//! here ([`TailBook::hand`], installed once at boot as the seam's sink), TAGGED with a fresh
//! [`TailId`], into a PER-CORE outbox (one shard per request thread: no process-wide lock per
//! tail). Each tick money's own per-node writer (MW [`MoneyWriter::tick`]) commits every tail
//! taken since the last tick. Owner rule AUDIT-FINAL: money is decoupled from audit: its
//! candidate has its own watermark row, it never waits on the audit flush, and it works with no
//! journal at all.
//!
//! ONE LATCH, MW's [`MoneyLatch`]: the money gate asks it (`admit`, atomics only) on every
//! billable open; the writer releases committed tails and clears it on an applied batch; this
//! book's tick timer and its watch over a pending tick call `observe`, which stalls it past
//! `stall_limit(interval)` (max(2 s, 3 x interval)) and codes BUSBAR-2060 once per stall.
//!
//! THE PER-TAIL COMMIT SIGNAL: a unit end's tail remembers its unit; when the writer reports
//! that tail's own batch committed (or refused it alone, coded and counted by MW), the unit is
//! recorded here and its native entry retires on it ([`TailBook::take_committed_unit`]).
//!
//! EXACTLY ONCE is the writer's: a tail handed to `tick` is the writer's until committed (kept
//! across an uncertain tick, the identical attempt re-driven). This book never hands a tail twice.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use busbar_kernel::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
use busbar_kernel::governance::batch::final_flush::Pass;
use busbar_kernel::governance::batch::seam::{self, Built, TailEvent};
use busbar_kernel::governance::batch::MoneyTail;

/// Outbox shards: one per request thread, round robin.
const SHARDS: usize = 64;
/// The money outbox bound MW's latch enforces at admission.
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

/// The node's money writer and the one latch it shares with the money gate.
struct Bound {
    writer: tokio::sync::Mutex<MoneyWriter>,
    latch: Arc<MoneyLatch>,
}

/// One node's money tails on their way to its own money writer.
pub(crate) struct TailBook {
    /// Bound once at boot, before the seam's sink is installed.
    bound: OnceLock<Bound>,
    /// Handed by the seam since the last tick: per-core shards, each oldest first.
    pending: Box<[Mutex<Vec<(TailId, MoneyTail)>>]>,
    /// The next tail id.
    next_id: AtomicU64,
    /// A unit end's tail id -> its unit, until the writer reports the tail.
    units: Mutex<HashMap<u64, u64>>,
    /// Units whose tail the writer reported committed (or refused alone), until their entry
    /// takes the signal.
    committed_units: Mutex<HashSet<u64>>,
    /// Tails the writer holds, not yet committed (as of its last tick).
    held_by_writer: AtomicUsize,
    /// A tick is running: its tails are neither pending here nor known committed.
    ticking: AtomicUsize,
    /// Tails the seam built as refused (its own counter and alarm are the seam's): never carried.
    refused: AtomicU64,
    /// The generation the previous applied tick closed (governance's committed watermark).
    applied_generation: AtomicU64,
}

impl Default for TailBook {
    fn default() -> Self {
        Self {
            bound: OnceLock::new(),
            pending: (0..SHARDS).map(|_| Mutex::new(Vec::new())).collect(),
            next_id: AtomicU64::new(1),
            units: Mutex::new(HashMap::new()),
            committed_units: Mutex::new(HashSet::new()),
            held_by_writer: AtomicUsize::new(0),
            ticking: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            applied_generation: AtomicU64::new(0),
        }
    }
}

impl std::fmt::Debug for TailBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailBook").finish_non_exhaustive()
    }
}

/// The one latch MW's writer and the money gate share, built for the configured interval.
#[must_use]
pub(crate) fn new_latch() -> Arc<MoneyLatch> {
    MoneyLatch::new(interval(), MAX_PENDING_TAILS, tokio::time::Instant::now())
}

fn interval() -> Duration {
    Duration::from_millis(busbar_kernel::limits::usage_flush_interval_ms().clamp(1, 1_000))
}

impl TailBook {
    /// Bind the node's money writer and its latch (boot, once, before the seam's sink).
    pub(crate) fn bind(
        &self,
        writer: MoneyWriter,
        latch: Arc<MoneyLatch>,
    ) -> Result<(), &'static str> {
        self.bound
            .set(Bound {
                writer: tokio::sync::Mutex::new(writer),
                latch,
            })
            .map_err(|_| "the node's money writer is already bound")
    }

    /// Whether the node carries money on the cold path (its money writer is bound).
    #[must_use]
    pub(crate) fn attached(&self) -> bool {
        self.bound.get().is_some()
    }

    /// The one money latch (none before boot binds it).
    #[must_use]
    pub(crate) fn latch(&self) -> Option<&Arc<MoneyLatch>> {
        self.bound.get().map(|bound| &bound.latch)
    }

    /// THE SEAM'S SINK: one finished tail, tagged, into this thread's outbox shard. A refused
    /// tail is counted here as well as by the seam (its unit's money could not be built).
    pub(crate) fn hand(&self, built: Built) {
        match built.tail {
            Ok(tail) if !tail.is_empty() => {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                if let TailEvent::UnitEnd { unit } = built.event {
                    self.units
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(id, unit);
                }
                self.pending[shard_of_this_thread()]
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((TailId(id), tail));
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

    fn take(&self) -> Vec<(TailId, MoneyTail)> {
        let mut out = Vec::new();
        for shard in self.pending.iter() {
            let mut held = shard.lock().unwrap_or_else(PoisonError::into_inner);
            out.append(&mut held);
        }
        out
    }

    /// The writer reported these tails: their units' entries may retire.
    fn report(&self, ids: impl Iterator<Item = u64>) {
        let mut units = self.units.lock().unwrap_or_else(PoisonError::into_inner);
        let mut committed = self
            .committed_units
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for id in ids {
            if let Some(unit) = units.remove(&id) {
                committed.insert(unit);
            }
        }
    }

    /// THE PER-TAIL SIGNAL for a native entry: whether unit `unit`'s tail was committed in its
    /// own batch (or refused alone, coded by MW); taken once.
    pub(crate) fn take_committed_unit(&self, unit: u64) -> bool {
        self.committed_units
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&unit)
    }

    /// The tick timer's latch judgement (the money flusher, every interval).
    pub(crate) fn observe(&self) {
        if let Some(bound) = self.bound.get() {
            bound.latch.set_interval(interval());
            bound.latch.observe(tokio::time::Instant::now());
        }
    }

    /// ONE MONEY TICK (MW `MoneyWriter::tick`): a new money generation begins, every pending
    /// tail goes to the writer. While the tick is pending the latch is observed every tenth of
    /// its limit, so a commit that never answers trips it as a refusal does; the tick itself is
    /// never cancelled (its retained attempt goes on when the store answers). Never awaits audit.
    pub(crate) async fn commit(&self) -> Pass {
        let Some(bound) = self.bound.get() else {
            return Pass::Applied;
        };
        let mut writer = bound.writer.lock().await;
        self.ticking.fetch_add(1, Ordering::AcqRel);
        let closed = seam::advance_generation();
        let outcome = {
            let tick = writer.tick(self.take());
            tokio::pin!(tick);
            loop {
                tokio::select! {
                    biased;
                    outcome = &mut tick => break outcome,
                    () = tokio::time::sleep(bound.latch.limit() / 10) => {
                        bound.latch.observe(tokio::time::Instant::now());
                    }
                }
            }
        };
        self.held_by_writer
            .store(writer.pending(), Ordering::Release);
        self.ticking.fetch_sub(1, Ordering::AcqRel);
        self.report(
            outcome
                .committed
                .iter()
                .map(|id| id.0)
                .chain(outcome.refused.iter().map(|(id, _)| id.0)),
        );
        let pass = outcome.pass();
        if matches!(pass, Pass::Applied) {
            let committed = self.applied_generation.swap(closed, Ordering::AcqRel);
            seam::mark_committed(committed);
        } else {
            bound.latch.observe(tokio::time::Instant::now());
        }
        pass
    }

    /// Whether any money is not yet committed: handed and pending here, in a running tick, or
    /// held by the writer after a tick that did not apply. Read on every exit (it walks the
    /// per-core shards: no shared counter on the request path).
    #[must_use]
    pub(crate) fn holds(&self) -> bool {
        self.pending.iter().any(|shard| {
            !shard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
        }) || self.ticking.load(Ordering::Acquire) != 0
            || self.held_by_writer.load(Ordering::Acquire) != 0
    }
}

#[cfg(test)]
#[path = "../tests/money_tails.rs"]
mod tests;
