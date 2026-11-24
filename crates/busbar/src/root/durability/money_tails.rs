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

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use busbar_kernel::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
use busbar_kernel::governance::batch::final_flush::Pass;
use busbar_kernel::governance::batch::seam::{self, Built, TailEvent};
use busbar_kernel::governance::batch::MoneyTail;

/// The money outbox bound MW's latch enforces at admission (a flag the flusher sets).
pub(crate) const MAX_PENDING_TAILS: usize = 262_144;
/// Bits of a tail id that number the tails of one worker's outbox (the rest name the outbox).
const LOCAL_BITS: u32 = 40;

/// ONE WORKER'S OUTBOX (designer 1A point 7): owned by the data worker thread that hands into it;
/// the only other party is the flusher, which swaps its contents out once per tick. The lock is
/// therefore never contended across cores on the request path; tail ids are numbered per outbox
/// (no process-wide counter).
#[derive(Default)]
struct Outbox {
    slot: u64,
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    next: u64,
    tails: Vec<(TailId, Option<u64>, MoneyTail)>,
}

/// Book identities (one per book built; boot builds one).
static NEXT_BOOK: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// This thread's outbox, per book (a test may build several books on one thread).
    static OUTBOX: RefCell<Vec<(u64, Arc<Outbox>)>> = const { RefCell::new(Vec::new()) };
}

/// The node's money writer and the one latch it shares with the money gate.
struct Bound {
    writer: tokio::sync::Mutex<MoneyWriter>,
    latch: Arc<MoneyLatch>,
}

/// One node's money tails on their way to its own money writer.
pub(crate) struct TailBook {
    /// This book's identity (a worker's thread-local outbox is per book; never reused).
    id: u64,
    /// Bound once at boot, before the seam's sink is installed.
    bound: OnceLock<Bound>,
    /// Every worker's outbox, registered at that worker's first tail (the only lock a worker
    /// takes outside its own outbox, once per thread).
    outboxes: Mutex<Vec<Arc<Outbox>>>,
    /// A unit end's tail id -> its unit, until the writer reports the tail (flusher-owned).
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
        Self::new()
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
    fn new() -> Self {
        Self {
            id: NEXT_BOOK.fetch_add(1, Ordering::Relaxed),
            bound: OnceLock::new(),
            outboxes: Mutex::new(Vec::new()),
            units: Mutex::new(HashMap::new()),
            committed_units: Mutex::new(HashSet::new()),
            held_by_writer: AtomicUsize::new(0),
            ticking: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            applied_generation: AtomicU64::new(0),
        }
    }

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

    /// This thread's outbox for this book (registered at its first tail).
    fn my_outbox(&self) -> Arc<Outbox> {
        let me = self.id;
        OUTBOX.with(|mine| {
            let mut mine = mine.borrow_mut();
            if let Some((_, outbox)) = mine.iter().find(|(book, _)| *book == me) {
                return Arc::clone(outbox);
            }
            let mut all = self.outboxes.lock().unwrap_or_else(PoisonError::into_inner);
            let outbox = Arc::new(Outbox {
                slot: u64::try_from(all.len()).unwrap_or(u64::MAX),
                held: Mutex::new(Held::default()),
            });
            all.push(Arc::clone(&outbox));
            mine.push((me, Arc::clone(&outbox)));
            outbox
        })
    }

    /// THE SEAM'S SINK: one finished tail, tagged, into this worker's own outbox; the latch's
    /// unsaved stamp is set by the first tail since the flusher took the outbox (one load
    /// otherwise). A refused tail is counted here as well as by the seam.
    pub(crate) fn hand(&self, built: Built) {
        match built.tail {
            Ok(tail) if !tail.is_empty() => {
                let unit = match built.event {
                    TailEvent::UnitEnd { unit } => Some(unit),
                    _ => None,
                };
                let outbox = self.my_outbox();
                {
                    let mut held = outbox.held.lock().unwrap_or_else(PoisonError::into_inner);
                    held.next = held.next.wrapping_add(1);
                    let id = (outbox.slot << LOCAL_BITS) | (held.next & ((1 << LOCAL_BITS) - 1));
                    held.tails.push((TailId(id), unit, tail));
                }
                if let Some(bound) = self.bound.get() {
                    bound.latch.unsaved(tokio::time::Instant::now());
                }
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

    fn outboxes(&self) -> Vec<Arc<Outbox>> {
        self.outboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// THE FLUSHER swaps every worker's outbox out (each oldest first; the fold is order-free
    /// across workers) and records each unit end's tail id.
    fn take(&self) -> Vec<(TailId, MoneyTail)> {
        let mut out = Vec::new();
        let mut units = self.units.lock().unwrap_or_else(PoisonError::into_inner);
        for outbox in self.outboxes() {
            let taken = std::mem::take(
                &mut outbox
                    .held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .tails,
            );
            for (id, unit, tail) in taken {
                if let Some(unit) = unit {
                    units.insert(id.0, unit);
                }
                out.push((id, tail));
            }
        }
        out
    }

    /// Tails waiting in the outboxes (summed by the flusher, never on the request path).
    fn waiting(&self) -> usize {
        self.outboxes()
            .iter()
            .map(|outbox| {
                outbox
                    .held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .tails
                    .len()
            })
            .sum()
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
        // The outbox stamp moves to the writer BEFORE the outbox is taken: a tail handed after
        // this re-stamps the outbox, so no unsaved tail is ever unstamped.
        bound.latch.writer_holds(tokio::time::Instant::now());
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
        // The flusher sums the count; the bound is the flag it sets (designer 1A point 7).
        let held = writer.pending().saturating_add(self.waiting());
        bound.latch.publish_outbox(held);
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
    /// workers' outboxes: no shared counter on the request path).
    #[must_use]
    pub(crate) fn holds(&self) -> bool {
        self.waiting() != 0
            || self.ticking.load(Ordering::Acquire) != 0
            || self.held_by_writer.load(Ordering::Acquire) != 0
    }
}

#[cfg(test)]
#[path = "../tests/money_tails.rs"]
mod tests;
