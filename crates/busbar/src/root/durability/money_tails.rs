// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NODE'S MONEY TAILS (M10 cold path, THE SWITCH). Every finished unit's money is a
//! [`MoneyTail`] the kernel seam builds from exactly what the in-memory appliers applied
//! (`governance::batch::seam`; net at end: one tail per finished unit). The seam hands each one
//! here ([`TailBook::hand`], installed once at boot as the seam's sink), TAGGED with a [`TailId`]
//! numbered by its outbox, into the handing DATA WORKER'S OWN outbox (designer 1A point 7: the
//! worker owns it, the flusher swaps it out once per tick; no process-wide lock and no shared
//! counter per tail). Each tick money's own per-node writer (MW [`MoneyWriter::tick`]) commits
//! every tail taken since the last tick; the workers' outboxes are concatenated in no particular
//! order, which the fold does not see (order-free). Owner rule AUDIT-FINAL: money is decoupled
//! from audit: its candidate has its own watermark row, it never waits on the audit flush, and it
//! works with no journal at all.
//!
//! ONE LATCH, MW's [`MoneyLatch`]: the money gate computes it on every billable open from its
//! atomics (`observe` then `admit`: the oldest unsaved tail against the last committed batch, so a
//! hung or dead flusher trips it with nobody running) and stalls it past `stall_limit(interval)`
//! (max(2 s, 3 x interval)), coding BUSBAR-2060 once per stall; the writer releases committed
//! tails and clears it on an applied batch; this book's tick timer and its watch over a pending
//! tick observe it too. The outbox bound is a flag the flusher sets from its own count.
//!
//! NO PER-UNIT COMMIT SIGNAL: a native entry does not wait on its tail's batch (nothing took
//! that signal, so it was removed rather than kept growing); a unit end's tail carries its unit
//! only as evidence in the outbox. Money is unsaved until the writer commits (`holds`).
//!
//! EXACTLY ONCE is the writer's: a tail handed to `tick` is the writer's until committed (kept
//! across an uncertain tick, the identical attempt re-driven). This book never hands a tail twice.

use std::cell::RefCell;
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

    /// Run `put` on this thread's outbox for this book (registered at its first tail, the only
    /// time a worker takes the book's registry lock). No reference count moves per tail: the
    /// outbox is borrowed from the thread's own list.
    fn with_my_outbox<R>(&self, put: impl FnOnce(&Outbox) -> R) -> R {
        let me = self.id;
        OUTBOX.with(|mine| {
            let mut mine = mine.borrow_mut();
            let at = match mine.iter().position(|(book, _)| *book == me) {
                Some(at) => at,
                None => {
                    let mut all = self.outboxes.lock().unwrap_or_else(PoisonError::into_inner);
                    let outbox = Arc::new(Outbox {
                        slot: u64::try_from(all.len()).unwrap_or(u64::MAX),
                        held: Mutex::new(Held::default()),
                    });
                    all.push(Arc::clone(&outbox));
                    mine.push((me, outbox));
                    mine.len() - 1
                }
            };
            put(&mine[at].1)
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
                // The tail is in the outbox BEFORE the unsaved stamp is set: the flusher moves the
                // stamp to the writer before it takes the outbox, so a stamp may outlive its tail
                // by one tick (conservative) but no unsaved tail is ever unstamped.
                self.with_my_outbox(|outbox| {
                    let mut held = outbox.held.lock().unwrap_or_else(PoisonError::into_inner);
                    held.next = held.next.wrapping_add(1);
                    let id = (outbox.slot << LOCAL_BITS) | (held.next & ((1 << LOCAL_BITS) - 1));
                    held.tails.push((TailId(id), unit, tail));
                });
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
    #[cfg(test)]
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
    /// across workers).
    fn take(&self) -> Vec<(TailId, MoneyTail)> {
        let mut out = Vec::new();
        for outbox in self.outboxes() {
            let taken = std::mem::take(
                &mut outbox
                    .held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .tails,
            );
            for (id, _unit, tail) in taken {
                out.push((id, tail));
            }
        }
        out
    }

    /// RED STUB (P-STALL, replaced by the fix): outboxes registered.
    #[cfg(test)]
    fn registered(&self) -> usize {
        self.outboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// RED STUB (P-STALL, replaced by the fix): slots free for reuse.
    #[cfg(test)]
    fn free_slots(&self) -> usize {
        0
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
