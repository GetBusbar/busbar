// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NODE'S MONEY TAILS (M10 cold path, THE SWITCH). Every finished unit's money is a
//! [`MoneyTail`] the kernel seam builds from exactly what the in-memory appliers applied
//! (`governance::batch::seam`; net at end: one tail per finished unit). The seam hands each one
//! here ([`TailBook::hand`], installed once at boot as the seam's sink), TAGGED with a [`TailId`]
//! numbered by its outbox, into the handing DATA WORKER'S OWN outbox (designer 1A point 7: the
//! worker owns it, the flusher swaps it out once per tick; no process-wide lock and no shared
//! counter per tail). Each tick money's own per-node writer (MW [`MoneyWriter::tick`]) commits
//! every tail taken since the last tick, taken as ONE CUT of every outbox with the held sessions'
//! running reports first, so a unit's tails reach the writer in hand order (`TailBook::take`,
//! BLOCKER 2 of the 23:15 full read). Owner rule AUDIT-FINAL: money is decoupled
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
//! that signal, so it was removed rather than kept growing); the outbox keeps of an event only
//! whether it is a running report (its place in the cut). Money is unsaved until the writer
//! commits (`holds`).
//!
//! EXACTLY ONCE is the writer's: a tail handed to `tick` is the writer's until committed (kept
//! across an uncertain tick, the identical attempt re-driven). This book never hands a tail twice.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use busbar_kernel::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
use busbar_kernel::governance::batch::final_flush::FlushPass;
use busbar_kernel::governance::batch::run_riders::{self, GovSpend, RunWorkLane};
use busbar_kernel::governance::batch::run_tail::{self, RunBinding, RunBook, RunId, RunOp};
use busbar_kernel::governance::batch::seam::{self, Built, TailEvent};
use busbar_kernel::governance::batch::MoneyTail;
use busbar_kernel::governance::GovState;
use busbar_kernel::plane_driver::port_work::StoreWork;

/// The money outbox bound MW's latch enforces at admission: a flag the flusher sets from its own
/// count (outboxes + writer). THE REAL MEMORY BOUND (15:33 point 6): a request reserves no place,
/// so the tails held are at most this bound plus what is admitted in one interval (between two
/// counts); while a tick hangs no count is published, so it is this bound plus what is admitted
/// until the stall limit trips the latch (`stall_limit`, max(2 s, 3 x interval)), PLUS the units
/// admitted earlier and still in flight (each hands its tail at its end, whenever that is: a long
/// unit admitted before the bound was reached still adds its tail after it). Pinned by
/// `the_outbox_holds_at_most_its_bound_plus_what_one_interval_admitted`.
pub(crate) const MAX_PENDING_TAILS: usize = 262_144;
/// Bits of a tail id that number the tails of one worker's outbox (the rest name its slot). A tail
/// id is unique among the tails IN FLIGHT only, not for ever: the local part wraps at 2^40 per
/// slot, and a retired slot is reused (the writer never holds 2^40 tails of one slot at once).
const LOCAL_BITS: u32 = 40;
/// The last slot the remaining bits can name: THE SHARED OUTBOX, for a thread that cannot
/// register its own (every other slot live, or the thread already tearing down its locals). A
/// slot is never wrapped (15:33 point 5): past the range a worker shares, it never collides.
const SHARED_SLOT: u64 = (1 << (64 - LOCAL_BITS)) - 1;

/// ONE WORKER'S OUTBOX (designer 1A point 7): owned by the data worker thread that hands into it;
/// the only other party is the flusher, which swaps its contents out once per tick. The lock is
/// therefore never contended across cores on the request path; tail ids are numbered per outbox
/// (no process-wide counter). RETIRED when its thread ends (15:33 point 5): the flusher removes it
/// once it took its last tails, and its slot is reused.
struct Outbox {
    slot: u64,
    retired: AtomicBool,
    held: Mutex<Held>,
}

impl Outbox {
    /// An outbox on `slot` whose next tail number follows `next` (a reused slot goes on from where
    /// its retired outbox stopped: no tail id is ever given twice).
    fn at(slot: u64, next: u64) -> Arc<Self> {
        Arc::new(Self {
            slot,
            retired: AtomicBool::new(false),
            held: Mutex::new(Held {
                next,
                tails: Vec::new(),
            }),
        })
    }
}

#[derive(Default)]
struct Held {
    next: u64,
    /// Each tail with whether it is a held session's RUNNING report (`TailEvent::Running`): the
    /// flusher takes those ahead of every other tail of its cut ([`TailBook::take`]).
    tails: Vec<(TailId, bool, MoneyTail)>,
}

/// Every live outbox of one book, and the slots retired outboxes left.
#[derive(Default)]
struct Registry {
    live: Vec<Arc<Outbox>>,
    /// (slot, the tail number its retired outbox stopped at).
    free: Vec<(u64, u64)>,
    next_slot: u64,
    shared: Option<Arc<Outbox>>,
}

impl Registry {
    /// A slot for a new worker: a freed one first, then a new one; none left = the shared outbox.
    fn register(&mut self) -> Arc<Outbox> {
        let (slot, next) = if let Some(free) = self.free.pop() {
            free
        } else if self.next_slot < SHARED_SLOT {
            let slot = self.next_slot;
            self.next_slot += 1;
            (slot, 0)
        } else {
            return self.shared();
        };
        let outbox = Outbox::at(slot, next);
        self.live.push(Arc::clone(&outbox));
        outbox
    }

    /// The shared outbox (never retired), made at its first use.
    fn shared(&mut self) -> Arc<Outbox> {
        if let Some(shared) = &self.shared {
            return Arc::clone(shared);
        }
        tracing::warn!(
            "a worker cannot register its own money outbox; its tails go to the shared outbox"
        );
        let shared = Outbox::at(SHARED_SLOT, 0);
        self.live.push(Arc::clone(&shared));
        self.shared = Some(Arc::clone(&shared));
        shared
    }
}

/// Book identities (one per book built; boot builds one).
static NEXT_BOOK: AtomicU64 = AtomicU64::new(1);

/// This thread's outboxes, one per book; when the thread ends each is marked retired.
struct Mine(Vec<(u64, Arc<Outbox>)>);

impl Drop for Mine {
    fn drop(&mut self) {
        for (_, outbox) in &self.0 {
            if outbox.slot != SHARED_SLOT {
                outbox.retired.store(true, Ordering::Release);
            }
        }
    }
}

thread_local! {
    /// This thread's outbox, per book (a test may build several books on one thread).
    static OUTBOX: RefCell<Mine> = const { RefCell::new(Mine(Vec::new())) };
}

/// A cut hook: called with an outbox's place in the cut.
#[cfg(test)]
type CutHook = Box<dyn FnMut(usize)>;

#[cfg(test)]
thread_local! {
    /// TEST ONLY (row c3): run by [`TailBook::take`] on the taking thread BETWEEN the cut's locks
    /// and each outbox's swap, with that outbox's place in the cut. Not compiled in production.
    static CUT_HOOK: RefCell<Option<CutHook>> = const { RefCell::new(None) };
}

/// TEST ONLY (row c3): set (or clear, `None`) this thread's cut hook (see `CUT_HOOK`).
#[cfg(test)]
pub(crate) fn on_cut(hook: Option<CutHook>) {
    CUT_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

/// The node's money writer and its RUN BOOK (IX-J): the run book's entries ride the writer's
/// candidate, so both are held together for one tick.
struct Ticker {
    writer: MoneyWriter,
    runs: RunBook,
}

/// The node's money writer (with its run book) and the one latch it shares with the money gate.
struct Bound {
    writer: tokio::sync::Mutex<Ticker>,
    latch: Arc<MoneyLatch>,
}

/// THE RUN WORK of the published serving generation (IX-J): its durable WORK rows (IX-C
/// `StoreWork`, one per generation) and the node's governance (the admission view a committed run
/// final raises, with no tail). Published by the generation ([`TailBook::publish_runs`]); until then
/// the run book is neither expired, resolved, ridden nor settled. Its work rows are written by its
/// own [`RunWorkLane`], beside the money writer (IX-J REVIEW 15:53 CHANGE 5): the tick only queues.
#[derive(Clone)]
struct RunWork {
    lane: Arc<RunWorkLane>,
    gov: Arc<GovState>,
    served: Arc<LaneServed>,
}

/// The lane's one serving task (spawned at the first tick that queues on it, inside the runtime)
/// and its retirement once its generation is gone (the lane alone holds its StoreWork).
#[derive(Default)]
struct LaneServed {
    started: AtomicBool,
    retired: AtomicBool,
    kick: tokio::sync::Notify,
}

impl RunWork {
    fn work(&self) -> &Arc<StoreWork> {
        self.lane.work()
    }

    /// After [`run_riders::after_commit`] queued this tick's verdicts: wake the lane (spawned once).
    /// A retired lane (a later generation attached while this tick ran) gets one last step of its
    /// own, so nothing it was handed waits for a server that left.
    fn wake(&self) {
        if !self.served.started.swap(true, Ordering::AcqRel) {
            let lane = Arc::clone(&self.lane);
            let served = Arc::clone(&self.served);
            tokio::spawn(async move {
                loop {
                    served.kick.notified().await;
                    let _ = lane.run().await;
                    if lane.has_queued() {
                        // A capped step left work queued (`SETTLES_PER_STEP`): the next step
                        // comes at once, not at the next money tick.
                        served.kick.notify_one();
                    }
                    if served.retired.load(Ordering::Acquire) {
                        // One last step after the retirement is seen: every tick that queued
                        // before it and found the lane serving is taken here; a tick that finds
                        // it retired runs a step of its own (below).
                        let _ = lane.run().await;
                        break;
                    }
                }
            });
        }
        if self.served.retired.load(Ordering::Acquire) {
            let lane = Arc::clone(&self.lane);
            tokio::spawn(async move {
                let _ = lane.run().await;
            });
        } else {
            self.served.kick.notify_one();
        }
    }

    /// Retired when its generation is gone: its server finishes what it holds and leaves.
    fn retire(&self) {
        self.served.retired.store(true, Ordering::Release);
        self.served.kick.notify_one();
    }
}

/// One node's money tails on their way to its own money writer.
pub(crate) struct TailBook {
    /// This book's identity (a worker's thread-local outbox is per book; never reused).
    id: u64,
    /// Bound once at boot, before the seam's sink is installed.
    bound: OnceLock<Bound>,
    /// Every live worker's outbox, registered at that worker's first tail (the only lock a worker
    /// takes outside its own outbox, once per thread), and the slots retired ones left.
    registry: Mutex<Registry>,
    /// Tails the writer holds, not yet committed (as of its last tick).
    held_by_writer: AtomicUsize,
    /// A tick is running: its tails are neither pending here nor known committed.
    ticking: AtomicUsize,
    /// Run finals STATED and waiting for their binding (the run book's `stated`, as of the last
    /// tick): money no batch has committed (designer full read 23:15, area 1 CHANGE).
    stated: AtomicUsize,
    /// Tails the seam built as refused (its own counter and alarm are the seam's): never carried.
    refused: AtomicU64,
    /// The generation the previous applied tick closed (governance's committed watermark).
    applied_generation: AtomicU64,
    /// Every live generation's run work (IX-J), the published one LAST (its governance raises the
    /// admission view and resolves the finals). A reload's draining generation stays until nothing
    /// but its lane holds its StoreWork (designer 1A-switch 17:17, wiring CHANGE 3).
    runs: Mutex<Vec<RunWork>>,
    /// THE BINDING READ beside the tick (designer 1A-switch 19:40, W2): one read of the unknown
    /// binding rows out at a time, its answer applied by the next tick.
    lookup: Arc<Mutex<Lookup>>,
    /// THE RUN INBOX (RUN-ONCE-WIRE ruling (c)): the run ops requests push (a create's binding, a
    /// run's final), bounded by [`run_tail::MAX_BOOK_RUNS`] (refused when full, never waited on),
    /// drained by the tick after its lock and before the binding lookup. No lock the tick holds.
    inbox: Mutex<Vec<RunOp>>,
}

/// The binding read beside the money tick (W2).
#[derive(Default)]
struct Lookup {
    /// A read is out.
    reading: bool,
    /// What reads answered (by run; `None` = no binding row), not yet applied by a tick.
    answered: Option<Answer>,
}

/// One binding read's answer: by run, `None` = no binding row.
type Answer = BTreeMap<RunId, Option<Vec<u8>>>;

/// The binding read's hold on [`Lookup::reading`] (designer w1): the read's task owns it, and
/// whichever way that task ends (its future dropped by a panic, an abort or a runtime shutdown)
/// the flag is cleared, so a later tick can send the next read. Its answer, if any, is kept by
/// [`ReadGuard::finish`] under the same lock that clears the flag (once: `finish` consumes it).
struct ReadGuard {
    /// `None` once `finish` has cleared the flag.
    lookup: Option<Arc<Mutex<Lookup>>>,
}

impl ReadGuard {
    /// The read's normal end: the flag is cleared and its answer (if it answered) kept for the
    /// next tick, in one critical section.
    fn finish(mut self, answered: Option<Answer>) {
        if let Some(lookup) = self.lookup.take() {
            let mut lookup = lookup.lock().unwrap_or_else(PoisonError::into_inner);
            lookup.reading = false;
            if let Some(answered) = answered {
                lookup
                    .answered
                    .get_or_insert_with(BTreeMap::new)
                    .extend(answered);
            }
        }
    }
}

impl Drop for ReadGuard {
    fn drop(&mut self) {
        if let Some(lookup) = self.lookup.take() {
            lookup
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .reading = false;
        }
    }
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
    MoneyLatch::new(MAX_PENDING_TAILS, tokio::time::Instant::now())
}

/// THE MONEY INTERVAL: the one effective flush interval of the published configuration
/// (`config::limits::flush_interval`, decided at config apply, never clamped again; 15:33 point
/// 4). The money flusher ticks on it and the latch's limit is derived from it.
/// TEST ONLY (designer full read 23:15, BLOCKER 1): production reads the interval where it is
/// used (the flusher, `config::limits::flush_interval`; the latch, [`MoneyLatch::limit`]).
#[cfg(test)]
pub(crate) fn interval() -> Duration {
    busbar_kernel::config::limits::flush_interval()
}

impl TailBook {
    fn new() -> Self {
        Self {
            id: NEXT_BOOK.fetch_add(1, Ordering::Relaxed),
            bound: OnceLock::new(),
            registry: Mutex::new(Registry::default()),
            held_by_writer: AtomicUsize::new(0),
            ticking: AtomicUsize::new(0),
            stated: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            applied_generation: AtomicU64::new(0),
            runs: Mutex::new(Vec::new()),
            lookup: Arc::default(),
            inbox: Mutex::new(Vec::new()),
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
                writer: tokio::sync::Mutex::new(Ticker {
                    writer,
                    runs: RunBook::new(),
                }),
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

    /// THE RUN WORK the money tick drives (IX-J): each live generation's durable WORK and the
    /// published one's governance. Attached at publication (SW-ATTACH). A later generation is
    /// ADDED as the published one; the earlier one stays on the tick (its waiting run rows are
    /// written by its own lane, its expiry scanned) until nothing but its lane holds its StoreWork
    /// (designer 1A-switch 17:17, wiring CHANGE 3). The same StoreWork attached again (a
    /// publication that is an in-place edit) keeps its lane and takes the new governance. A
    /// publication EVENT that adds one generation (concrete types, many per process), not a
    /// late-bound seam: boot owns no slot this fills (A4, 40815 single_impl item (a)).
    pub(crate) fn publish_runs(&self, work: Arc<StoreWork>, gov: Arc<GovState>) {
        let mut runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        let run_work = match runs
            .iter()
            .position(|run_work| Arc::ptr_eq(run_work.work(), &work))
        {
            Some(at) => {
                let mut kept = runs.remove(at);
                kept.gov = gov;
                kept
            }
            None => RunWork {
                lane: Arc::new(RunWorkLane::new(work)),
                gov,
                served: Arc::default(),
            },
        };
        runs.push(run_work);
    }

    /// Every live generation's run work, cloned out (no lock is held across a tick's awaits), the
    /// published one last; and the LEAVING ones. A draining generation whose StoreWork nothing but
    /// its lane holds any more (its generation and seats are gone) leaves the book here: its
    /// server takes one last step and leaves. It still rides THIS tick (designer 1A-switch 19:40,
    /// W1): its expiry scan is taken into the run book before its lane goes (see `commit`).
    fn run_works(&self) -> (Vec<RunWork>, Vec<RunWork>) {
        let mut runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        let last = runs.len().saturating_sub(1);
        let mut at = 0;
        let mut leaving = Vec::new();
        runs.retain(|run_work| {
            let keep = at == last || Arc::strong_count(run_work.work()) > 1;
            at += 1;
            if !keep {
                run_work.retire();
                leaving.push(run_work.clone());
            }
            keep
        });
        (runs.clone(), leaving)
    }

    /// Run `put` on this thread's outbox for this book (registered at its first tail, the only
    /// time a worker takes the book's registry lock). No reference count moves per tail: the
    /// outbox is borrowed from the thread's own list. A thread already tearing its locals down
    /// puts into the shared outbox instead.
    fn with_my_outbox<R>(&self, put: impl FnOnce(&Outbox) -> R) -> R {
        let me = self.id;
        let mut put = Some(put);
        let done = OUTBOX.try_with(|mine| {
            let mut mine = mine.borrow_mut();
            let at = if let Some(at) = mine.0.iter().position(|(book, _)| *book == me) {
                at
            } else {
                let outbox = self.registry().register();
                mine.0.push((me, outbox));
                mine.0.len() - 1
            };
            put.take().map(|put| put(&*mine.0[at].1))
        });
        match (done, put) {
            (Ok(Some(out)), _) => out,
            (_, Some(put)) => {
                let shared = self.registry().shared();
                put(&*shared)
            }
            (_, None) => unreachable!("the put ran inside the thread's outbox"),
        }
    }

    fn registry(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// THE SEAM'S SINK: one finished tail, tagged, into this worker's own outbox; the latch's
    /// unsaved stamp is set by the first tail since the flusher took the outbox (one load
    /// otherwise). IT READS NO CLOCK: the stamp is the last committed batch (the doctor's 15:4x
    /// point; the request's one decision reading is the gate's). A refused tail is counted here
    /// as well as by the seam (coded and counted there once, `seam::finish`, site `tail_refused`).
    ///
    /// AN EMPTY TAIL IS NOT HELD (R40490 kept): the seam hands one only for a unit end that nets
    /// to zero and is kept (`seam::UnitEnd::kept`, the native ordinary transfer), so every unit end
    /// emits its one tail; it carries no money, so nothing here needs it: the writer would commit
    /// it with no row (`MoneyWriter::tick`: an empty tail is committed at once, writing nothing),
    /// no per-unit commit signal is taken from the outbox (it keeps only whether a tail is a
    /// running report, see `take`),
    /// and the native entry's retirement is its money GENERATION, stamped when its transfer
    /// answered `Ok(true)` (root `plane_node::native`, `tail_handed`), whether a tail was held or
    /// not. Holding it would only stamp the latch and take an outbox place for nothing.
    pub(crate) fn hand(&self, built: Built) {
        match built.tail {
            Ok(tail) if !tail.is_empty() => {
                let running = matches!(built.event, TailEvent::Running { .. });
                // The tail is in the outbox BEFORE the unsaved stamp is set: the flusher moves the
                // stamp to the writer before it takes the outbox, so a stamp may outlive its tail
                // by one tick (conservative) but no unsaved tail is ever unstamped.
                self.with_my_outbox(|outbox| {
                    let mut held = outbox.held.lock().unwrap_or_else(PoisonError::into_inner);
                    held.next = held.next.wrapping_add(1);
                    let id = (outbox.slot << LOCAL_BITS) | (held.next & ((1 << LOCAL_BITS) - 1));
                    held.tails.push((TailId(id), running, tail));
                });
                if let Some(bound) = self.bound.get() {
                    bound.latch.unsaved_since_last_commit();
                }
            }
            // Empty (a kept net-zero unit end): no money, nothing to hold (above).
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

    /// THE FLUSHER swaps every worker's outbox out. An outbox whose thread ended is removed once
    /// its last tails are taken, and its slot freed with the tail number it reached (15:33 point
    /// 5: the registry does not grow with thread churn).
    ///
    /// A UNIT'S TAILS REACH THE WRITER IN HAND ORDER (designer full read 23:15, BLOCKER 2). The
    /// fold is order-free, but what the store holds BETWEEN two batches is not: the writer commits
    /// what it holds as front runs (a halved or size-bound batch, or a later tick), so every
    /// prefix of the order it holds the tails in is a total the store shows, and a cold read that
    /// sees one below zero repairs it with a PERMANENT correction row. A held session's end
    /// carries a SIGNED remainder (negative when the end bills less than its running reports
    /// published, `plane_driver::money` `bill`), handed after those reports (each is handed under
    /// the unit's shard guard, before the end removes the unit) but possibly on another worker.
    /// So that no prefix ever holds a remainder without the reports it offsets:
    /// - ONE CUT: every outbox is locked BEFORE any is emptied, and all are released together. A
    ///   hand takes only its own outbox's lock, so a tail handed after another tail that this cut
    ///   missed is missed too: an end in the cut has every running report handed before it in
    ///   this cut or an earlier one (already ahead in the writer's queue).
    /// - RUNNING REPORTS FIRST: within the cut, every running report goes ahead of every other
    ///   tail (each outbox's own order kept), so an end is never ahead of a report of its unit.
    ///   A running report only ever adds (`SessionCursor::advance` refuses a class that went
    ///   down), so moving one ahead raises every prefix total and lowers none.
    ///
    /// The writer keeps this order (`MoneyWriter::tick` queues in order; every batch is a front
    /// run of its queue), so a split batch, halved or not, cuts after a report and before its end,
    /// never the other way. The locks are held only to swap each outbox's vector out (no copy).
    fn take(&self) -> Vec<(TailId, MoneyTail)> {
        let mut registry = self.registry();
        // Read BEFORE the take: a thread marks its outbox retired only after its last hand, so a
        // retired outbox taken now is empty for good.
        let retired: Vec<bool> = registry
            .live
            .iter()
            .map(|outbox| outbox.retired.load(Ordering::Acquire))
            .collect();
        let mut taken = Vec::with_capacity(registry.live.len());
        let mut reached = Vec::with_capacity(registry.live.len());
        {
            // ONE CUT: every outbox locked first, then each emptied, then all released together.
            let mut held: Vec<std::sync::MutexGuard<'_, Held>> = registry
                .live
                .iter()
                .map(|outbox| outbox.held.lock().unwrap_or_else(PoisonError::into_inner))
                .collect();
            #[cfg(test)]
            let mut at = 0;
            for held in &mut held {
                // TEST ONLY (row c3): every outbox locked, this one not yet swapped.
                #[cfg(test)]
                {
                    CUT_HOOK.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().as_mut() {
                            hook(at);
                        }
                    });
                    at += 1;
                }
                taken.push(std::mem::take(&mut held.tails));
                reached.push(held.next);
            }
        }
        let mut at = 0;
        let mut freed = Vec::new();
        registry.live.retain(|outbox| {
            let gone = retired[at];
            if gone {
                freed.push((outbox.slot, reached[at]));
            }
            at += 1;
            !gone
        });
        registry.free.append(&mut freed);
        drop(registry);
        // RUNNING REPORTS FIRST, then every other tail; each outbox's own order kept.
        let mut out = Vec::new();
        let mut rest = Vec::new();
        for (id, running, tail) in taken.into_iter().flatten() {
            if running {
                out.push((id, tail));
            } else {
                rest.push((id, tail));
            }
        }
        out.append(&mut rest);
        out
    }

    /// Outboxes registered (live workers, and the shared one if made).
    #[cfg(test)]
    fn registered(&self) -> usize {
        self.registry().live.len()
    }

    /// Slots retired outboxes left, free for reuse.
    #[cfg(test)]
    fn free_slots(&self) -> usize {
        self.registry().free.len()
    }

    /// Tails waiting in the outboxes (summed by the flusher, never on the request path).
    fn waiting(&self) -> usize {
        self.registry()
            .live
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
            bound.latch.observe(tokio::time::Instant::now());
        }
    }

    /// ONE MONEY TICK (MW `MoneyWriter::tick`): a new money generation begins, every pending
    /// tail goes to the writer. While the tick is pending the latch is observed every tenth of
    /// its limit, so a commit that never answers trips it as a refusal does; the tick itself is
    /// never cancelled (its retained attempt goes on when the store answers). Never awaits audit.
    pub(crate) async fn commit(&self) -> FlushPass {
        let Some(bound) = self.bound.get() else {
            return FlushPass::Applied;
        };
        let mut ticker = bound.writer.lock().await;
        let Ticker { writer, runs } = &mut *ticker;
        self.ticking.fetch_add(1, Ordering::AcqRel);
        // THE RUN INBOX (RUN-ONCE-WIRE ruling (c)), after the tick lock and before the binding
        // lookup: every op a request pushed since the last tick is applied to the run book, in push
        // order (a create's binding before a final of its run stated after it). A book that is full
        // refuses an op, counted (`RunStats::full`): a refused binding never commits, so its create
        // is refused and nothing is dispatched; a refused final is stated again by the next read.
        let node = writer.node();
        for op in self.take_inbox() {
            runs.apply(op, node);
        }
        let closed = seam::advance_generation();
        // The outbox stamp moves to the writer BEFORE the outbox is taken: a tail handed after
        // this re-stamps the outbox, so no unsaved tail is ever unstamped.
        bound.latch.writer_holds(tokio::time::Instant::now());
        // THE RUN-ONCE JOIN, before the tick (IX-J), in memory only: each stated final whose
        // binding is known (in memory, or answered by the binding read beside the tick, W2) is
        // billed to it; every run past its close time (each live generation's StoreWork) is closed
        // once (unread); then every held run entry boards this candidate as ONE rider (its row,
        // its run tail's money and `W` commit together). No store call in the tick at all
        // (designer 1A-switch 17:17 wiring CHANGE 2; 19:40 W2).
        //
        // W1 (designer 1A-switch 19:40): a generation LEAVING this tick (only its lane holds its
        // StoreWork) is scanned here too: every run its StoreWork found past its close time and
        // has not handed out is closed into THIS book before its lane goes (nothing scans it
        // again: its generation and its recovery scan are gone). A run it already handed over is
        // in this book already: its receipt settles the row through the published lane (settle is
        // by instance on the store, idempotent), and this tick's verdicts still reach the leaving
        // lane (below). A run whose close time is still ahead is closed by the run book's
        // `expire_bound` on the published StoreWork's clock (its binding committed here), or, for
        // a row only an earlier process bound, by the expiry scan of the generation serving its
        // instance.
        let (run_works, leaving) = self.run_works();
        if !run_works.is_empty() {
            let answered = self
                .lookup
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .answered
                .take();
            if runs.stated() != 0 {
                runs.resolve_with(&answered.unwrap_or_default(), node);
            }
            for run_work in run_works.iter().chain(&leaving) {
                run_riders::expire(runs, run_work.work(), node);
            }
            run_riders::ride(runs, writer);
        }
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
        // After the tick: each rider end told back to the run book; a committed final raises the
        // admission view on its own cells, with no tail and no metering row (IX-J REVIEW 15:53).
        if let Some(published) = run_works.last() {
            run_riders::ended(
                runs,
                &outcome,
                Some(&GovSpend {
                    gov: published.gov.as_ref(),
                }),
            );
        }
        self.held_by_writer
            .store(writer.pending(), Ordering::Release);
        // The flusher sums the count; the bound is the flag it sets (designer 1A point 7).
        let held = writer.pending().saturating_add(self.waiting());
        bound.latch.publish_outbox(held);
        // Published BEFORE the tick ends: `holds` never reads a gap between the two.
        self.stated.store(runs.stated(), Ordering::Release);
        self.ticking.fetch_sub(1, Ordering::AcqRel);
        // The money is decided: the committed watermark moves FIRST (wiring CHANGE 1), before any
        // run work is even queued.
        let pass = outcome.pass();
        if matches!(pass, FlushPass::Applied) {
            let committed = self.applied_generation.swap(closed, Ordering::AcqRel);
            seam::mark_committed(committed);
            // The units money held at their join are re-examined against it now (LOADSMOKE-2).
            super::money_pulse().notify_waiters();
        } else {
            bound.latch.observe(tokio::time::Instant::now());
        }
        if let Some(published) = run_works.last() {
            // What the commit decided for the run work is QUEUED (in memory, no store call) on
            // every live generation's lane: each lane, beside the writer, writes its own waiting
            // rows whose binding committed (their creates wake) and settles every receipted run
            // (IX-J REVIEW 15:53 CHANGE 5; wiring CHANGE 1 + 3). Work rows are not money.
            // A generation leaving this tick is told this tick's verdicts too (W1): a close of
            // its run committed now settles on its lane's last step (a retired lane's wake runs
            // one step of its own).
            let lanes: Vec<&RunWorkLane> = run_works
                .iter()
                .chain(&leaving)
                .map(|run| run.lane.as_ref())
                .collect();
            run_riders::after_commit_on_each(runs, &lanes);
            for run_work in run_works.iter().chain(&leaving) {
                run_work.wake();
            }
            // THE BINDING READ, QUEUED (designer 1A-switch 19:40, W2): a stated final whose
            // binding is not known here is looked up by ONE read of the unknown binding rows, on
            // its own task beside the writer, one read at a time; the next tick bills each final
            // its answer covers (`RunBook::resolve_with`, above). The tick only queues: a slow or
            // hung store read never lengthens a money tick nor feeds the latch. A read that fails
            // or does not answer within the stall limit keeps its finals for a read sent by a
            // later tick. None at all with no final stated.
            if runs.stated() != 0 {
                self.read_bindings(runs.unknown_bindings(), &published.gov, bound.latch.limit());
            }
        }
        pass
    }

    /// ONE REQUEST-SIDE PUSH (RUN-ONCE-WIRE ruling (c)): `op` joins the run inbox, unless it holds
    /// [`run_tail::MAX_BOOK_RUNS`] ops already (refused, logged once per op, never waited on). No
    /// store call, no clock read, no lock the tick holds.
    fn push_run(&self, op: RunOp) -> bool {
        let mut inbox = self.inbox.lock().unwrap_or_else(PoisonError::into_inner);
        if inbox.len() >= run_tail::MAX_BOOK_RUNS {
            drop(inbox);
            tracing::warn!(
                run = %op.run(),
                "the run inbox is full ({} ops): this run op is refused; nothing is billed or settled by it",
                run_tail::MAX_BOOK_RUNS
            );
            return false;
        }
        inbox.push(op);
        true
    }

    /// The run inbox, taken whole by the tick.
    fn take_inbox(&self) -> Vec<RunOp> {
        std::mem::take(&mut *self.inbox.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Send ONE read of the binding rows of `unknown` on its own task (none while one is out): its
    /// answer is applied by the next tick (W2). Bounded by `wait`.
    fn read_bindings(&self, unknown: Vec<RunId>, gov: &Arc<GovState>, wait: Duration) {
        if unknown.is_empty() {
            return;
        }
        let gov = Arc::clone(gov);
        let _ = self.send_read(wait, async move {
            let store = gov.core_store().map_err(|error| error.to_string())?;
            run_tail::read_bindings(store, &unknown)
                .await
                .map_err(|error| error.to_string())
        });
    }

    /// Spawn `read` as THE binding read (none while one is out: `None`), bounded by `wait`; its
    /// answer is kept for the next tick. The read's own task is returned (tests abort it).
    fn send_read(
        &self,
        wait: Duration,
        read: impl std::future::Future<Output = Result<Answer, String>> + Send + 'static,
    ) -> Option<tokio::task::JoinHandle<()>> {
        {
            let mut lookup = self.lookup.lock().unwrap_or_else(PoisonError::into_inner);
            if lookup.reading {
                return None;
            }
            lookup.reading = true;
        }
        // THE FLAG'S GUARD (designer w1): owned by the read's future from here, so every exit
        // clears `reading` (an answer, a failure, a timeout, a panic, an abort, a runtime shutdown
        // dropping the task, or the spawn itself failing); only the normal end keeps an answer.
        let guard = ReadGuard {
            lookup: Some(Arc::clone(&self.lookup)),
        };
        Some(tokio::spawn(async move {
            let answered = match tokio::time::timeout(wait, read).await {
                Ok(Ok(answered)) => Some(answered),
                Ok(Err(error)) => {
                    tracing::warn!(%error, "the run book's binding read failed; its stated finals are read again by a later tick");
                    None
                }
                Err(_) => {
                    tracing::warn!(?wait, "the run book's binding read did not answer in time; its stated finals are read again by a later tick");
                    None
                }
            };
            guard.finish(answered);
        }))
    }

    /// THE STOP'S RUN WORK (designer 1A-switch 19:07, IX-J CHANGE 1): after the graceful stop's
    /// final money pass, every live generation's lane is stepped HERE until nothing is queued, so
    /// a create whose binding the last batch committed gets its work row written (its waiting
    /// create answers) and a receipted run is settled, rather than left to the lane's server, a
    /// spawned task the exit never waits for. Bounded by `bound` (a hung work store never holds the
    /// stop); `false` when it ran out, the rest left to the run ceilings and the next process.
    pub(crate) async fn run_lanes(&self, bound: Duration) -> bool {
        let lanes: Vec<Arc<RunWorkLane>> = self
            .runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|run_work| Arc::clone(&run_work.lane))
            .collect();
        let steps = async {
            for lane in &lanes {
                loop {
                    let _ = lane.run().await;
                    if !lane.has_queued() {
                        break;
                    }
                }
            }
        };
        tokio::time::timeout(bound, steps).await.is_ok()
    }

    /// TEST ONLY: whether any live generation's run work lane still has work queued (a committed
    /// binding whose work row is unwritten, or a receipted run unsettled).
    #[cfg(test)]
    pub(crate) fn lanes_queued(&self) -> bool {
        self.runs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|run_work| run_work.lane.has_queued())
    }

    /// Whether any money is not yet committed: handed and pending here, in a running tick, held
    /// by the writer after a tick that did not apply, or a run final stated and waiting for its
    /// binding (as of the last tick). Read on every exit (it walks the
    /// workers' outboxes: no shared counter on the request path).
    #[must_use]
    pub(crate) fn holds(&self) -> bool {
        self.waiting() != 0
            || self.ticking.load(Ordering::Acquire) != 0
            || self.held_by_writer.load(Ordering::Acquire) != 0
            || self.stated.load(Ordering::Acquire) != 0
            // A run op pushed and not yet drained by a tick (RUN-ONCE-WIRE).
            || !self
                .inbox
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
    }
}

/// THE NODE'S RUN MONEY SINK (RUN-ONCE-WIRE ruling (c), (d), (e)): assembled where the node's money
/// book is bound ([`run_usage_sink`]). A create's binding and a run's final each become ONE push to
/// the book's bounded run inbox: no store call, no lock the tick holds; a final takes the one
/// wall-clock reading of its statement.
pub(crate) struct MoneyRuns {
    book: Arc<TailBook>,
}

impl busbar_kernel::plane_driver::port_intents::RunUsageSink for MoneyRuns {
    fn bills(&self) -> bool {
        true
    }

    fn bind(&self, run: RunId, binding: RunBinding) -> bool {
        self.book.push_run(RunOp::Bind { run, binding })
    }

    fn unsent(&self, run: RunId) -> bool {
        self.book.push_run(RunOp::Unsent { run })
    }

    fn state<'a>(
        &'a self,
        who: &'a busbar_kernel::plane_driver::port_intents::Namespace,
        statement: &'a busbar_kernel::plane_driver::port_intents::RunStatement<'a>,
        owned: busbar_kernel::plane_driver::port_intents::RunOwned<'a>,
    ) -> busbar_plugin_abi::host_side::caller::BoxFut<
        'a,
        busbar_kernel::plane_driver::port_intents::RunStated,
    > {
        use busbar_kernel::plane_driver::port_intents::RunStated;
        Box::pin(async move {
            if !owned.await {
                return RunStated::Refused;
            }
            let Some(usage) = statement.usage(who) else {
                return RunStated::Refused;
            };
            let stated_ms = busbar_kernel::store::now_ms();
            if self.book.push_run(RunOp::State { usage, stated_ms }) {
                RunStated::Stated
            } else {
                RunStated::Refused
            }
        })
    }
}

/// THE ASSEMBLY'S ONE DECISION (RUN-ONCE-WIRE ruling (e)): the node's money sink when its money book
/// is bound, else the refusing sink (which also leaves recovery not ready, ruling (a)). Decided
/// once per generation where its seats are composed; never checked per statement.
pub(crate) fn run_usage_sink(
    book: &Arc<TailBook>,
) -> Arc<dyn busbar_kernel::plane_driver::port_intents::RunUsageSink> {
    if book.attached() {
        Arc::new(MoneyRuns {
            book: Arc::clone(book),
        })
    } else {
        Arc::new(busbar_kernel::plane_driver::port_intents::RefusedRuns)
    }
}

#[cfg(test)]
#[path = "../tests/money_tails.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/run_once_wire.rs"]
mod run_once_wire_tests;

#[cfg(test)]
#[path = "../tests/money_tails_binding_read.rs"]
mod binding_read_tests;

#[cfg(test)]
#[path = "../tests/money_tails_unit_order.rs"]
mod unit_order_tests;

#[cfg(test)]
#[path = "../tests/money_tails_one_cut.rs"]
mod one_cut_tests;
