// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RUN-ONCE JOIN (row IX-J): the run book's entries ride the node's ONE money candidate.
//!
//! The money writer is MW's (`final_flush::commit::MoneyWriter`); the run book is IX-D's
//! (`run_tail::RunBook`); the run work rows are IX-C's (`plane_driver::port_work::StoreWork`).
//! One money tick, in this order (the caller is the node's money tick):
//!
//! 1. `book.resolve_with(read, node)`: each stated final finds its committed binding (known in
//!    memory, or answered by ONE read of the unknown binding rows, `run_tail::read_bindings`,
//!    which the node runs beside its tick, never in it) or is refused, coded; [`expire`]: every
//!    run StoreWork found past its ceiling is closed once, unread.
//! 2. [`ride`]: every held run entry boards the writer as ONE rider (`RiderKind::Receipt`, its row
//!    `Absent`, its run tail's money folded with the node's own tails), so the receipt (or the
//!    binding), the run tail's deltas and the node's watermark `W` commit in ONE candidate.
//! 3. `writer.tick(tails)`.
//! 4. [`ended`]: each rider end is told back to the book by id (`RunBook::rode`): committed =
//!    bound or receipted; conflicted = judged alone (same digest: already applied, nothing billed
//!    twice; another: refused, coded); refused alone = coded. Only the book's own ids
//!    (`RUN_RIDER_IDS` and above) are told: an end below them (a misfiled rider) never reaches the book. A
//!    committed final's usage is told to the node's admission view ([`GovSpend`]): it is real
//!    spend, posted in full even past a cap, and the cap then refuses the next create.
//! 5. [`after_commit`]: in memory only, it queues on the [`RunWorkLane`] the runs whose binding
//!    COMMITTED and the runs whose receipt committed. The lane, BESIDE the writer (never inside
//!    the tick, IX-J REVIEW 15:53 CHANGE 5), writes each waiting run work row whose binding
//!    committed and wakes its create (the create's paid dispatch waits on that), then settles every
//!    run whose receipt committed (amendment E).
//!
//! LIVE: the node's money tick (`root::durability::money_tails`) calls [`ride`], [`expire`] and the
//! after-commit steps.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::count::Count;

use super::final_flush::commit::{
    Expect, MoneyWriter, Rider, RiderEnd, RiderId, RiderKind, TickOutcome,
};
use super::run_tail::{
    Rode, RunBook, RunEnd, RunEntry, RunId, RunMark, RunTail, UnreadReason, RUN_RIDER_IDS,
};
use super::{CellKey, MoneyTail, Segment};
use crate::host_work::Reference;
use crate::plane_driver::port_work::{RunFlush, StoreWork};

/// BEFORE THE TICK: every held run entry rides the next money batch as ONE rider.
pub fn ride(book: &mut RunBook, writer: &mut MoneyWriter) {
    for boarding in book.board() {
        debug_assert!(
            boarding.id >= RUN_RIDER_IDS,
            "the run book's rider ids are at and above RUN_RIDER_IDS"
        );
        writer.ride(Rider {
            id: RiderId(boarding.id),
            kind: RiderKind::Receipt,
            predicates: vec![(boarding.address.clone(), Expect::Absent)],
            puts: vec![(boarding.address, boarding.value)],
            money: boarding.money,
        });
    }
}

/// IX-J REVIEW 19:07 CHANGE 2: rider ends told to the run book (ids at and above [`RUN_RIDER_IDS`])
/// that named no entry riding in it (never issued, or ended already): the book's
/// `RunStats::unknown`, exported. Its catalogue row (`snapshot::catalogue`), the metric golden and
/// the docs table are the integrator's (W12 NEEDS); until then it is recorded, uncatalogued.
pub const RUN_RIDER_UNKNOWN_TOTAL: &str = "busbar_run_rider_unknown_total";

/// AFTER THE TICK: each rider end told back to the book by id. Ids below [`RUN_RIDER_IDS`]
/// are not the book's (a misfiled rider, refused alone by the writer) and are never told to it. A committed final
/// is told to `spend` (the node's admission view) once, before the book ends it.
pub fn ended(book: &mut RunBook, outcome: &TickOutcome, spend: Option<&GovSpend<'_>>) -> usize {
    let unknown_before = book.stats().unknown;
    let mut unposted = 0;
    for end in &outcome.riders {
        let (id, rode) = match end {
            RiderEnd::Committed(RiderId(id)) => (*id, Rode::Committed),
            RiderEnd::Conflicted {
                id: RiderId(id),
                seen,
            } => (*id, Rode::Conflicted(seen.clone())),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "after the tick: one owned refusal text per refused rider, at most MAX_RUNS_PER_CANDIDATE per tick"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "after the tick: one owned refusal text per refused rider, at most MAX_RUNS_PER_CANDIDATE per tick"
                )
            )]
            RiderEnd::Refused {
                id: RiderId(id),
                refusal,
            } => (*id, Rode::Refused(format!("{refusal:?}"))),
        };
        if id < RUN_RIDER_IDS {
            continue;
        }
        if matches!(rode, Rode::Committed) {
            if let (Some(spend), Some(RunEntry::Close(tail))) = (spend, book.boarded(id)) {
                unposted += spent(spend, tail);
            }
        }
        book.rode(id, rode);
    }
    // IX-J REVIEW 19:07 CHANGE 2: an end the book never issued (or one ended already) is counted
    // by the book (`RunStats::unknown`) AND exported, so an operator sees it without the book.
    let unknown = book.stats().unknown.saturating_sub(unknown_before);
    if unknown > 0 {
        metrics::counter!(RUN_RIDER_UNKNOWN_TOTAL).increment(unknown);
    }
    if unposted > 0 {
        // IX-J REVIEW 15:53 CHANGE 4: counted on a metric, not only logged.
        metrics::counter!(crate::snapshot::RUN_SPEND_UNPOSTED_TOTAL)
            .increment(u64::try_from(unposted).unwrap_or(u64::MAX));
        tracing::warn!(
            unposted,
            "committed run cells this node's admission view did not take: a bucket with no cell here (the cold read installs its whole committed total, own rows included, when it first holds it), a cell already on a later window (that window caps nothing now), or a count that does not fit; the cold read never merges own rows into a held cell"
        );
    }
    unposted
}

/// A committed final's money, told to the admission view: exactly the cells its run tail wrote.
fn spent(spend: &GovSpend<'_>, tail: &RunTail) -> usize {
    if !matches!(tail.receipt().mark, RunMark::Billed) {
        return 0;
    }
    spend.spent(tail.tail())
}

/// Every run StoreWork found past its close time (its ceiling and the margin), closed ONCE with
/// its usage unread (reason expired, amendment D): it bills nothing further (the create fee is
/// already billed). The close is TAKEN (`ExpiredRun::hand_over`): it ends in `settle_run` (its
/// receipt committed) or `expiry_failed` (it did not, [`after_commit`]). A run id that cannot be
/// formed is handed back at once. Then every committed binding of a run past its close time with
/// no work row closing it is closed the same way (`RunBook::expire_bound`, IX-C REVIEW 15:30
/// CHANGE 2), on StoreWork's clock. Returns the closes held.
pub fn expire(book: &mut RunBook, work: &StoreWork, node: u64) -> usize {
    let mut closed = 0;
    for expired in work.expired_runs() {
        let (instance, reference) = expired.hand_over();
        match RunId::new(&instance, reference) {
            Ok(run) => {
                book.close(RunTail::closed(run, UnreadReason::Expired, [0; 32], node));
                closed += 1;
            }
            Err(_) => work.expiry_failed(&instance, reference),
        }
    }
    closed + book.expire_bound(work.wall_now_ms(), node)
}

/// AFTER THE MONEY COMMIT, IN THE TICK (IX-J REVIEW 15:53 CHANGE 5): no store call. The book's
/// decided ends are drained; a run whose close was REFUSED with no receipt (its final refused
/// alone, IX-D REVIEW 15:26 CHANGE 3, or its expiry close refused) is handed back to StoreWork's
/// expiry (in memory: closed at its ceiling like any other run, one owner of expiry); and the work
/// the store must do is QUEUED on `lane`: the runs whose binding is known COMMITTED now (an owned
/// snapshot, no borrow of the book held anywhere) and the runs whose receipt committed. The lane
/// writes those work rows and settles those runs on its own step ([`RunWorkLane::run`], beside
/// the writer), so a slow or hung work store never delays the next money commit nor feeds the
/// money stall latch. Order is kept: a work row is only ever written for a binding that
/// committed before it was queued, and only a committed receipt settles a run.
/// It awaits nothing (async only so the tick's step keeps one shape).
pub async fn after_commit(book: &mut RunBook, lane: &RunWorkLane) {
    after_commit_on_each(book, &[lane]);
}

/// [`after_commit`] for EVERY live generation's lane (designer 1A-switch 17:17 on the run-once
/// wiring, CHANGE 3): a reload's draining generation keeps its own StoreWork, whose waiting run
/// rows only it can write, so the node queues the same outcomes on each lane until that
/// generation is gone. The book's ends are drained ONCE; each lane writes only its own waiting
/// rows (the bound snapshot is a filter), a refused close is handed back to every lane's expiry
/// (a no-op where it is not held), and each receipted run is settled by each lane (idempotent:
/// a settled row answers Ok). No store call here.
pub fn after_commit_on_each(book: &mut RunBook, lanes: &[&RunWorkLane]) {
    let bound = book.bound_runs();
    let mut receipted = BTreeSet::new();
    let mut unclosed = Vec::new();
    book.settle(|run, end, settled| {
        if settled {
            receipted.insert(run.clone());
        } else if matches!(end, RunEnd::Refused(_)) {
            unclosed.push(run.clone());
        }
    });
    for run in unclosed {
        let instance: Arc<str> = Arc::from(run.instance());
        // No-op unless StoreWork holds the run's expiry: then the next scan hands it out again.
        for lane in lanes {
            lane.work.expiry_failed(&instance, *run.reference());
        }
    }
    for lane in lanes {
        lane.queue(bound.clone(), receipted.clone());
    }
}

/// The most receipted runs one lane step settles (designer 1A-switch 17:17, wiring CHANGE 1:
/// capped per tick); the rest are settled by the next step, which the lane arms at once.
pub const SETTLES_PER_STEP: usize = 64;

/// THE RUN WORK LANE (IX-J REVIEW 15:53 CHANGE 5): the run work rows' store calls, off the money
/// tick. [`after_commit`] queues (in memory) what each committed tick decided; [`Self::run`]
/// does the store work of everything queued so far, one step at a time, in tick order; the node
/// runs it beside its money writer ([`Self::serve`], woken by every [`after_commit`]). Steps
/// queued while one runs are merged and taken by the next: bounded by the runs the book knows
/// (never more than its bound and receipted runs).
pub struct RunWorkLane {
    work: Arc<StoreWork>,
    queued: std::sync::Mutex<Queued>,
    /// Held by the one step running: steps never overlap, so their order is the ticks'.
    running: tokio::sync::Mutex<()>,
    wake: tokio::sync::Notify,
}

/// What committed ticks queued for the lane and no step has taken yet.
#[derive(Default)]
struct Queued {
    /// Runs whose binding is known committed (the union of every queued tick's snapshot).
    bound: BTreeSet<RunId>,
    /// Runs whose receipt committed: settled after the work rows are written.
    receipted: BTreeSet<RunId>,
}

impl RunWorkLane {
    pub fn new(work: Arc<StoreWork>) -> Self {
        Self {
            work,
            queued: std::sync::Mutex::default(),
            running: tokio::sync::Mutex::new(()),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// The run work this lane writes.
    pub fn work(&self) -> &Arc<StoreWork> {
        &self.work
    }

    /// Whether a step has work queued (a committed binding's row or a receipt to settle).
    pub fn has_queued(&self) -> bool {
        let queued = self.queued();
        !queued.bound.is_empty() || !queued.receipted.is_empty()
    }

    fn queued(&self) -> std::sync::MutexGuard<'_, Queued> {
        self.queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn queue(&self, bound: BTreeSet<RunId>, receipted: BTreeSet<RunId>) {
        let mut queued = self.queued();
        queued.bound.extend(bound);
        queued.receipted.extend(receipted);
        drop(queued);
        self.wake.notify_one();
    }

    /// ONE STEP: write each waiting run work row whose binding a queued tick knew COMMITTED (and
    /// wake its create: the create's paid dispatch waits on that), then settle every run whose
    /// receipt a queued tick committed (amendment E). Waits for a step already running.
    pub async fn run(&self) -> RunFlush {
        let _step = self.running.lock().await;
        let bound = std::mem::take(&mut self.queued().bound);
        let flush = self
            .work
            .flush_runs(&|instance: &str, run: &Reference| {
                RunId::new(instance, *run).is_ok_and(|id| bound.contains(&id))
            })
            .await;
        // At most SETTLES_PER_STEP receipts per step (1A 17:17 wiring CHANGE 1): the rest stay
        // queued and the lane is woken again, so one step's store calls are bounded.
        let receipted: Vec<RunId> = {
            let mut queued = self.queued();
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "the run rider lane's step, off the request path: at most SETTLES_PER_STEP receipts per step"
                )
            )]
            let taken: Vec<RunId> = queued
                .receipted
                .iter()
                .take(SETTLES_PER_STEP)
                .cloned()
                .collect();
            for run in &taken {
                queued.receipted.remove(run);
            }
            taken
        };
        if self.has_queued() {
            self.wake.notify_one();
        }
        for run in receipted {
            let instance: Arc<str> = Arc::from(run.instance());
            if let Err(code) = self.work.settle_run(&instance, *run.reference()).await {
                tracing::warn!(run = %run, code, "a receipted run's work did not settle; its ceiling closes it");
            }
        }
        flush
    }

    /// Beside the money writer: one step each time [`after_commit`] queued work (a wake while a
    /// step runs is kept, so nothing queued waits for a later tick's wake).
    pub async fn serve(&self) {
        loop {
            self.wake.notified().await;
            let _ = self.run().await;
        }
    }
}

/// The node's ADMISSION VIEW of a committed run final (design rule 7), over the node's governance
/// (IX-J REVIEW 15:53 CHANGE 3): the usage is real spend, posted in full even past a cap; the cap
/// then refuses the next create. The committed rows are this node's own rows, which the cold read
/// never merges into a cell it already holds, so the view is told here, once. Per cell, the
/// bucket's budget shard WRITE lock, the lock the cold-read merge (`hydrate::merge_others`)
/// takes; no metering lock (no metering row is written).
///
/// NO SECOND BILL (IX-J REVIEW 15:53 BLOCKER): the spend is already in the store, in the same
/// candidate as its receipt. The view is raised with NO money tail and NO metering row, never
/// through the seam, and on exactly the cells the run tail wrote (CHANGE 2: the binding's chain,
/// the statement's window and era; nothing re-derived from the key at commit time).
pub struct GovSpend<'a> {
    pub gov: &'a crate::governance::GovState,
}

impl GovSpend<'_> {
    /// `tail` committed: raise the view by its cells. A cell still on an EARLIER window is rolled
    /// to the tail's window first (the roll the cold-read merge takes) and then raised; a cell
    /// under an unresolved correction is raised in both copies (IX-J REVIEW 17:17 BLOCKER).
    /// Returns the cells the view did not take, counted by [`ended`]: no cell held here yet (the
    /// cold read installs a bucket's whole committed total, own rows included, when it first
    /// holds the bucket), a cell already on a LATER window (that window's spend caps nothing
    /// now), a segment a run never writes, or a count that does not fit. The cold read never
    /// merges own rows into a cell it holds, so a cell this view skips is not caught up later.
    pub fn spent(&self, tail: &MoneyTail) -> usize {
        tail.cells()
            .filter(|(key, delta)| !raise(self.gov, key, **delta))
            .count()
    }
}

/// Raise one in-memory budget cell by a committed run tail's `delta` on `key`: its count AND its
/// flushed watermark together, so the cell's own debt (`cur - flushed`) is unchanged and no tail
/// is ever built from it (the cold-read merge's rule). A cell still on an EARLIER window is first
/// rolled to `key.window` by the one roll the cold-read merge (`hydrate::merge_others`) and
/// admission take (`BudgetCell::roll`); a cell under an unresolved correction is raised in BOTH
/// copies (the roll already moves both). No seam, no metering, no outbox (IX-J REVIEW 15:53).
/// All or nothing: the cell is changed on a copy (as the merge does) and put back only when every
/// step took. `false`: not taken (see [`GovSpend::spent`]); the only window skipped is a cell already
/// on a LATER window.
fn raise(gov: &crate::governance::GovState, key: &CellKey, delta: i128) -> bool {
    use crate::governance::{parse_cohort_tag, BudgetEra};
    let Segment::Unit { lane, unit, era } = &key.segment else {
        return false;
    };
    if delta < 0 {
        return false;
    }
    let cohort = match era {
        None => BudgetEra::from(0),
        Some(tag) => match parse_cohort_tag(tag) {
            Ok(Some(cohort)) if cohort != BudgetEra::from(0) => cohort,
            _ => return false,
        },
    };
    let mut cells = gov.budget.write(&key.bucket);
    let Some(live) = cells.get_mut(key.bucket.as_str()) else {
        return false;
    };
    if live.window_start > key.window {
        return false;
    }
    let mut cell = live.clone();
    if cell.window_start < key.window {
        cell.roll(key.window);
    }
    if !raise_copy(&mut cell, lane, unit, cohort, delta) {
        return false;
    }
    *live = cell;
    true
}

/// A copy of the cell, already on the tail's window: its `(lane, cohort)` row's `unit` raised by `delta` in `cur`, `flushed` and
/// `flushed_era` together. `false`: a count would overflow, or the row cannot be built.
fn raise_copy(
    cell: &mut crate::governance::BudgetCell,
    lane: &str,
    unit: &str,
    cohort: crate::governance::BudgetEra,
    delta: i128,
) -> bool {
    let at = cell
        .lanes
        .iter()
        .position(|row| *row.lane == *lane && row.cohort() == cohort);
    match at {
        Some(at) => {
            let row = &mut cell.lanes[at];
            let next = |counts: &BTreeMap<String, Count>| {
                counts
                    .get(unit)
                    .map_or(0, |count| count.micros())
                    .checked_add(delta)
            };
            let (Some(cur), Some(flushed), Some(flushed_era)) =
                (next(&row.cur), next(&row.flushed), next(&row.flushed_era))
            else {
                return false;
            };
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "after the tick (a committed run final told to the admission view): one owned unit name per raised count, one unit per call"
                )
            )]
            row.cur.insert(unit.to_owned(), Count::from_micros(cur));
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "after the tick (a committed run final told to the admission view): one owned unit name per raised count, one unit per call"
                )
            )]
            row.flushed
                .insert(unit.to_owned(), Count::from_micros(flushed));
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "after the tick (a committed run final told to the admission view): one owned unit name per raised count, one unit per call"
                )
            )]
            row.flushed_era
                .insert(unit.to_owned(), Count::from_micros(flushed_era));
        }
        None => {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "after the tick (a committed run final told to the admission view): one owned unit name per raised count, one unit per call"
                )
            )]
            let counts = BTreeMap::from([(unit.to_owned(), Count::from_micros(delta))]);
            let Some(row) = crate::governance::LaneCell::in_cohort(
                Arc::from(lane),
                cohort,
                counts.clone(),
                counts.clone(),
                counts,
            ) else {
                return false;
            };
            cell.lanes.push(row);
        }
    }
    true
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/run_riders_tests.rs"]
mod tests;
