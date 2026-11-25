// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RUN-ONCE JOIN (row IX-J): the run book's entries ride the node's ONE money candidate.
//!
//! The money writer is MW's (`final_flush::commit::MoneyWriter`); the run book is IX-D's
//! (`run_tail::RunBook`); the run work rows are IX-C's (`plane_driver::port_work::StoreWork`).
//! One money tick, in this order (the caller is the node's money tick):
//!
//! 1. `book.resolve(store, node)`: each stated final finds its committed binding (or is refused,
//!    coded); [`expire`]: every run StoreWork found past its ceiling is closed once, unread.
//! 2. [`ride`]: every held run entry boards the writer as ONE rider (`RiderKind::Receipt`, its row
//!    `Absent`, its run tail's money folded with the node's own tails), so the receipt (or the
//!    binding), the run tail's deltas and the node's watermark `W` commit in ONE candidate.
//! 3. `writer.tick(tails)`.
//! 4. [`ended`]: each rider end is told back to the book by id (`RunBook::rode`): committed =
//!    bound or receipted; conflicted = judged alone (same digest: already applied, nothing billed
//!    twice; another: refused, coded); refused alone = coded. Only the book's own ids
//!    (`RUN_RIDER_IDS` and above) are told: a correction rider's end never reaches the book. A
//!    committed final's usage is told to the node's admission view ([`RunSpend`]): it is real
//!    spend, posted in full even past a cap, and the cap then refuses the next create.
//! 5. [`after_commit`]: StoreWork writes each waiting run work row whose binding COMMITTED and
//!    wakes its create (the create's paid dispatch waits on that), then every run whose receipt
//!    committed is settled (amendment E).
//!
//! DARK until the switch: nothing in production calls these yet (the flip wires them into the
//! node's money tick).

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::count::Count;

use super::final_flush::commit::{
    Expect, MoneyWriter, Rider, RiderEnd, RiderId, RiderKind, TickOutcome,
};
use super::run_tail::{
    Rode, RunBook, RunEnd, RunEntry, RunId, RunMark, RunTail, UnreadReason, RUN_RIDER_IDS,
};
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

/// AFTER THE TICK: each rider end told back to the book by id. Ids below [`RUN_RIDER_IDS`]
/// belong to another owner (C2X's corrections) and are never told to the book. A committed final
/// is told to `spend` (the node's admission view) once, before the book ends it.
pub fn ended(book: &mut RunBook, outcome: &TickOutcome, spend: Option<&dyn RunSpend>) {
    for end in &outcome.riders {
        let (id, rode) = match end {
            RiderEnd::Committed(RiderId(id)) => (*id, Rode::Committed),
            RiderEnd::Conflicted {
                id: RiderId(id),
                seen,
            } => (*id, Rode::Conflicted(seen.clone())),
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
                spent(spend, tail);
            }
        }
        book.rode(id, rode);
    }
}

/// A committed final's usage, told to the admission view: one call per metering row (the payer
/// member, the binding's lane, the stated classes).
fn spent(spend: &dyn RunSpend, tail: &RunTail) {
    if !matches!(tail.receipt().mark, RunMark::Billed) {
        return;
    }
    for (identity, delta) in tail.tail().meters() {
        spend.spent(&identity.common.0, &identity.common.2, &delta.usage_units);
    }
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

/// AFTER THE MONEY COMMIT: write each waiting run work row whose binding the book knows
/// COMMITTED (and wake its create), then settle every run whose receipt is committed. The
/// `bound` answer is an owned snapshot: no borrow of the book is held across the await. A run
/// whose close was REFUSED with no receipt (its final refused alone, IX-D REVIEW 15:26 CHANGE 3,
/// or its expiry close refused) is handed back to StoreWork's expiry: closed at its ceiling like
/// any other run, one owner of expiry.
pub async fn after_commit(book: &mut RunBook, work: &StoreWork) -> RunFlush {
    let bound = book.bound_runs();
    let flush = work
        .flush_runs(&|instance: &str, run: &Reference| {
            RunId::new(instance, *run).is_ok_and(|id| bound.contains(&id))
        })
        .await;
    let mut receipted = Vec::new();
    let mut unclosed = Vec::new();
    book.settle(|run, end, settled| {
        if settled {
            receipted.push(run.clone());
        } else if matches!(end, RunEnd::Refused(_)) {
            unclosed.push(run.clone());
        }
    });
    for run in unclosed {
        let instance: Arc<str> = Arc::from(run.instance());
        // No-op unless StoreWork holds the run's expiry: then the next scan hands it out again.
        work.expiry_failed(&instance, *run.reference());
    }
    for run in receipted {
        let instance: Arc<str> = Arc::from(run.instance());
        if let Err(code) = work.settle_run(&instance, *run.reference()).await {
            tracing::warn!(run = %run, code, "a receipted run's work did not settle; its ceiling closes it");
        }
    }
    flush
}

/// The node's ADMISSION VIEW of a committed run final (design rule 7): the usage is real spend,
/// posted in full even past a cap; the cap then refuses the next create. The committed rows are
/// this node's own rows, never merged back as another node's, so the view is told here, once.
pub trait RunSpend {
    fn spent(&self, member: &str, lane: &str, units: &BTreeMap<String, Count>);
}

/// [`RunSpend`] over the node's governance: the payer member's key, its chain at `now`.
pub struct GovSpend<'a> {
    pub gov: &'a crate::governance::GovState,
    pub cost: &'a crate::cost::CostBasis,
    /// The key of a member id (production: `GovState::lookup_by_sub`).
    pub key_of: &'a (dyn Fn(&str) -> Option<Arc<crate::governance::VirtualKey>> + Sync),
    pub now: u64,
}

impl RunSpend for GovSpend<'_> {
    fn spent(&self, member: &str, lane: &str, units: &BTreeMap<String, Count>) {
        let Some(key) = (self.key_of)(member) else {
            tracing::warn!(
                member,
                "a run final's payer has no key here; its spend is in the store only"
            );
            return;
        };
        let era = crate::rate_apply::era_at(self.now.saturating_mul(1000));
        if let Err(error) = self
            .gov
            .record_counts_served_in_era(self.cost, &key, "", lane, None, units, self.now, era)
        {
            tracing::warn!(
                member,
                ?error,
                "a run final's spend was not counted in the admission view"
            );
        }
    }
}

#[cfg(test)]
#[path = "tests/run_riders_tests.rs"]
mod tests;
