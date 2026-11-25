// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The money gate: no billable unit opens on a node whose journal cannot record money (journal
//! failed, staging closed, a conditional publication pending, the custody buffer full, the store's
//! in-flight queue exhausted). Otherwise the engine would serve a request whose cost can never be
//! recorded. Every native open of a billable unit calls [`Node::money_gate`] once, before money is
//! admitted and before any upstream call: the native data commit, a port_mount unit, a nested child.
//! Every cause of a refusal lives in the journal (`State::refusal`), read here through its one
//! lock-free flag. The gate reads no clock: it judges at the request's one admitted reading.

use super::Node;
use busbar_contract::caps::ReasonCode;
use busbar_kernel::persistence::journal::runtime::RuntimeJournal;
use busbar_kernel::refusal::ClientRefusal;
use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[cfg(test)]
#[path = "money_gate_tests.rs"]
mod tests;

impl Node {
    /// `Ok` when a billable unit may open now; otherwise the client's refusal: 503,
    /// `durability_unavailable`, with the journal's own reason as its text (the text the old
    /// request path rendered for this refusal). The healthy check is the journal's lock-free flag
    /// ([`RuntimeJournal::admits_money`]); only a refusal does more. A node with no journal bound
    /// admits, as the old path did.
    ///
    /// `now` is the request's ONE admitted clock reading (charter: one clock read for every verdict);
    /// the gate reads no clock of its own (designer 1A, MW REVIEW 15:07 change 3).
    #[inline]
    pub(crate) fn money_gate(&self, now: tokio::time::Instant) -> Result<(), ClientRefusal> {
        // THE SWITCH (designer 1 point 2): money has its OWN latch (its writer's stall on the
        // watermark, and its bounded outbox), judged with or without a journal.
        // MW's ONE latch, judged AT THE GATE from its atomics (oldest unsaved tail, last committed
        // batch: designer 1A point 2), so a hung or dead money flusher trips it with nobody
        // running; then its admission, which refuses AND COUNTS every refusal it causes (stalled,
        // or the flusher-set outbox flag). No lock, no shared write, no store call on this path.
        if let Some(latch) = self.tails.latch() {
            latch.observe(now);
            if !latch.admit() {
                return Err(self.refuse_money_for(
                    if latch.stalled() {
                        "money has not been committed within the stall limit"
                    } else {
                        "the money outbox is full"
                    }
                    .into(),
                ));
            }
        }
        match self.lane.get() {
            Some(journal) if !journal.admits_money() => Err(self.refuse_money(journal)),
            _ => {
                // FX-B5: a refusal episode (the latch's or the journal's) ends at the first open
                // admitted after it, with one line. With no episode open this is one load.
                if self.money_refusing.load(Ordering::Relaxed) {
                    self.end_money_episode();
                }
                Ok(())
            }
        }
    }

    /// The instant [`Self::money_gate`] judges at, from a request's admitted reading on the node's
    /// monotonic clock (`mono_ns`, `store::monotonic_ns`). Arithmetic on the clock's fixed origin
    /// (`mono_instant::instant_at`): it reads nothing.
    #[inline]
    #[must_use]
    pub(crate) fn money_instant(mono_ns: u64) -> tokio::time::Instant {
        tokio::time::Instant::from_std(busbar_contract::mono_instant::instant_at(mono_ns))
    }

    /// The money writer's own refusal (stall past the one limit, or its outbox full). Counted
    /// once, by the latch's own admission (`MoneyLatch::admit`); [`Self::money_refusals`] reads
    /// that count, so no second counter is written here.
    #[cold]
    fn refuse_money_for(&self, why: String) -> ClientRefusal {
        if !self.money_refusing.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                reason = %why,
                refused = self.money_refusals(),
                "billable requests are refused with 503 durability_unavailable: money cannot be committed"
            );
        }
        let status = busbar_kernel::plane_driver::refusal_status(ReasonCode::DurabilityUnavailable);
        crate::root::native_refusals::client(
            ReasonCode::DurabilityUnavailable,
            u16::try_from(status).unwrap_or(503),
            why,
        )
    }

    /// Count the refusal and log the first of an episode; [`Self::end_money_episode`] logs its end.
    #[cold]
    fn refuse_money(&self, journal: &RuntimeJournal) -> ClientRefusal {
        // `None` only when the journal recovered since the flag was read: this one request is
        // still refused, and the next one is admitted.
        let why = journal
            .refuses_money()
            .unwrap_or_else(|| "native journal cannot record money".into());
        self.money_refusals.fetch_add(1, Ordering::Relaxed);
        if !self.money_refusing.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                reason = %why,
                refused = self.money_refusals(),
                "billable requests are refused with 503 durability_unavailable: the journal cannot record money"
            );
        }
        let status = busbar_kernel::plane_driver::refusal_status(ReasonCode::DurabilityUnavailable);
        crate::root::native_refusals::client(
            ReasonCode::DurabilityUnavailable,
            u16::try_from(status).unwrap_or(503),
            why,
        )
    }

    /// From the node's settle tick: once the journal admits again and the money latch is not
    /// stalled, end the refusal episode with one log line, even with no billable open to end it at
    /// the gate. Admission itself never waits for this: the next request reads the flags.
    pub(crate) fn close_money_episode(&self, journal: &RuntimeJournal) {
        let latch_stalled = self.tails.latch().is_some_and(|latch| latch.stalled());
        if journal.admits_money() && !latch_stalled {
            self.end_money_episode();
        }
    }

    /// THE EPISODE'S END (FX-B5): one line, once per episode, whichever cause opened it (the
    /// money latch's or the journal's).
    #[cold]
    fn end_money_episode(&self) {
        if self.money_refusing.swap(false, Ordering::Relaxed) {
            tracing::info!(
                refused = self.money_refusals(),
                "billable requests are admitted again: money can be committed"
            );
        }
    }

    /// Billable opens this node has refused because money could not be recorded: the journal's
    /// refusals (counted here) plus the money latch's (counted by the latch, stalled or full). One
    /// counter per refusal, read as one total.
    #[must_use]
    pub(crate) fn money_refusals(&self) -> u64 {
        let latch = self.tails.latch().map_or(0, |latch| latch.refused());
        self.money_refusals
            .load(Ordering::Relaxed)
            .saturating_add(latch)
    }
}

impl Node {
    /// The core flusher as the control runtime runs it, watched ([`Self::watched`]).
    pub(crate) fn run_watched_core_flusher(self: Arc<Self>) -> impl Future<Output = ()> + Send {
        let flusher = Arc::clone(&self).run_core_flusher();
        self.watched(flusher)
    }

    /// `flusher`, watched from the moment it is made: if it ends any way but its own stop return
    /// (a panic in a flush, its task dropped or never polled), the journal is marked stalled at
    /// once, so no billable unit opens on a node left with no flusher (MAIN-RUNTIME designer
    /// binding 1: the stall rule, without waiting out the stall limit). Only a flusher clears that
    /// mark, and none is left: the node refuses billable work until it is restarted.
    pub(crate) fn watched<F>(self: Arc<Self>, flusher: F) -> impl Future<Output = ()> + Send
    where
        F: Future<Output = ()> + Send,
    {
        let watch = FlusherWatch {
            node: self,
            armed: true,
        };
        async move {
            flusher.await;
            watch.disarm();
        }
    }
}

/// Armed while the core flusher runs; dropped armed, it marks the journal stalled.
struct FlusherWatch {
    node: Arc<Node>,
    armed: bool,
}

impl FlusherWatch {
    /// The flusher returned from its stop.
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for FlusherWatch {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(journal) = self.node.lane.get() {
            journal.set_flusher_stalled(true);
        }
        busbar_kernel::diag_error!(
            busbar_kernel::diagnostics::DURABILITY_STALLED,
            "the audit flusher ended before its stop; requests that need a record are refused \
             until the process is restarted"
        );
    }
}
