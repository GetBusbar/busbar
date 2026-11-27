// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B6: THE ONE AWAITED FINAL FLUSH of a graceful stop (finding B13, "double final flush").
//!
//! Today a graceful stop persists money through two flushers: the money driver's final pass
//! (`run_budget_flusher` -> `drain_money` -> `flush_budgets_final` + `flush_metering_final`, after
//! `DrainClock::stop_money`) and the core audit flusher's own stop pass (`Node::run_core_flusher`
//! flushes once more when its stop fires), followed by a second explicit `Node::flush_cores` and
//! `RuntimeJournal::flush` in `root::shutdown::finish` [5]. On the cold path every count rides the
//! core flusher's line batch (lines and their money tails in ONE candidate), so a graceful stop
//! needs exactly one final batch, awaited to a decided outcome, and then nothing more.
//!
//! [`FinalFlush::run`] is that stop: it seals (from then on [`FinalFlush::admits_flush`] is false,
//! so no periodic tick or wake may flush), drives the ONE final batch through the caller's core
//! flush until the batch is decided, and retires the writer only after an applied batch. A batch the
//! store cannot take is driven again (the identical carried batch: the core flusher keeps what it
//! did not commit) until `until`; a fenced writer is decided at once (a successor owns the node: its
//! batch can never apply). The exit codes are today's drain exit codes
//! (`docs/operations.md` "Exit statuses"): 0 retired; [`EXIT_SPEND_SAVED_STREAMS_CUT`] (75) when
//! the batch applied but the writer did not retire; [`EXIT_SPEND_UNSAVED`] (70) when the final
//! batch did not apply (fenced, store unavailable past the bound, or its outcome uncertain).
//!
//! A second call, concurrent or later, flushes nothing: it waits for the first and answers its
//! decided outcome. Nothing is aborted: a pass that never returns holds the run, and the caller's
//! drain bound (`ShutdownDrain::bounded`, `Cut::Deadline`) detaches it as it detaches every
//! shutdown wait; [`FinalFlush::exit_code`] then answers 70 (undecided spend is unsaved).
//!
//! No lock (request-path ratchet): the single runner is an atomic claim (`compare_exchange` on
//! `running`), a waiting second call parks on a [`Notify`] the runner wakes when it lets go, and
//! the outcome is written once into a [`OnceLock`]. A run whose future is dropped before it decides
//! lets go of the claim, and one waiting call then claims and runs (as a released lock let it).
//!
//! LIVE: the node plane owns one `FinalFlush` (`root::plane_node`) and the graceful stop's final
//! batch runs under it. The items are `pub` on the lib seam (as B1's fold).

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::governance::drain::{EXIT_SPEND_SAVED_STREAMS_CUT, EXIT_SPEND_UNSAVED};

/// What one pass of the core flush decided: the classification the caller makes of its flush
/// (at SW, `Node::flush_cores` with B3's money attach).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlushPass {
    /// Every line and money tail the pass pulled, and everything carried before it, is committed
    /// (also when nothing was held).
    Applied,
    /// The store fenced this writer (a successor took the node over): nothing of the batch
    /// applied and nothing of it ever will from this process.
    Fenced(String),
    /// The store did not commit the batch (down, refusing, overloaded, or the outcome is
    /// uncertain): the core flusher keeps the batch and the next pass drives it again.
    Unavailable(String),
}

/// The decided end of the final flush.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The final batch applied and the writer retired.
    Retired {
        /// Passes driven (at least 1).
        passes: u32,
    },
    /// The final batch applied (spend saved); the writer's retirement was refused.
    NotRetired { passes: u32, reason: String },
    /// The writer was fenced: the final batch did not apply.
    Fenced { passes: u32, reason: String },
    /// The store did not commit the final batch by the bound (or left it uncertain).
    Unavailable { passes: u32, reason: String },
}

impl Ended {
    /// Whether the final batch applied: every sealed count is in the store, once.
    #[must_use]
    pub fn applied(&self) -> bool {
        matches!(self, Self::Retired { .. } | Self::NotRetired { .. })
    }

    /// The process exit code, as today's drain decides it: 0 retired, 75 spend saved and the
    /// writer not retired, 70 spend not saved.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Retired { .. } => 0,
            Self::NotRetired { .. } => EXIT_SPEND_SAVED_STREAMS_CUT,
            Self::Fenced { .. } | Self::Unavailable { .. } => EXIT_SPEND_UNSAVED,
        }
    }

    /// How many passes the final flush drove.
    #[must_use]
    pub fn passes(&self) -> u32 {
        match self {
            Self::Retired { passes }
            | Self::NotRetired { passes, .. }
            | Self::Fenced { passes, .. }
            | Self::Unavailable { passes, .. } => *passes,
        }
    }
}

/// The one final flush of a process: built once at boot beside the core flusher, run once by the
/// graceful stop.
#[derive(Debug, Default)]
pub struct FinalFlush {
    /// Set by the first run before its first pass; never cleared.
    sealed: AtomicBool,
    /// Serialises runs: true while one run holds the claim. A second run waits for the first
    /// (on `released`), then answers its outcome.
    running: AtomicBool,
    /// Woken when the claim holder lets go (decided, or its future dropped).
    released: Notify,
    /// The decided outcome, written once.
    ended: OnceLock<Ended>,
}

/// The run claim: lets go of `running` and wakes every waiting run when dropped.
struct Claim<'a>(&'a FinalFlush);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
        self.0.released.notify_waiters();
    }
}

impl FinalFlush {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a flush other than the final one may still run. False from the moment the final
    /// flush seals: the periodic core flusher's tick and its wake check this before they pull.
    #[must_use]
    pub fn admits_flush(&self) -> bool {
        !self.sealed.load(Ordering::Acquire)
    }

    /// The decided outcome, if the final flush has decided.
    #[must_use]
    pub fn ended(&self) -> Option<Ended> {
        self.ended.get().cloned()
    }

    /// Waits until this call holds the run claim (`Ok`), or the final flush has decided (`Err`
    /// with the decided outcome). The waiter is registered before the claim is tried, so a
    /// release between the try and the wait is never missed.
    async fn claim(&self) -> Result<Claim<'_>, Ended> {
        loop {
            if let Some(ended) = self.ended() {
                return Err(ended);
            }
            let released = self.released.notified();
            if self
                .running
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(Claim(self));
            }
            released.await;
        }
    }

    /// The exit code for this moment: the decided outcome's, else [`EXIT_SPEND_UNSAVED`] (the
    /// final batch is undecided, so its spend is not known to be saved).
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        self.ended()
            .map_or(EXIT_SPEND_UNSAVED, |ended| ended.exit_code())
    }

    /// THE FINAL FLUSH. Once per process: seal (`seal` runs once, before the first pass, and
    /// [`Self::admits_flush`] turns false), then drive `pass` until it answers [`FlushPass::Applied`]
    /// or [`FlushPass::Fenced`], or answers [`FlushPass::Unavailable`] at or after `until` (one pass is
    /// always driven; between unavailable passes it waits `retry`, never past `until`). After an
    /// applied batch, and only then, `retire` runs once. Any later call drives nothing and
    /// answers the first call's outcome.
    pub async fn run<S, P, PF, R, RF>(
        &self,
        seal: S,
        mut pass: P,
        retire: R,
        until: Instant,
        retry: Duration,
    ) -> Ended
    where
        S: FnOnce(),
        P: FnMut() -> PF,
        PF: Future<Output = FlushPass>,
        R: FnOnce() -> RF,
        RF: Future<Output = Result<(), String>>,
    {
        let _claim = match self.claim().await {
            Ok(claim) => claim,
            Err(ended) => return ended,
        };
        if let Some(ended) = self.ended() {
            return ended;
        }
        self.sealed.store(true, Ordering::Release);
        seal();
        let mut passes: u32 = 0;
        let ended = loop {
            passes = passes.saturating_add(1);
            match pass().await {
                FlushPass::Applied => {
                    break match retire().await {
                        Ok(()) => Ended::Retired { passes },
                        Err(reason) => Ended::NotRetired { passes, reason },
                    };
                }
                FlushPass::Fenced(reason) => break Ended::Fenced { passes, reason },
                FlushPass::Unavailable(reason) => {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "the final flush (shutdown, once per process): one clock read per unavailable pass, paced by retry"
                        )
                    )]
                    let now = Instant::now();
                    if now >= until {
                        break Ended::Unavailable { passes, reason };
                    }
                    tokio::time::sleep_until(until.min(now + retry)).await;
                }
            }
        };
        // Only the claim holder writes, and it found the outcome unset under the claim: the
        // write always lands. It happens before the claim lets go (`Claim::drop`, Release).
        self.ended.get_or_init(|| ended).clone()
    }
}

// M10 MW: money's own per-node candidate per tick, whose outcome maps onto [`FlushPass`] (dark).
#[path = "commit.rs"]
pub mod commit;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/final_flush_tests.rs"]
mod tests;
