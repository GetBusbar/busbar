// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NODE'S MONEY TAILS (M10 cold path, THE SWITCH). Every finished unit's money is a
//! [`MoneyTail`] the kernel seam builds from exactly what the in-memory appliers applied
//! (`governance::batch::seam`). The seam hands each one here ([`TailBook::hand`], installed once at
//! boot as the seam's sink). Each tick the core flusher hands every tail taken since the last tick
//! to MONEY'S OWN per-node commit ([`TailBook::commit`]; owner rule AUDIT-FINAL: money is
//! decoupled from audit, its candidate has its own watermark row and never waits on the audit
//! destination). With audit off there is no line at all: every tail is tail-only and this is
//! still the only path.
//!
//! EXACTLY ONCE is the commit's (MW): a tail handed to it is its until committed, and a commit in
//! doubt is re-driven as the identical candidate. This book never hands a tail twice: a tail is
//! either pending here or owned by the commit.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use busbar_kernel::governance::batch::commit::{CommitError, MoneyCommit};
use busbar_kernel::governance::batch::seam::Built;
use busbar_kernel::governance::batch::MoneyTail;

/// One node's money tails on their way to its own money commit.
#[derive(Default)]
pub(crate) struct TailBook {
    /// The node's money commit (bound once at boot, before the seam's sink is installed).
    money: OnceLock<Arc<MoneyCommit>>,
    /// Handed by the seam since the last tick, oldest first.
    pending: Mutex<Vec<MoneyTail>>,
    /// A commit is running (the tick's or the final batch's): its tails are not pending, not yet
    /// committed.
    committing: AtomicBool,
    /// Tails the seam built as refused (its own counter and alarm are the seam's): never carried.
    refused: AtomicU64,
    /// The wall reading (ms) of the last tick whose commit took every tail it was handed.
    taken_ms: AtomicU64,
}

impl std::fmt::Debug for TailBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailBook").finish_non_exhaustive()
    }
}

/// How one money commit ended, in the final batch's terms.
#[derive(Debug)]
pub(crate) enum MoneyCommitted {
    /// Every tail handed so far is committed (or there was none).
    Applied,
    /// This node no longer holds writer authority: nothing later can apply.
    Fenced(String),
    /// Not committed now; the tails stay with the commit (or here) for the next pass.
    Unavailable(String),
}

impl TailBook {
    /// Bind the node's money commit (boot, once, before the seam's sink is installed).
    pub(crate) fn bind(&self, money: Arc<MoneyCommit>) -> Result<(), &'static str> {
        self.money
            .set(money)
            .map_err(|_| "the node's money commit is already bound")
    }

    /// Whether the node carries money on the cold path (its money commit is bound).
    #[must_use]
    pub(crate) fn attached(&self) -> bool {
        self.money.get().is_some()
    }

    /// THE SEAM'S SINK: one finished tail. A refused tail is counted here as well as by the seam
    /// (it carries nothing: its unit's money could not be built and the seam alarmed it).
    pub(crate) fn hand(&self, built: Built) {
        match built.tail {
            Ok(tail) if !tail.is_empty() => self
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(tail),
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
        std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Hand back tails the commit refused to take: in front of anything newer.
    fn put_back(&self, mut tails: Vec<MoneyTail>) {
        if tails.is_empty() {
            return;
        }
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        tails.append(&mut pending);
        *pending = tails;
    }

    /// ONE MONEY COMMIT at wall reading `now_ms`: hand every pending tail to the node's commit,
    /// then commit (or re-drive the retained candidate). On a commit that took everything, the
    /// PREVIOUS such reading becomes governance's committed watermark (RT F3: one tick of lag
    /// covers a unit end whose cell moved just before `now_ms` but whose tail was handed after).
    pub(crate) async fn commit(&self, now_ms: u64) -> MoneyCommitted {
        let Some(money) = self.money.get() else {
            return MoneyCommitted::Applied;
        };
        self.committing.store(true, Ordering::Release);
        let tails = self.take();
        if let Err((error, back)) = money.stage(tails) {
            self.put_back(back);
            self.committing.store(false, Ordering::Release);
            return committed_as(error);
        }
        let outcome = money.commit().await;
        self.committing.store(false, Ordering::Release);
        match outcome {
            Ok(()) => {
                let committed = self.taken_ms.swap(now_ms, Ordering::AcqRel);
                busbar_kernel::governance::batch::seam::mark_committed(committed);
                MoneyCommitted::Applied
            }
            Err(error) => committed_as(error),
        }
    }

    /// Whether any money is not yet committed: handed and pending here, being committed, or held
    /// by the node's commit (staged or in doubt). The exit's one "unsaved money" question.
    #[must_use]
    pub(crate) fn holds(&self) -> bool {
        !self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
            || self.committing.load(Ordering::Acquire)
            || self.money.get().is_some_and(|money| money.holds())
    }
}

fn committed_as(error: CommitError) -> MoneyCommitted {
    match error {
        CommitError::Fenced(why) => MoneyCommitted::Fenced(why),
        other => MoneyCommitted::Unavailable(other.to_string()),
    }
}

#[cfg(test)]
#[path = "../tests/money_tails.rs"]
mod tests;
