// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NODE'S MONEY TAILS (M10 cold path, THE SWITCH). Every finished unit's money is a
//! [`MoneyTail`] the kernel seam builds from exactly what the in-memory appliers applied
//! (`governance::batch::seam`; net at end: one tail per finished unit). The seam hands each one
//! here ([`TailBook::hand`], installed once at boot as the seam's sink). Each tick the core flusher
//! hands every tail taken since the last tick to MONEY'S OWN per-node writer
//! ([`TailBook::commit`] over MW's [`MoneyWriter::tick`]; owner rule AUDIT-FINAL: money is
//! decoupled from audit, its candidate has its own watermark row and never waits on the audit
//! destination). With audit off there is no line at all: this is still the only path.
//!
//! EXACTLY ONCE is the writer's (MW): a tail handed to `tick` is the writer's until committed (it
//! keeps it, `pending`, across an uncertain or refused tick and re-drives the identical attempt).
//! This book never hands a tail twice: a tail is either pending here or held by the writer.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use busbar_kernel::governance::batch::final_flush::commit::{MoneyWriter, TickEnd};
use busbar_kernel::governance::batch::seam::Built;
use busbar_kernel::governance::batch::MoneyTail;

/// One node's money tails on their way to its own money writer.
#[derive(Default)]
pub(crate) struct TailBook {
    /// The node's money writer (bound once at boot, before the seam's sink is installed). Its
    /// `tick` takes `&mut`: the core flusher tick and the final batch take turns on this lock.
    writer: OnceLock<tokio::sync::Mutex<MoneyWriter>>,
    /// Handed by the seam since the last tick, oldest first.
    pending: Mutex<Vec<MoneyTail>>,
    /// Tails the writer holds, not yet committed (as of its last tick).
    held_by_writer: AtomicU64,
    /// A tick is running: its tails are neither pending here nor known committed.
    ticking: AtomicU64,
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

    /// ONE MONEY TICK at wall reading `now_ms` (MW `MoneyWriter::tick`): every pending tail goes
    /// to the writer, which commits everything it holds as consecutive chunks. On a tick that
    /// applied everything, the PREVIOUS such reading becomes governance's committed watermark
    /// (RT F3: one tick of lag covers a unit end whose cell moved just before `now_ms` but whose
    /// tail was handed after it).
    pub(crate) async fn commit(&self, now_ms: u64) -> MoneyCommitted {
        let Some(writer) = self.writer.get() else {
            return MoneyCommitted::Applied;
        };
        let mut writer = writer.lock().await;
        self.ticking.fetch_add(1, Ordering::AcqRel);
        let outcome = writer.tick(self.take()).await;
        let held = u64::try_from(writer.pending()).unwrap_or(u64::MAX);
        self.held_by_writer.store(held, Ordering::Release);
        self.ticking.fetch_sub(1, Ordering::AcqRel);
        match outcome.end {
            TickEnd::Applied => {
                let committed = self.taken_ms.swap(now_ms, Ordering::AcqRel);
                busbar_kernel::governance::batch::seam::mark_committed(committed);
                MoneyCommitted::Applied
            }
            TickEnd::Fenced(why) => MoneyCommitted::Fenced(why),
            TickEnd::Uncertain(why) | TickEnd::Refused(why) => MoneyCommitted::Unavailable(why),
        }
    }

    /// Whether any money is not yet committed: handed and pending here, in a running tick, or
    /// held by the writer after a tick that did not apply. The exit's one "unsaved money" question.
    #[must_use]
    pub(crate) fn holds(&self) -> bool {
        !self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
            || self.ticking.load(Ordering::Acquire) != 0
            || self.held_by_writer.load(Ordering::Acquire) != 0
    }
}

#[cfg(test)]
#[path = "../tests/money_tails.rs"]
mod tests;
