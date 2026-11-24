// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admission gate ([`super::AppHandle`]): admissions hold it shared, a publication holds it
//! exclusively, and a publication that asks for it is never starved by admissions.
//!
//! Writer preference is this type's own, stated property, not the platform lock's: the standard
//! `RwLock` documents no policy (its fairness differs per platform and may change). Here a
//! publication first takes `turn` and raises `waiting`, then asks for the lock. An admission that
//! sees `waiting` raised waits on `turn` (held by the publication for its whole exclusive section)
//! before it asks for the lock, so once a publication is waiting no new admission enters before it:
//! it waits only for the admissions already inside (each a short synchronous decision, nothing
//! awaited) and for those that read `waiting` before it was raised, a finite set. Admissions never
//! wait on each other, and touch `turn` only while a publication is in progress.
//!
//! Poisoning is not a refusal here: a panic inside either section leaves the lock usable, and
//! what the decision reads (the serving App against the generation cell) is what refuses a
//! half-published generation (`AppHandle::swap_with_commit`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// The name of the publication's exclusive section, as a breach of it is reported.
const PUBLICATION_SECTION: &str = "the publication's exclusive section (AdmissionGate::exclusive)";

#[derive(Default)]
pub(super) struct AdmissionGate {
    gate: RwLock<()>,
    /// Held by a publication from before it asks for `gate` until it has released it.
    turn: Mutex<()>,
    /// Raised while a publication holds `turn`: admissions arriving now wait on `turn`.
    waiting: AtomicBool,
}

/// Test only: when set, the gate is REMOVED: [`AdmissionGate::shared`] and
/// [`AdmissionGate::exclusive`] hold locks no other party takes, so admissions and publications
/// no longer exclude each other. It exists so a test can show the reload race fixture fails
/// without the gate (`admission_reload_race`); nothing sets it outside that fixture's own child.
#[cfg(test)]
pub(super) static REMOVED: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
static UNGATED_SHARED: RwLock<()> = RwLock::new(());
#[cfg(test)]
static UNGATED_EXCLUSIVE: RwLock<()> = RwLock::new(());

/// A publication's exclusive hold. Dropping it lowers `waiting`, releases the gate, then `turn`.
pub(super) struct Exclusive<'g> {
    _gate: RwLockWriteGuard<'g, ()>,
    waiting: &'g AtomicBool,
    _turn: MutexGuard<'g, ()>,
    /// The section calls no plugin and waits for no store while every admission waits on it: a
    /// test build panics on either (`busbar_contract::work_count::quiet`); an empty guard otherwise.
    _quiet: busbar_contract::work_count::Quiet,
}

impl Drop for Exclusive<'_> {
    fn drop(&mut self) {
        // Fields drop after this: the gate first, then `turn`, which releases the admissions that
        // queued behind this publication.
        self.waiting.store(false, Ordering::SeqCst);
    }
}

impl AdmissionGate {
    /// Hold the gate shared, for one admission's decision. Waits for a publication in progress.
    pub(super) fn shared(&self) -> RwLockReadGuard<'_, ()> {
        #[cfg(test)]
        if REMOVED.load(Ordering::SeqCst) {
            return UNGATED_SHARED
                .read()
                .unwrap_or_else(PoisonError::into_inner);
        }
        if self.waiting.load(Ordering::SeqCst) {
            busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
            drop(self.turn.lock().unwrap_or_else(PoisonError::into_inner));
        }
        // The read hold writes the lock's reader count: one cache line every core writes.
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
        self.gate.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hold the gate exclusively, for one publication: no admission is deciding while it is held,
    /// and no admission that arrives after this call began enters before it.
    pub(super) fn exclusive(&self) -> Exclusive<'_> {
        let turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(test)]
        if REMOVED.load(Ordering::SeqCst) {
            return Exclusive {
                _gate: UNGATED_EXCLUSIVE
                    .write()
                    .unwrap_or_else(PoisonError::into_inner),
                waiting: &self.waiting,
                _turn: turn,
                _quiet: busbar_contract::work_count::quiet(PUBLICATION_SECTION),
            };
        }
        self.waiting.store(true, Ordering::SeqCst);
        let gate = self.gate.write().unwrap_or_else(PoisonError::into_inner);
        Exclusive {
            _gate: gate,
            waiting: &self.waiting,
            _turn: turn,
            _quiet: busbar_contract::work_count::quiet(PUBLICATION_SECTION),
        }
    }
}

#[cfg(test)]
#[path = "../tests/admission_gate_tests.rs"]
mod tests;
