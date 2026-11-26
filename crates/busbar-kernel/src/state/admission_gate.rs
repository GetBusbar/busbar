// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admission gate ([`super::AppHandle`]): for an admission, a publication sequence, not a
//! lock. An admission reads the sequence before and after its decision and the gate writes nothing
//! shared for it (nor does a hit in the role-binding key table the decision reads,
//! `state::bound_keys`: 0 locks, counted by the gate test of a role-binding key);
//! a publication moves it to odd for its section and to the next even value when the section ends.
//!
//! So the gate takes no lock another core holds (no reader count): an admission reads the sequence,
//! decides, then reads it again. The same value means no publication section began or ended while
//! it decided, so everything it read was one published generation's, whole; another value means a
//! publication overlapped the decision, which is then judged again (and, holding the generation
//! that publication replaced, refused stale). Only while a publication section is open does an
//! arriving admission wait for it (a few spins, then on `turn`, which the section holds). A
//! publication never waits for an admission, so admissions can neither starve nor delay one (a
//! revocation lands at once).
//!
//! `turn` is the mutual exclusion of the writers: the publication ([`AdmissionGate::publishing`],
//! from `AppHandle::swap_with_commit`) is the one production writer (the selected-policy rate
//! reservation was retired with the selected-resource rule; tests still open a plain writer
//! section). A write cannot be validated and retried as a read is, so writers exclude each other;
//! an admission reads none of a writer's state, so a writer neither delays nor invalidates one.
//! Poisoning is not a refusal here: a panic inside a section still ends it, and what the decision
//! reads (`AppHandle::torn` against the serving App) is what refuses a half-published generation.
//!
//! Ordering (the sequence lock with fences, Boehm, MSPC 2012): the section's first write to the
//! sequence comes before a release fence, then its effects; the reads of the decision come before an
//! acquire fence, then its second read of the sequence. An effect the decision read is therefore seen
//! together with the odd value that preceded it, and refused as an overlap.

use std::sync::PoisonError;

#[cfg(not(test))]
use std::sync::{
    atomic::{fence, AtomicU64, Ordering},
    Mutex, MutexGuard,
};
#[cfg(test)]
use test_sync::{fence, AtomicU64, Mutex, MutexGuard, Ordering};

/// Test builds: loom's primitives under the loom feature (the model `admission_gate_loom`),
/// std's otherwise.
#[cfg(all(test, not(busbar_loom_models)))]
mod test_sync {
    #[cfg(feature = "loom")]
    pub(super) use loom::sync::{
        atomic::{fence, AtomicU64, Ordering},
        Mutex, MutexGuard,
    };
    #[cfg(not(feature = "loom"))]
    pub(super) use std::sync::{
        atomic::{fence, AtomicU64, Ordering},
        Mutex, MutexGuard,
    };
}

/// The name of the publication's exclusive section, as a breach of it is reported and as a test
/// counts the sections opened by name (`work_count::quiet_sections_named`).
pub const PUBLICATION_SECTION: &str =
    "the publication's exclusive section (AdmissionGate::publishing)";

/// The name of a test writer's exclusive section (the selected-rate reservation that opened it
/// was retired with the selected-resource rule; the gate tests still open one).
#[cfg(test)]
const RESERVATION_SECTION: &str = "a selected-rate exclusive section (AdmissionGate::exclusive)";

/// Spins on an open publication section before an arriving admission waits on `turn` (one under
/// loom, which explores each spin).
#[cfg(not(all(test, feature = "loom")))]
const SPINS_BEFORE_WAIT: u32 = 64;
#[cfg(all(test, feature = "loom"))]
const SPINS_BEFORE_WAIT: u32 = 1;

pub(super) struct AdmissionGate {
    /// Even: no publication section is open. Odd: one is writing. Each section moves it by 2.
    sequence: AtomicU64,
    /// Held by a writer for its whole section: one section at a time. An admission touches it
    /// only to wait for a publication section that is open.
    turn: Mutex<()>,
}

impl Default for AdmissionGate {
    fn default() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            turn: Mutex::new(()),
        }
    }
}

/// Test only: when set, the gate is REMOVED: [`AdmissionGate::begin`] never waits and
/// [`AdmissionGate::unchanged`] always holds, so admissions and publications no longer exclude
/// each other. It exists so a test can show the reload race fixture fails without the gate
/// (`admission_reload_race`); nothing sets it outside that fixture's own child.
#[cfg(test)]
pub(super) static REMOVED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    /// Test only: run once when the next admission on this thread finds a publication section
    /// open in [`AdmissionGate::begin`], before it spins or waits on `turn` (a test holding a
    /// section open learns here that the admission is waiting for it).
    pub(super) static ON_NEXT_OPEN_SECTION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// A writer's exclusive section. Dropping it (a panic included) ends a publication's sequence
/// section, then releases `turn`.
pub(super) struct Exclusive<'g> {
    /// A publication's: the sequence and the odd value its section opened.
    published: Option<(&'g AtomicU64, u64)>,
    _turn: MutexGuard<'g, ()>,
    /// The section calls no plugin and waits for no store while the other writers (and, for a
    /// publication, every arriving admission) wait on it: a test build panics on either
    /// (`busbar_contract::work_count::quiet`); an empty guard otherwise.
    _quiet: busbar_contract::work_count::Quiet,
}

impl Drop for Exclusive<'_> {
    fn drop(&mut self) {
        // Every effect of the section is written before this store ends it; `turn` is released
        // after (fields drop after this), so an admission waiting on it finds the section ended.
        if let Some((sequence, opened)) = self.published {
            sequence.store(opened + 1, Ordering::SeqCst);
        }
    }
}

impl AdmissionGate {
    /// Begin one admission's decision: the sequence value it is decided under. Takes no lock;
    /// waits only while a publication section is open (it is synchronous and short).
    pub(super) fn begin(&self) -> u64 {
        let mut spins = 0;
        loop {
            let at = self.sequence.load(Ordering::SeqCst);
            #[cfg(test)]
            if REMOVED.load(Ordering::SeqCst) {
                return at & !1;
            }
            if at & 1 == 0 {
                return at;
            }
            #[cfg(test)]
            if let Some(hook) = ON_NEXT_OPEN_SECTION.with(|hook| hook.borrow_mut().take()) {
                hook();
            }
            if spins < SPINS_BEFORE_WAIT {
                spins += 1;
                std::hint::spin_loop();
                #[cfg(all(test, feature = "loom"))]
                loom::thread::yield_now();
            } else {
                busbar_contract::work_count::tally(busbar_contract::work_count::Work::SharedLock);
                drop(self.turn.lock().unwrap_or_else(PoisonError::into_inner));
                spins = 0;
            }
        }
    }

    /// Whether no publication section opened since [`Self::begin`] returned `at`: then every
    /// read the decision made in between was of one whole published generation.
    pub(super) fn unchanged(&self, at: u64) -> bool {
        #[cfg(test)]
        if REMOVED.load(Ordering::SeqCst) {
            return true;
        }
        fence(Ordering::Acquire);
        self.sequence.load(Ordering::SeqCst) == at
    }

    /// Open a writer's exclusive section: one writer at a time, so no publication lands inside it.
    /// Admissions do not wait for it. Test-only: its production writer (the selected-policy rate
    /// reservation) was retired with the selected-resource rule.
    #[cfg(test)]
    pub(super) fn exclusive(&self) -> Exclusive<'_> {
        self.writer(RESERVATION_SECTION)
    }

    /// A writer's section named `section`: `turn` held, its quiet guard open.
    fn writer(&self, section: &'static str) -> Exclusive<'_> {
        Exclusive {
            published: None,
            _turn: self.turn.lock().unwrap_or_else(PoisonError::into_inner),
            _quiet: busbar_contract::work_count::quiet(section),
        }
    }

    /// Open a publication's exclusive section: one writer at a time; every decision overlapping
    /// it is judged again, and none begins until it ends. It never waits for an admission.
    pub(super) fn publishing(&self) -> Exclusive<'_> {
        let mut section = self.writer(PUBLICATION_SECTION);
        // `turn` is held: the previous section ended (even) before it was released.
        let opened = self.sequence.load(Ordering::SeqCst) | 1;
        self.sequence.store(opened, Ordering::SeqCst);
        // The odd value is visible before any effect the section writes.
        fence(Ordering::Release);
        section.published = Some((&self.sequence, opened));
        section
    }

    /// Whether a publication section is open now.
    #[cfg(test)]
    pub(super) fn open(&self) -> bool {
        self.sequence.load(Ordering::SeqCst) & 1 == 1
    }
}

#[cfg(all(test, not(busbar_loom_models)))]
#[path = "../tests/admission_gate_tests.rs"]
mod tests;

#[cfg(all(test, feature = "loom"))]
#[path = "../tests/admission_gate_loom.rs"]
mod admission_gate_loom;
