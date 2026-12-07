// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admission gate's ordering, proved by a model rather than by reading (ADMIT-SNAPSHOT
//! binding 4): the real [`super::AdmissionGate`] (`begin`, `unchanged`, `publishing`) over loom's
//! atomics and mutex, with two data cells a publication writes inside its section, as a
//! publication writes the generation cell and the limits before it stores the App. The cells are
//! read and written `Relaxed`: only the gate orders them. In every interleaving loom explores, no
//! accepted decision saw the two cells from different generations, a publication ended by unwind
//! (its `torn` raised) leaves every later decision refused, and two readers beside a publication
//! each hold the property.
//!
//! Run by the loom job: `--features loom`, tests named `loom`.

use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::sync::Arc;

use super::AdmissionGate;

/// What a decision reads beside the gate, and the half-publication flag (`AppHandle::torn`).
struct Shared {
    gate: AdmissionGate,
    first: AtomicU64,
    second: AtomicU64,
    torn: AtomicBool,
}

fn shared() -> Arc<Shared> {
    Arc::new(Shared {
        gate: AdmissionGate::default(),
        first: AtomicU64::new(0),
        second: AtomicU64::new(0),
        torn: AtomicBool::new(false),
    })
}

/// One admission's decision as `AppHandle::admit_current` makes it: the cells it read when the
/// decision stands, `None` when refused (a half publication). A decision a publication overlapped
/// is made again.
fn decide(shared: &Shared) -> Option<(u64, u64)> {
    loop {
        let at = shared.gate.begin();
        if shared.torn.load(Ordering::SeqCst) {
            // A refusal stands only if no section opened since `begin` (one that opened after
            // it raised `torn` mid-publication); otherwise the decision is made again.
            if shared.gate.unchanged(at) {
                return None;
            }
            loom::thread::yield_now();
            continue;
        }
        let first = shared.first.load(Ordering::Relaxed);
        let second = shared.second.load(Ordering::Relaxed);
        if shared.gate.unchanged(at) {
            return Some((first, second));
        }
        loom::thread::yield_now();
    }
}

/// One whole publication of generation `generation`.
fn publish(shared: &Shared, generation: u64) {
    let section = shared.gate.publishing();
    shared.first.store(generation, Ordering::Relaxed);
    shared.second.store(generation, Ordering::Relaxed);
    drop(section);
}

fn model() -> loom::model::Builder {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder
}

#[test]
fn loom_no_accepted_decision_sees_two_generations() {
    model().check(|| {
        let state = shared();
        let publisher = {
            let state = Arc::clone(&state);
            loom::thread::spawn(move || publish(&state, 1))
        };
        if let Some((first, second)) = decide(&state) {
            assert_eq!(first, second, "a decision stood on two generations");
        }
        publisher.join().expect("the publication completes");
        assert_eq!(
            decide(&state),
            Some((1, 1)),
            "a decision after the publication returned is judged under it"
        );
    });
}

#[test]
fn loom_a_publication_ended_by_unwind_leaves_decisions_refused() {
    model().check(|| {
        let state = shared();
        let publisher = {
            let state = Arc::clone(&state);
            loom::thread::spawn(move || {
                let section = state.gate.publishing();
                // The first effect raises `torn`; the unwind (here the drop it runs) ends the
                // section after one cell of two is written.
                state.torn.store(true, Ordering::SeqCst);
                state.first.store(1, Ordering::Relaxed);
                drop(section);
            })
        };
        if let Some(seen) = decide(&state) {
            assert_eq!(
                seen,
                (0, 0),
                "only a decision wholly before the half publication stands"
            );
        }
        publisher.join().expect("the half publication ends");
        assert_eq!(decide(&state), None, "refused after a half publication");
    });
}

#[test]
fn loom_two_decisions_beside_a_publication_each_see_one_generation() {
    model().check(|| {
        let state = shared();
        let publisher = {
            let state = Arc::clone(&state);
            loom::thread::spawn(move || publish(&state, 1))
        };
        let other = {
            let state = Arc::clone(&state);
            loom::thread::spawn(move || decide(&state))
        };
        let mine = decide(&state);
        let theirs = other.join().expect("the other decision completes");
        for (first, second) in [mine, theirs].into_iter().flatten() {
            assert_eq!(first, second, "a decision stood on two generations");
        }
        publisher.join().expect("the publication completes");
    });
}

/// Under loom an admission that finds a publication section open spins once before it waits on the
/// section's turn, so the model explores each spin.
#[test]
fn loom_an_admission_spins_once_on_an_open_section_before_it_waits() {
    assert_eq!(super::SPINS_BEFORE_WAIT, 1);
}
