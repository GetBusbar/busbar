// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admission gate's stated policy ([`super::AdmissionGate`]), checked step by step rather than
//! by timing: admissions share it, and once a publication is waiting no new admission enters
//! before the publication has had it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::AdmissionGate;

#[test]
fn admissions_hold_the_gate_side_by_side() {
    let gate = AdmissionGate::default();
    let held = gate.shared();
    std::thread::scope(|scope| {
        scope
            .spawn(|| drop(gate.shared()))
            .join()
            .expect("a second admission enters while the first is deciding");
    });
    drop(held);
}

#[test]
fn a_waiting_publication_enters_before_any_admission_that_arrives_after_it() {
    let gate = AdmissionGate::default();
    // The order each party entered the gate in, from 1.
    let order = AtomicU64::new(0);
    let publication_at = AtomicU64::new(0);
    let late_admission_at = AtomicU64::new(0);

    let inside = gate.shared();
    std::thread::scope(|scope| {
        let (gate, order) = (&gate, &order);
        let (publication_at, late_admission_at) = (&publication_at, &late_admission_at);
        let publication = scope.spawn(move || {
            let held = gate.exclusive();
            publication_at.store(order.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            drop(held);
        });
        // The publication is waiting once it has raised `waiting` (it holds `turn` and is asking
        // for the gate the admission above still holds).
        while !gate.waiting.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let late = scope.spawn(move || {
            let held = gate.shared();
            late_admission_at.store(order.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            drop(held);
        });
        // However long the late admission is given, it does not get in ahead of the publication.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            late_admission_at.load(Ordering::SeqCst),
            0,
            "an admission arriving after a waiting publication entered before it"
        );
        assert_eq!(publication_at.load(Ordering::SeqCst), 0);
        // The admission already deciding finishes; the publication enters, then the late one.
        drop(inside);
        publication.join().expect("the publication completes");
        late.join().expect("the late admission completes");
    });
    assert_eq!(publication_at.load(Ordering::SeqCst), 1);
    assert_eq!(late_admission_at.load(Ordering::SeqCst), 2);
    assert!(!gate.waiting.load(Ordering::SeqCst), "nothing waits after");
}

#[test]
fn a_panic_inside_a_publication_leaves_the_gate_usable() {
    let gate = AdmissionGate::default();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = gate.exclusive();
        panic!("injected inside the exclusive section");
    }));
    assert!(panicked.is_err());
    assert!(!gate.waiting.load(Ordering::SeqCst));
    drop(gate.shared());
    drop(gate.exclusive());
}
