// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A leased slot's breaker, driven as the loader drives it: faults in a row open it, one probe is armed once the
//! cooldown passes, and its clock is never the wall clock.

use super::*;
use crate::instance::{ErrorBook, Scrub, SlotLease};

fn lease(table: &Arc<SlotTable>) -> SlotLease {
    let record = SlotRecord {
        kind: KindCode::Hook,
        name: Arc::from("breaker-test"),
        scrub: Arc::new(Scrub::new()),
        errors: &ErrorBook::Refused,
        undeclared_warned: std::sync::atomic::AtomicBool::new(false),
    };
    table.alloc(record, &[u32::MAX; 64])
}

/// The seconds left of `slot`'s cooldown.
fn cooldown(table: &SlotTable, slot: u32) -> u64 {
    let view = table.breaker(slot).expect("a leased slot");
    view.cooldown_until.saturating_sub(unix_now())
}

#[test]
fn three_faults_open_a_slot_and_a_failed_probe_doubles_its_cooldown() {
    let table = Arc::new(SlotTable::new());
    let lease = lease(&table);
    let slot = lease.slot();
    let state = || table.breaker(slot).expect("a leased slot").state;
    for _ in 0..2 {
        table.fault(slot, false, FaultReason::Panic);
        assert_eq!(state(), "closed", "below the trip count");
    }
    table.fault(slot, false, FaultReason::Panic);
    assert_eq!(state(), "open");
    let first = cooldown(&table, slot);
    assert!((12..=17).contains(&first), "the 15 s base: {first}");

    table.tend(steady_now());
    assert_eq!(state(), "open", "no probe inside the cooldown");
    table.tend(steady_now() + 60);
    assert_eq!(state(), "probing", "one probe once the cooldown passed");
    let claim = || table.claim_probe(slot, lease.epoch());
    assert!(claim().is_some(), "the armed probe");
    table.tend(steady_now() + 60);
    assert_eq!(claim(), None, "a single probe in flight");

    table.fault(slot, false, FaultReason::Panic);
    assert_eq!(state(), "open", "the probe failed");
    let second = cooldown(&table, slot);
    assert!((25..=34).contains(&second), "doubled: {second}");
    assert_eq!(table.breaker(slot).expect("a leased slot").trips, 1);

    table.tend(steady_now() + 60);
    let won = claim().expect("the armed probe");
    table.settle_probe_won(slot, lease.epoch(), won, Probed::Served);
    assert_eq!(state(), "closed", "a served probe recovers the slot");
}

#[test]
fn a_deadline_is_shown_on_the_wall_clock_whatever_step_the_wall_clock_took() {
    assert_eq!(shown(0, 5_000, 1_400), 0, "no deadline");
    assert_eq!(shown(5_015, 5_000, 5_000), 5_015);
    assert_eq!(shown(5_015, 5_000, 4_999), 5_015, "a rounding second");
    assert_eq!(shown(5_015, 5_000, 1_400), 1_415, "stepped back an hour");
    assert_eq!(shown(5_015, 5_000, 8_600), 8_615, "stepped on an hour");
}

#[test]
fn the_breaker_clock_never_steps_back() {
    let first = steady_now();
    assert!(steady_now() >= first);
    assert!(first.abs_diff(unix_now()) <= 2);
}
