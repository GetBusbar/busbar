// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3, designer 2A B1: the trip count is CONSECUTIVE. A fault leaves the instance serving
//! with a fault streak (state FAULTED: the gate's one Acquire load no longer equals LIVE, so the next call takes
//! the cold side); the first call that returns an answer records the success and clears the streak (state LIVE
//! again), so faults spread out between good calls never open the instance. A clean instance records nothing:
//! its healthy call is the one load.

use busbar_plugin_abi::fail::FaultReason;

use super::breaker_tests::record;
use super::*;

fn leased(table: &Arc<SlotTable>, name: &str) -> SlotLease {
    set_health_sink(super::health_sink_tests::test_sink);
    table.alloc(record(KindCode::Hook, name), &[50_000; 64])
}

#[test]
fn three_faults_with_good_calls_between_never_open_the_instance() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "b1-spread");
    let epoch = lease.epoch();
    for round in 0..3 {
        table.fault(lease.slot(), false, FaultReason::Panic);
        assert_eq!(
            lease.cell().state(epoch),
            Some(SlotCell::FAULTED),
            "fault {round}: the call is refused, the instance serves with a streak"
        );
        assert!(
            !lease.cell().is_live(epoch),
            "an instance with a streak takes the gate's cold side"
        );
        assert!(lease.is_live(), "and it still serves");
        for _ in 0..1_000 {
            // The good calls: the first returns into the cold side and clears the streak; the rest are healthy.
            if !lease.cell().is_live(epoch) {
                table.returned(lease.slot(), epoch);
            }
        }
        assert!(
            lease.cell().is_live(epoch),
            "round {round}: a returning call cleared the streak: the gate is one load again"
        );
    }
    assert!(
        super::health_sink_tests::reports_for("b1-spread").is_empty(),
        "three faults a long way apart are no state change"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!((view.state, view.err, view.trips), ("closed", 3, 0));
}

#[test]
fn three_faults_in_a_row_still_open_it() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "b1-row");
    for _ in 0..3 {
        table.fault(lease.slot(), false, FaultReason::Panic);
    }
    assert_eq!(
        lease.cell().state(lease.epoch()),
        Some(SlotCell::OPEN),
        "three in a row with no good call between open it"
    );
    table.returned(lease.slot(), lease.epoch());
    assert_eq!(
        lease.cell().state(lease.epoch()),
        Some(SlotCell::OPEN),
        "a call's return clears a streak, never an open breaker (only the probe or the stuck call closes it)"
    );
}
