// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for consecutive fault streak tracking, deferred answer verdicts, and live breaker config updates.

use busbar_plugin_sdk::fail::FaultReason;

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

#[test]
fn malformed_answers_in_a_row_open_a_faulted_instance() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "m1-malformed");
    let epoch = lease.epoch();
    table.fault(lease.slot(), false, FaultReason::Panic);
    assert_eq!(lease.cell().state(epoch), Some(SlotCell::FAULTED));
    for _ in 0..3 {
        table.answered(lease.slot(), epoch, true);
        table.refused(lease.slot(), FaultReason::MissingFail);
    }
    assert_eq!(
        lease.cell().state(epoch),
        Some(SlotCell::OPEN),
        "three malformed answers in a row after a fault open the instance: no refused answer cleared the streak"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!((view.state, view.trips), ("open", 1));
}

#[test]
fn an_answer_no_judge_refused_clears_the_streak_at_the_watchdogs_second_tick() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "m1-accepted");
    let epoch = lease.epoch();
    table.fault(lease.slot(), false, FaultReason::Panic);
    table.answered(lease.slot(), epoch, true);
    table.tend(unix_now());
    table.tend(unix_now());
    assert!(
        lease.cell().is_live(epoch),
        "the answer was accepted: the streak cleared, the gate is one load again"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!((view.state, view.err, view.trips), ("closed", 1, 0));
}

#[test]
fn a_calls_own_fault_after_an_answered_call_starts_a_new_streak() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "m1-own-fault");
    let epoch = lease.epoch();
    table.fault(lease.slot(), false, FaultReason::Panic);
    for _ in 0..2 {
        table.answered(lease.slot(), epoch, true);
        table.tend(unix_now());
        table.fault(lease.slot(), false, FaultReason::Panic);
    }
    assert_eq!(
        lease.cell().state(epoch),
        Some(SlotCell::FAULTED),
        "every fault had an accepted answer before it: a streak of one"
    );
}

#[test]
fn installed_breaker_settings_reach_a_running_instances_cell() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "s1-running");
    let epoch = lease.epoch();
    table.set_breaker_cfgs(Arc::new(|kind: KindCode, name: &str| {
        let mut cfg = busbar_kernel_breaker::cfg::plugin_cell_cfg(crate::boot::abi_kind_of(kind));
        if name == "s1-running" {
            cfg.trip.consecutive_n = 1;
        }
        cfg
    }));
    table.fault(lease.slot(), false, FaultReason::Panic);
    assert_eq!(
        lease.cell().state(epoch),
        Some(SlotCell::OPEN),
        "the running instance's cell trips at the installed count (1), not the kind default it was leased with"
    );
}

#[test]
fn an_own_fault_does_not_accept_another_calls_unjudged_answer() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "m1a-unripe");
    let epoch = lease.epoch();
    table.fault(lease.slot(), false, FaultReason::Panic);
    for _ in 0..3 {
        table.answered(lease.slot(), epoch, true);
        table.fault(lease.slot(), false, FaultReason::Panic);
        table.refused(lease.slot(), FaultReason::MissingFail);
    }
    assert_eq!(
        lease.cell().state(epoch),
        Some(SlotCell::OPEN),
        "every call failed (a panic or a refused answer): the instance opens"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!((view.state, view.trips), ("open", 1));
}
