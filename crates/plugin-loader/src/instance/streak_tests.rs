// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3, designer 2A B1: the trip count is CONSECUTIVE. A fault leaves the instance serving
//! with a fault streak (state FAULTED: the gate's one Acquire load no longer equals LIVE, so the next call takes
//! the cold side); the first call that returns an answer records the success and clears the streak (state LIVE
//! again), so faults spread out between good calls never open the instance. A clean instance records nothing:
//! its healthy call is the one load.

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

/// Designer 2A-sec-B M1 (a): an answer the gate lets through is not a success until its judge accepted it. A
/// FAULTED instance whose every answer its kind's decode refuses (malformed) opens: the gate's report of each
/// answer clears nothing, and each refusal is the next fault of the streak.
#[test]
fn malformed_answers_in_a_row_open_a_faulted_instance() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "m1-malformed");
    let epoch = lease.epoch();
    table.fault(lease.slot(), false, FaultReason::Panic);
    assert_eq!(lease.cell().state(epoch), Some(SlotCell::FAULTED));
    for _ in 0..3 {
        // The call enters on the gate's cold side and returns an answer...
        table.answered(lease.slot(), epoch, true);
        // ...which the kind's decode refuses: charged as the verdict on that answer.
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

/// M1, the other half: an answer no judge refused clears the streak once the watchdog has seen it on two ticks
/// (the second tick after it), so a healthy instance returns to the one-load gate.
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

/// B1 kept under M1: a fault of the call itself (no answer let through) after an answered call the watchdog has
/// seen (ripe, M1a: designer 2A-sec rules the one tick between answer and fault) is the next call's fault, so the
/// answer before it was accepted: fault, answer, fault, answer, fault never opens the instance.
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

/// Designer 2A-sec-A S1: the breaker settings installed when a generation comes into force reach the instances
/// already running, not only the leases after them. The bootstrap's store and secret instances serve on into the
/// serving generation (leased before boot installs the judged `plugins.breakers` blocks), and an apply's
/// publication installs its settings over instances already leased: each running cell keeps its state and trips
/// at the installed count from its next fault.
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

/// Designer 2A-sec M1a: a call's own fault accepts only the RIPE answers (those the watchdog has seen on a tick),
/// never an answer whose judge has not decided yet. Round: call X answered, call Y's own fault, X's judge refused
/// X's answer. Taking X's unjudged answer as accepted at Y's fault cleared the streak each round (clear, 1, 2), so
/// a plugin failing every call never reached the trip count. X's answer stays counted until its verdict.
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
