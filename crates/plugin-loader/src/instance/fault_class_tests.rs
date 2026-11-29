// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N5: a malformed answer or a panic caught at the boundary is a `Transient` failure of
//! that one call: it is refused, and `consecutive_n` (3) of them in a row open the instance's breaker. Integrity
//! evidence (a forged or foreign token, an answer outside its buffer, a stale handle) is not the breaker: it latches the
//! instance STOPPED, and only a new lease of a verified image (a restart, or a reload that opens it again) undoes it.

use busbar_plugin_sdk::fail::FaultReason;

use super::breaker_tests::record;
use super::*;

fn leased(table: &Arc<SlotTable>, name: &str) -> SlotLease {
    set_health_sink(super::health_sink_tests::test_sink);
    table.alloc(record(KindCode::Hook, name), &[50_000; 64])
}

#[test]
fn three_grammar_faults_open_one_does_not() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "n5-grammar");
    let grammar = [
        FaultReason::MissingFail,
        FaultReason::BadStatus(9),
        FaultReason::UnknownTag(0x7f),
    ];
    for (n, reason) in grammar.iter().enumerate().take(2) {
        table.fault(lease.slot(), false, *reason);
        assert!(
            lease.is_live(),
            "grammar fault {} of 3 refuses its call and opens nothing",
            n + 1
        );
    }
    assert!(
        super::health_sink_tests::reports_for("n5-grammar").is_empty(),
        "a fault below the trip count is no state change"
    );
    table.fault(lease.slot(), false, grammar[2]);
    assert_eq!(
        lease.cell().state(lease.epoch()),
        Some(SlotCell::OPEN),
        "the third grammar fault in a row opens the breaker"
    );
    assert_eq!(
        super::health_sink_tests::reports_for("n5-grammar"),
        vec![("hook", HealthState::Open, HealthCause::Fault)],
        "one transition, one report"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!((view.state, view.err, view.trips), ("open", 3, 1));
}

#[test]
fn an_integrity_fault_stops_and_no_reopen_clears_it() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "n5-integrity");
    table.fault(lease.slot(), false, FaultReason::BadToken);
    assert_eq!(
        lease.cell().state(lease.epoch()),
        Some(SlotCell::STOPPED),
        "one forged token stops the instance: integrity evidence is not a statistic"
    );
    assert_eq!(
        super::health_sink_tests::reports_for("n5-integrity"),
        vec![("hook", HealthState::Stopped, HealthCause::Integrity)]
    );
    // No cooldown, no probe, no returning call lifts the latch.
    table.tend(unix_now() + 86_400);
    table.fault(lease.slot(), false, FaultReason::Panic);
    assert_eq!(
        lease.cell().state(lease.epoch()),
        Some(SlotCell::STOPPED),
        "a stopped instance never recovers by itself"
    );
    assert_eq!(
        table.breaker(lease.slot()).expect("leased").state,
        "stopped"
    );
    // Designer 2A B3: the operator's reopen never clears an integrity stop in place.
    assert_eq!(
        table.reopen(KindCode::Hook, "n5-integrity"),
        Reopen::Stopped,
        "the operator cannot reopen a stopped instance: only a new lease of a verified image clears it"
    );
    assert!(!lease.is_live(), "still stopped: the next call is refused");
    assert_eq!(
        super::health_sink_tests::reports_for("n5-integrity"),
        vec![("hook", HealthState::Stopped, HealthCause::Integrity)],
        "the stop is one row; a refused reopen writes none"
    );
    assert_eq!(table.reopen(KindCode::Hook, "n5-nobody"), Reopen::Unknown);
}

#[test]
fn a_panic_fails_only_its_call() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "n5-panic");
    table.fault(lease.slot(), false, FaultReason::Panic);
    assert!(
        lease.is_live(),
        "a panic caught at the boundary refuses that call and leaves the instance serving"
    );
    assert!(super::health_sink_tests::reports_for("n5-panic").is_empty());
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!(
        (view.state, view.err),
        ("closed", 1),
        "the fault is counted"
    );
    for class in [
        FaultReason::Panic,
        FaultReason::MissingFail,
        FaultReason::MissingToken,
        FaultReason::BadStatus(77),
        FaultReason::UnknownTag(0x7e),
        FaultReason::NeedOutsideAsync,
        FaultReason::AwaitedForeign,
        FaultReason::NeedNotAllowed(4),
        FaultReason::OnceRule,
        // Designer 2A-sec-B M8: never built by production code; a stale read is the plugin's caught panic.
        FaultReason::StaleHandle,
    ] {
        assert!(!integrity(class), "{class:?} is a transient fault");
    }
    for class in [
        FaultReason::BadToken,
        FaultReason::BadInstance,
        // A session TOKEN in an answer that may not carry one: a forged context.
        FaultReason::UnknownTag(busbar_plugin_sdk::records::tag::TOKEN),
    ] {
        assert!(integrity(class), "{class:?} is integrity evidence");
    }
}

/// Designer 2A B4: an answer written outside its buffer is integrity evidence. The plugin's lease reports more
/// bytes than the block it was lent; every shim reads the answer as `buf.get(..len)` and charges the miss as
/// `FaultReason::BadInstance` (call::on_fixed, busbar-plugin-sdk proxy::sync_fixed), which latches STOPPED. An
/// answer that is merely too long or malformed inside its buffer (`BadRecords(Size)`, `BadRecords(Truncated)`) is
/// a bad answer, not evidence: Transient.
#[test]
fn an_answer_outside_its_buffer_stops_the_instance() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "b4-buffer");
    table.fault(lease.slot(), false, FaultReason::BadInstance);
    assert_eq!(
        lease.cell().state(lease.epoch()),
        Some(SlotCell::STOPPED),
        "an answer outside its buffer stops the instance at once"
    );
    for class in [
        busbar_plugin_sdk::records::RecErr::Size,
        busbar_plugin_sdk::records::RecErr::Truncated,
    ] {
        assert!(
            !integrity(FaultReason::BadRecords(class)),
            "{class:?}: a too-long or truncated answer inside its buffer is transient"
        );
    }
}
