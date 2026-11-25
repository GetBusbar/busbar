// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C1-AUDIT-ACTIONS (designer 2, point 2): the two security-relevant writers of `plugin.health`,
//! `SlotTable::fault` and `SlotTable::hung`, driven through the installed health sink (a test sink
//! that records each report; no kernel). Exactly one report per quarantine, none for an image-owned
//! fault, none for a second fault or hang of an instance already quarantined.

use super::*;

/// Every report the test sink received: (kind word, configured name, state, cause).
type Report = (&'static str, String, HealthState, HealthCause);
static REPORTS: Mutex<Vec<Report>> = Mutex::new(Vec::new());

pub(super) fn test_sink(
    kind: &'static str,
    instance: &str,
    state: HealthState,
    cause: HealthCause,
) {
    REPORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((kind, instance.to_owned(), state, cause));
}

/// The reports for `instance` (names are unique per test: the sink is process-wide and other
/// tests of this crate quarantine their own instances).
pub(super) fn reports_for(instance: &str) -> Vec<(&'static str, HealthState, HealthCause)> {
    REPORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(_, name, _, _)| name == instance)
        .map(|(kind, _, state, cause)| (*kind, *state, *cause))
        .collect()
}

fn leased(table: &Arc<SlotTable>, name: &str) -> SlotLease {
    set_health_sink(test_sink);
    table.alloc(
        SlotRecord {
            kind: KindCode::Plane,
            name: Arc::from(name),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        },
        &[7u32; 64],
    )
}

#[test]
fn a_fault_of_a_live_instance_reports_once_and_a_second_fault_reports_nothing() {
    // PLUGIN-FAULT-POLICY v3: a fault that moves the instance at once is integrity evidence; a malformed answer
    // moves it only on the third in a row (instance::fault_class_tests).
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "c1-health-fault");
    table.fault(
        lease.slot(),
        false,
        busbar_plugin_abi::fail::FaultReason::BadToken,
    );
    assert!(
        !lease.is_live(),
        "an instance-owned integrity fault stops the instance"
    );
    assert_eq!(
        reports_for("c1-health-fault"),
        vec![("plane", HealthState::Stopped, HealthCause::Integrity)],
        "one report for the call that moved the instance to quarantined"
    );
    table.fault(
        lease.slot(),
        false,
        busbar_plugin_abi::fail::FaultReason::Panic,
    );
    assert_eq!(
        reports_for("c1-health-fault").len(),
        1,
        "a second fault of an instance already quarantined reports nothing"
    );
    let (_, epoch) = table.watch_view(lease.slot(), 3);
    table.hung(lease.slot(), epoch, 3, 9, &crate::watchdog::Holder::UNKNOWN);
    assert_eq!(
        reports_for("c1-health-fault").len(),
        1,
        "a hang of an instance already quarantined reports nothing"
    );
}

#[test]
fn an_image_owned_fault_reports_nothing() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "c1-health-image");
    table.fault(
        lease.slot(),
        true,
        busbar_plugin_abi::fail::FaultReason::Panic,
    );
    assert!(
        lease.is_live(),
        "an image-owned fault quarantines no instance"
    );
    assert!(
        reports_for("c1-health-image").is_empty(),
        "an image-owned fault is no health change of an instance"
    );
}

#[test]
fn a_hang_reports_once_and_a_second_hang_reports_nothing() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "c1-health-hung");
    let (_, epoch) = table.watch_view(lease.slot(), 3);
    let hung = |table: &SlotTable| {
        table.hung(lease.slot(), epoch, 3, 9, &crate::watchdog::Holder::UNKNOWN);
    };
    hung(&table);
    assert!(!lease.is_live(), "the watchdog's report quarantines");
    assert_eq!(
        reports_for("c1-health-hung"),
        vec![("plane", HealthState::Open, HealthCause::Hung)],
        "one report for the hang that moved the instance to quarantined"
    );
    hung(&table);
    table.fault(
        lease.slot(),
        false,
        busbar_plugin_abi::fail::FaultReason::Panic,
    );
    assert_eq!(
        reports_for("c1-health-hung").len(),
        1,
        "a second hang or a fault of an instance already quarantined reports nothing"
    );
}

/// Designer 2, point 4: the row's `state` and `cause` are closed word sets (N8 adds states without
/// changing the sink's shape).
#[test]
fn health_state_and_cause_are_closed_words() {
    assert_eq!(HealthState::Open.word(), "open");
    assert_eq!(HealthState::Probing.word(), "probing");
    assert_eq!(HealthState::Closed.word(), "closed");
    assert_eq!(HealthState::Stopped.word(), "stopped");
    assert_eq!(HealthState::Reopened.word(), "reopened");
    assert_eq!(HealthCause::Fault.word(), "fault");
    assert_eq!(HealthCause::Hung.word(), "hung");
    assert_eq!(HealthCause::Integrity.word(), "integrity");
    assert_eq!(HealthCause::Cooldown.word(), "cooldown");
    assert_eq!(HealthCause::Probe.word(), "probe");
    assert_eq!(HealthCause::Returned.word(), "returned");
    assert_eq!(HealthCause::Operator.word(), "operator");
}
