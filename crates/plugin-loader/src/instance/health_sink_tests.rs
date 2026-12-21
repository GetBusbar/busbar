// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `SlotTable::fault` and `SlotTable::hung` reporting through the health sink.

use super::*;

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
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "c1-health-fault");
    table.fault(
        lease.slot(),
        false,
        busbar_plugin_sdk::fail::FaultReason::BadToken,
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
        busbar_plugin_sdk::fail::FaultReason::Panic,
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
        busbar_plugin_sdk::fail::FaultReason::Panic,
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
        busbar_plugin_sdk::fail::FaultReason::Panic,
    );
    assert_eq!(
        reports_for("c1-health-hung").len(),
        1,
        "a second hang or a fault of an instance already quarantined reports nothing"
    );
}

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
