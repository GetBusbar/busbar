// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C1-AUDIT-ACTIONS (designer 2, point 2): the two security-relevant writers of `plugin.health`,
//! `SlotTable::fault` and `SlotTable::hung`, driven through the installed health sink (a test sink
//! that records each report; no kernel). Exactly one report per quarantine, none for an image-owned
//! fault, none for a second fault or hang of an instance already quarantined.

use super::*;

/// Every report the test sink received: (kind word, configured name, cause).
static REPORTS: Mutex<Vec<(&'static str, String, &'static str)>> = Mutex::new(Vec::new());

fn test_sink(kind: &'static str, instance: &str, cause: &'static str) {
    REPORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((kind, instance.to_owned(), cause));
}

/// The reports for `instance` (names are unique per test: the sink is process-wide and other
/// tests of this crate quarantine their own instances).
fn reports_for(instance: &str) -> Vec<(&'static str, &'static str)> {
    REPORTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(_, name, _)| name == instance)
        .map(|(kind, _, cause)| (*kind, *cause))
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
        busbar_plugin_abi::fail::FaultReason::Panic,
    );
    assert!(!lease.is_live(), "an instance-owned fault quarantines");
    assert_eq!(
        reports_for("c1-health-fault"),
        vec![("plane", "fault")],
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
        vec![("plane", "hung")],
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
