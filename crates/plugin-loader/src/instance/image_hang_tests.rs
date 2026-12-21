// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests that hung image-owned describe/check/open leases stay open until adopted and ignore reopen/tend.

use busbar_plugin_sdk::host_side::watch::ENTRY_OPEN;

use super::breaker_tests::{far_lease, record, Entered};
use super::*;

#[test]
fn a_hung_image_owned_open_is_not_closed_by_the_watchdog_when_it_returns() {
    let table = Arc::new(SlotTable::new());
    let lease = table.alloc(record(KindCode::Hook, "image-open-hang"), &[100_000; 64]);
    lease.own_by_image();
    let (_, epoch) = table.watch_view(lease.slot(), ENTRY_OPEN);
    table.hung(
        lease.slot(),
        epoch,
        ENTRY_OPEN,
        200,
        &crate::watchdog::Holder::UNKNOWN,
    );
    assert!(!lease.is_live(), "the hang opens the slot");
    table.tend(unix_now());
    table.tend(unix_now() + 3_600);
    assert!(
        !lease.is_live(),
        "a returning call never closes an image-owned slot: the registry's check refuses the hung open"
    );
    assert!(
        !lease.adopt(),
        "the instance is never built over a hung open: adopting it answers not live"
    );
}

#[test]
fn an_adopted_lease_is_the_instances_and_its_returning_call_closes_it() {
    let table = Arc::new(SlotTable::new());
    let (lease, _held) = far_lease(&table, KindCode::Auth, "image-open-adopted");
    lease.own_by_image();
    assert!(
        lease.adopt(),
        "a healthy open hands a live lease to its instance"
    );
    let epoch = lease.epoch();
    {
        let _call = Entered::at(lease.slot(), crate::call::kinds::auth::VERIFY);
        for _ in 0..22 {
            crate::watchdog::scan_once(&table);
        }
        assert!(!lease.is_live(), "the instance's hung call opens it");
    }
    crate::watchdog::scan_once(&table);
    assert!(
        lease.cell().is_live(epoch),
        "the instance's stuck call returning closes it at once, as for any instance"
    );
}

#[test]
fn an_image_owned_hang_writes_no_health_row_and_counts_no_trip() {
    set_health_sink(super::health_sink_tests::test_sink);
    let table = Arc::new(SlotTable::new());
    let lease = table.alloc(record(KindCode::Hook, "m7-image-hang"), &[100_000; 64]);
    lease.own_by_image();
    let (_, epoch) = table.watch_view(lease.slot(), ENTRY_OPEN);
    table.hung(
        lease.slot(),
        epoch,
        ENTRY_OPEN,
        200,
        &crate::watchdog::Holder::UNKNOWN,
    );
    assert!(!lease.is_live(), "the hang still refuses the open");
    assert_eq!(
        super::health_sink_tests::reports_for("m7-image-hang"),
        Vec::new(),
        "no plugin.health row for a slot no instance holds"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!(
        view.trips, 0,
        "no trip counted for something that is not an instance"
    );
}

#[test]
fn a_reopen_never_moves_an_image_owned_slot() {
    set_health_sink(super::health_sink_tests::test_sink);
    let table = Arc::new(SlotTable::new());
    let lease = table.alloc(record(KindCode::Hook, "s2-image-reopen"), &[100_000; 64]);
    lease.own_by_image();
    let (_, epoch) = table.watch_view(lease.slot(), ENTRY_OPEN);
    table.hung(
        lease.slot(),
        epoch,
        ENTRY_OPEN,
        200,
        &crate::watchdog::Holder::UNKNOWN,
    );
    assert!(!lease.is_live(), "the hang refuses the open");
    assert_eq!(
        table.reopen(KindCode::Hook, "s2-image-reopen"),
        Reopen::Unknown,
        "no instance holds an image-owned slot: the verb finds none"
    );
    assert!(
        !lease.is_live(),
        "the reopen left the image-owned slot as it was"
    );
    assert!(
        !lease.adopt(),
        "the hung open is still refused at the hand-over"
    );
    assert_eq!(
        super::health_sink_tests::reports_for("s2-image-reopen"),
        Vec::new(),
        "no row for a slot no instance holds"
    );
}
