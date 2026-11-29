// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3, the image-owned edge. A describe, check or open entry runs on a slot the IMAGE owns:
//! there is no instance yet, so the registry's check of the lease when the entry returns is the one decision
//! about a hang (`describe.ceiling`, `OpenError::Call(Quarantined)`). The watchdog's close-on-return rule is an
//! instance's: it must never close an image-owned slot, or a hung open would be admitted or refused by the
//! timing of a watchdog tick. Once the open hands the lease to its instance (`SlotLease::adopt`), a hang is the
//! instance's again and its returning call closes it as before.

use busbar_plugin_sdk::host_side::watch::ENTRY_OPEN;

use super::breaker_tests::{far_lease, record, Entered};
use super::*;

#[test]
fn a_hung_image_owned_open_is_not_closed_by_the_watchdog_when_it_returns() {
    let table = Arc::new(SlotTable::new());
    // The open's lease, as `Registry::reserve` takes it: the image owns it until the instance is built.
    let lease = table.alloc(record(KindCode::Hook, "image-open-hang"), &[100_000; 64]);
    lease.own_by_image();
    let (_, epoch) = table.watch_view(lease.slot(), ENTRY_OPEN);
    // The open entry passed its limit; the report names no stuck word, so its call has already returned.
    table.hung(
        lease.slot(),
        epoch,
        ENTRY_OPEN,
        200,
        &crate::watchdog::Holder::UNKNOWN,
    );
    assert!(!lease.is_live(), "the hang opens the slot");
    // The watchdog's next ticks, before the registry checks the lease.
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

/// Designer 2A-sec-B M7: a hang on a slot the image still owns is not an instance's: it writes no `plugin.health`
/// row and counts no trip (the registry's check refuses the open; no row before adopt).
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

/// Designer 2A-sec-A S2: the operator's reopen never moves a slot the image still owns. During a reload whose new
/// lease's open hung, that slot sits OPEN with no instance (M7: no row, no breaker move); a reopen naming the
/// instance must not move it back to LIVE, or the registry's adopt would admit the open that hung. No instance
/// exists, so the verb finds none.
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
