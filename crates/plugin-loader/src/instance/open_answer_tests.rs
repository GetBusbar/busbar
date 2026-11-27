// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N7: what a caller is told while an instance is open. Every kind's port answers its
//! open instance `CallError::Quarantined` before any plugin entry (each kind's own answer is built on that), and
//! the auth door states the open provider's remaining cooldown as its 503's `Retry-After`, read here.

use busbar_plugin_sdk::fail::FaultReason;

use super::breaker_tests::record;
use super::*;

#[test]
fn an_open_auth_instance_states_its_remaining_cooldown() {
    let table = Arc::new(SlotTable::new());
    set_health_sink(super::health_sink_tests::test_sink);
    let lease = table.alloc(record(KindCode::Auth, "n7-auth"), &[50_000; 64]);
    let other = table.alloc(record(KindCode::Hook, "n7-hook"), &[50_000; 64]);
    let now = unix_now();
    assert_eq!(table.open_cooldown(KindCode::Auth, now), None, "none open");
    for _ in 0..3 {
        table.fault(lease.slot(), false, FaultReason::MissingFail);
        table.fault(other.slot(), false, FaultReason::MissingFail);
    }
    let left = table
        .open_cooldown(KindCode::Auth, now)
        .expect("an open auth instance states its cooldown");
    assert!(
        (1..=3).contains(&left),
        "an auth instance's base cooldown is 2 s (within its jitter): {left} s"
    );
    assert_eq!(
        table.open_cooldown(KindCode::Auth, now + 3_600),
        Some(0),
        "the cooldown passed: a probe may enter now"
    );
    table.fault(lease.slot(), false, FaultReason::BadToken);
    assert_eq!(
        table.open_cooldown(KindCode::Auth, now),
        None,
        "a stopped instance has no cooldown: it does not recover by itself"
    );
}

/// Designer 2A point 7: the remaining cooldown a refusal states is one atomic load, no lock: a flood of refusals
/// while an instance is open never contends with the watchdog or the fault path for the slot table's mutex.
#[test]
fn the_open_cooldown_is_read_without_the_tables_lock() {
    let table = Arc::new(SlotTable::new());
    set_health_sink(super::health_sink_tests::test_sink);
    let lease = table.alloc(record(KindCode::Plane, "n7-plane"), &[50_000; 64]);
    for _ in 0..3 {
        table.fault(lease.slot(), false, FaultReason::MissingFail);
    }
    let held = table.hold_transitions();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = {
        let table = Arc::clone(&table);
        std::thread::spawn(move || {
            let _ = tx.send(table.open_cooldown(KindCode::Plane, unix_now()));
        })
    };
    let read = rx.recv_timeout(std::time::Duration::from_secs(10));
    drop(held);
    reader.join().expect("the reader returns");
    assert!(
        matches!(read, Ok(Some(left)) if left <= 30),
        "the open plane's cooldown is read while every transition lock is held: {read:?}"
    );
    table.fault(lease.slot(), false, FaultReason::BadToken);
    assert_eq!(
        table.open_cooldown(KindCode::Plane, unix_now()),
        None,
        "the reading follows every transition: a stopped instance has no cooldown"
    );
}

/// Designer 2A-sec-B K2: a STOPPED instance does not recover by itself, so a door that refuses because of it states
/// no wait. What the door reads: whether an instance of the kind is stopped, one atomic load, no lock; it follows
/// every transition and the lease's release.
#[test]
fn a_stopped_instance_is_read_without_the_tables_lock_until_its_lease_ends() {
    let table = Arc::new(SlotTable::new());
    set_health_sink(super::health_sink_tests::test_sink);
    let lease = table.alloc(record(KindCode::Auth, "k2-stopped"), &[50_000; 64]);
    assert!(!table.kind_stopped(KindCode::Auth), "none stopped");
    table.fault(lease.slot(), false, FaultReason::BadToken);
    let held = table.hold_transitions();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = {
        let table = Arc::clone(&table);
        std::thread::spawn(move || {
            let _ = tx.send(table.kind_stopped(KindCode::Auth));
        })
    };
    let read = rx.recv_timeout(std::time::Duration::from_secs(10));
    drop(held);
    reader.join().expect("the reader returns");
    assert_eq!(
        read,
        Ok(true),
        "the stopped auth instance is read while every transition lock is held"
    );
    assert!(
        !table.kind_stopped(KindCode::Hook),
        "another kind is not stopped"
    );
    drop(lease);
    assert!(
        !table.kind_stopped(KindCode::Auth),
        "the stopped lease ended: none stopped"
    );
}

/// Designer 2A-sec-B K3: the operator view (`/stats`, a scrape) reads every instance's breaker without the slot
/// table's mutex, so an unauthenticated stats read never contends with the watchdog or the fault path.
#[test]
fn the_breaker_views_are_read_without_the_tables_lock() {
    let table = Arc::new(SlotTable::new());
    set_health_sink(super::health_sink_tests::test_sink);
    let lease = table.alloc(record(KindCode::Hook, "k3-views"), &[50_000; 64]);
    for _ in 0..3 {
        table.fault(lease.slot(), false, FaultReason::MissingFail);
    }
    let held = table.hold_transitions();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = {
        let table = Arc::clone(&table);
        std::thread::spawn(move || {
            let _ = tx.send(
                table
                    .breakers()
                    .into_iter()
                    .map(|view| (view.instance.to_string(), view.state))
                    .collect::<Vec<_>>(),
            );
        })
    };
    let read = rx.recv_timeout(std::time::Duration::from_secs(2));
    drop(held);
    reader.join().expect("the reader returns");
    assert_eq!(
        read,
        Ok(vec![("k3-views".to_string(), "open")]),
        "the views are read while every transition lock is held"
    );
}
