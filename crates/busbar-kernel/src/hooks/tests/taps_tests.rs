// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// At most 1024 tap notifications are in flight: the 1024th slot is granted, the 1025th is refused (and
/// counted dropped); releasing one slot grants one again.
#[test]
fn max_inflight_tap_notifications_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_INFLIGHT_TAP_NOTIFICATIONS, 1024);
    let mut held = Vec::new();
    for n in 1..=1024 {
        held.push(tap_slot().unwrap_or_else(|| panic!("slot {n} of 1024 is granted")));
    }
    assert!(tap_slot().is_none(), "the 1025th slot is refused");
    held.pop();
    let again = tap_slot();
    assert!(again.is_some(), "a released slot is granted again");
    assert!(tap_slot().is_none(), "and the bound still holds");
}

// ---- PD-LIM2TA: MAX_INFLIGHT_TAP_NOTIFICATIONS at and over its boundary (real constant) ----

/// Every slot of the process-wide bound, taken.
fn lim_take_all() -> Vec<tokio::sync::OwnedSemaphorePermit> {
    (1..=MAX_INFLIGHT_TAP_NOTIFICATIONS)
        .map(|n| {
            tap_slot().unwrap_or_else(|| {
                panic!("slot {n} of {MAX_INFLIGHT_TAP_NOTIFICATIONS} is granted")
            })
        })
        .collect()
}

#[test]
fn lim_max_inflight_tap_notifications_at_limit_accepted() {
    let held = lim_take_all();
    assert_eq!(
        held.len(),
        MAX_INFLIGHT_TAP_NOTIFICATIONS,
        "every one of MAX_INFLIGHT_TAP_NOTIFICATIONS slots is granted"
    );
}

#[test]
fn lim_max_inflight_tap_notifications_over_limit_refused() {
    let _held = lim_take_all();
    assert!(
        tap_slot().is_none(),
        "the slot past MAX_INFLIGHT_TAP_NOTIFICATIONS is refused"
    );
}
