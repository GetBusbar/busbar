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
