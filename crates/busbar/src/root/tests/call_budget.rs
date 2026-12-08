// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DEFAULT_CALL_BUDGET: a native call whose instance states no `timeout_ms` gets one second.

use crate::root::min3_boot::{call_timeout, DEFAULT_CALL_BUDGET};
use std::time::Duration;

#[test]
fn default_call_budget_is_one_second_and_a_stated_timeout_only_lowers_it() {
    assert_eq!(DEFAULT_CALL_BUDGET, Duration::from_secs(1));
    assert_eq!(call_timeout(DEFAULT_CALL_BUDGET, 0), Duration::from_secs(1));
    assert_eq!(
        call_timeout(DEFAULT_CALL_BUDGET, 999),
        Duration::from_millis(999)
    );
    assert_eq!(
        call_timeout(DEFAULT_CALL_BUDGET, 1000),
        Duration::from_secs(1)
    );
    assert_eq!(
        call_timeout(DEFAULT_CALL_BUDGET, 1001),
        Duration::from_secs(1),
        "a stated timeout never raises the budget"
    );
}
