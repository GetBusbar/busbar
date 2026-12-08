// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AUTH_ADMISSION_WAIT: a data-path session or token-exchange admission is given 5 s.

use super::*;
use std::time::Duration;

#[test]
fn auth_admission_wait_is_five_seconds_past_the_monotonic_reading() {
    assert_eq!(AUTH_ADMISSION_WAIT, Duration::from_secs(5));
    for mono_ns in [1u64, 1_000_000_000, 123_456_789_012] {
        let cx = data_call_context(mono_ns);
        let read_at = busbar_contract::mono_instant::instant_at(mono_ns);
        assert_eq!(cx.mono_ns, mono_ns);
        assert_eq!(cx.request_id, 0);
        assert_eq!(
            cx.deadline.duration_since(read_at),
            Duration::from_secs(5),
            "the deadline is exactly 5 s past the reading"
        );
        assert!(
            cx.deadline > read_at + Duration::from_millis(4_999),
            "not earlier than 4.999 s"
        );
        assert!(
            cx.deadline <= read_at + Duration::from_secs(5),
            "not later than 5 s"
        );
    }
}
