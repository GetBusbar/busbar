// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The pick order, and where a member is excluded from it.

use crate::select::RequestCtx;

#[test]
fn a_deadline_far_in_the_future_does_not_overflow() {
    let ctx = RequestCtx::new(u64::MAX, u64::MAX - 1, u128::MAX - 1);
    assert!(ctx.expired(u64::MAX));
    assert_eq!(ctx.remaining_secs(u64::MAX), 0);
}

#[test]
fn a_walk_budget_uses_elapsed_time_and_saturates_on_nanosecond_overflow() {
    use busbar_contract::clock::{Deadline, Reading};

    let start = Reading {
        wall_ns: 100_900_000_000,
        mono_ns: 500_987_654,
    };
    let ctx = RequestCtx::from_reading(1, start);
    assert!(!ctx.elapsed(Reading {
        wall_ns: 101_100_000_000,
        mono_ns: 1_500_987_653
    }));
    assert!(ctx.elapsed(Reading {
        wall_ns: 100_000_000_000,
        mono_ns: 1_500_987_654
    }));
    assert_eq!(RequestCtx::new(u64::MAX, 0, 0).deadline(), Deadline::NEVER);
    assert_eq!(
        RequestCtx::new(0, 0, 1u128 << 64).deadline(),
        Deadline::NEVER
    );
}
