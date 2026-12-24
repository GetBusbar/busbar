// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

//! # The breaker cell
//!
//! One standalone [`cell::BreakerCell`] and its configuration ([`cfg`]). Its one user is `plugin-loader`,
//! which keeps a cell per plugin instance. The engine's upstream lanes are guarded by `LaneStats` in
//! `busbar-engine`, not by this crate.

pub mod cell;
#[cfg(test)]
mod cell_tests;
pub mod cfg;

use std::sync::atomic::{AtomicU64, Ordering};

/// The default absolute ceiling on an honored upstream requested wait (1.5.5's
/// `DEFAULT_MAX_HONORED_RETRY_AFTER_SECS`).
pub const DEFAULT_MAX_HONORED_RETRY_AFTER_SECS: u64 = 86_400;

/// Lifetime counters saturate at their largest representable value. Keep increments atomic
/// so concurrent reports do not lose counts before reaching that limit.
fn increment_lifetime_count(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
}
