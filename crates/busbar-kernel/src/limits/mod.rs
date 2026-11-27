// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub(crate) mod admission;
pub mod input_body;
pub mod output;
pub mod process_admission;

use crate::config::{LimitsResolved, DEFAULT_KEY_GAUGE_LIMIT, DEFAULT_POLICY_TIMEOUT_MS};

#[cfg(test)]
use crate::config::DEFAULT_REQUEST_BODY_MAX_BYTES;

fn get() -> Option<LimitsResolved> {
    busbar_kernel::config::limits::installed()
}

pub(crate) fn key_gauge_limit() -> usize {
    get()
        .map(|l| l.key_gauge_limit)
        .unwrap_or(DEFAULT_KEY_GAUGE_LIMIT)
}

/// `advanced.usage_flush_interval_ms` as live, in whole milliseconds: the flush cadence of usage
/// counters and of the cores' audit records, and so the most a crash can lose of either. It is the
/// ONE flush interval (`config::limits::flush_interval`, decided at config apply and mirrored at
/// publish) read as a number: the core flusher, the money flusher, the money latch and audit's
/// stall limit all read that one value, and none clamps it again.
pub fn usage_flush_interval_ms() -> u64 {
    u64::try_from(crate::config::limits::flush_interval().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn default_policy_timeout_ms() -> u64 {
    get()
        .map(|l| l.default_policy_timeout_ms)
        .unwrap_or(DEFAULT_POLICY_TIMEOUT_MS)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/limits_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/output_tests.rs"]
mod output_tests;
