// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The breaker's published windows and sizes, at their boundaries.

use std::collections::BTreeSet;

use crate::cell::{BreakerCell, BreakerVerdict, FailureEffect};
use crate::cfg::{
    BreakerCfg, TripConfig, TripMode, DEFAULT_BASE_COOLDOWN_SECS, DEFAULT_WINDOW_SECS,
};
use crate::{
    BreakerUnit, DestinationId, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS, RECENT_ERROR_WINDOW_S,
};

/// A fixed "now" the tests are not about.
const T0: u64 = 1_700_000_000;

/// LIM-DEFAULT_BASE_COOLDOWN_SECS: the cooldown a fresh trip arms is 15 s, before its jitter of a tenth: every
/// trip arms 14 to 16 s, one of them exactly 15, and the cell's verdict flips from open to probe-winnable at
/// the very second its deadline names.
#[test]
fn default_base_cooldown_secs_fires_at_its_published_value() {
    assert_eq!(DEFAULT_BASE_COOLDOWN_SECS, 15);
    assert_eq!(BreakerCfg::default().base_cooldown_secs, 15);
    let cfg = BreakerCfg {
        trip: TripConfig {
            mode: TripMode::Consecutive,
            consecutive_n: 1,
            ..TripConfig::default()
        },
        ..BreakerCfg::default()
    };
    let mut armed = BTreeSet::new();
    for step in 0..300u64 {
        let now = T0 + step * 7_919;
        let cell = BreakerCell::escalating_on_reopen();
        let effect = cell.record_failure(now, &cfg, None, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS);
        assert!(effect == FailureEffect::Tripped, "step {step}");
        let until = cell.cooldown_until();
        armed.insert(until - now);
        assert!(
            matches!(cell.verdict(until - 1), BreakerVerdict::Open { until: u } if u == until),
            "one second before the deadline the cell is still open"
        );
        assert!(
            cell.verdict(until) == BreakerVerdict::ProbeWinnable,
            "at the deadline a probe is winnable"
        );
    }
    assert!(
        armed.iter().all(|secs| (14..=16).contains(secs)),
        "{armed:?}"
    );
    assert!(armed.contains(&15), "{armed:?}");
}

/// LIM-DEFAULT_WINDOW_SECS: the error-rate window is 30 s and includes an outcome exactly 30 s old: five
/// failures at one second trip the cell at +30 s and not at +31 s.
#[test]
fn default_window_secs_fires_at_its_published_value() {
    assert_eq!(DEFAULT_WINDOW_SECS, 30);
    assert_eq!(TripConfig::default().window_s, 30);
    let cfg = BreakerCfg::default();
    let fifth_at = |later: u64| {
        let cell = BreakerCell::new();
        for _ in 0..4 {
            cell.record_failure(T0, &cfg, None, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS);
        }
        assert_eq!(
            cell.outcomes_in_window(T0 + later, DEFAULT_WINDOW_SECS),
            if later <= 30 { (4, 4) } else { (0, 0) }
        );
        cell.record_failure(T0 + later, &cfg, None, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS)
    };
    assert!(
        fifth_at(30) == FailureEffect::Tripped,
        "four failures 30 s old still count"
    );
    assert!(
        fifth_at(31) == FailureEffect::Benched,
        "four failures 31 s old no longer count"
    );
}

/// LIM-RECENT_ERROR_WINDOW_S: the ordering hooks read a cell's outcomes over 30 s, including an outcome exactly
/// 30 s old.
#[test]
fn recent_error_window_s_holds_at_its_boundary() {
    assert_eq!(RECENT_ERROR_WINDOW_S, 30);
    let unit = BreakerUnit::new();
    let destination = DestinationId::new(1);
    let cell = unit.cell("m", destination);
    let cfg = BreakerCfg::default();
    for _ in 0..3 {
        cell.record_failure(T0, &cfg, None, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS);
    }
    assert_eq!(
        unit.reading("m", destination, T0 + 30, false, true).1,
        Some((3, 3))
    );
    assert_eq!(
        unit.reading("m", destination, T0 + 31, false, true).1,
        Some((0, 0))
    );
}

/// LIM-OUTCOME_WINDOW_BUCKET_CAPACITY: a cell keeps the outcomes of its most recent 1,024 occupied seconds:
/// 1,024 distinct seconds are all kept, a 1,025th evicts the oldest.
#[test]
fn outcome_window_bucket_capacity_holds_at_its_boundary() {
    let cfg = BreakerCfg::default();
    let cell = BreakerCell::new();
    for second in 0..1024u64 {
        cell.record_failure(
            T0 + second,
            &cfg,
            None,
            DEFAULT_MAX_HONORED_RETRY_AFTER_SECS,
        );
    }
    assert_eq!(cell.outcomes_in_window(T0 + 1023, u64::MAX), (1024, 1024));
    cell.record_failure(T0 + 1024, &cfg, None, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS);
    assert_eq!(
        cell.outcomes_in_window(T0 + 1024, u64::MAX),
        (1024, 1024),
        "1,025 distinct seconds retain 1,024"
    );
    cell.record_failure(T0 + 1025, &cfg, None, DEFAULT_MAX_HONORED_RETRY_AFTER_SECS);
    assert_eq!(cell.outcomes_in_window(T0 + 1025, u64::MAX), (1024, 1024));
}
