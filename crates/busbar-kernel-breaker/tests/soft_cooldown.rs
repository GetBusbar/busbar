// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_kernel_breaker::cell::{BreakerCell, BreakerState, BreakerVerdict, FailureEffect};
use busbar_kernel_breaker::cfg::{BreakerCfg, TripConfig, TripMode};

#[test]
fn below_threshold_soft_cooldown_reports_cooling_instead_of_open() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg {
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        honor_retry_after: true,
        trip: TripConfig {
            mode: TripMode::Consecutive,
            consecutive_n: 3,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: true,
    };

    let effect = cell.record_failure(1_000, &cfg, None, 86_400);
    assert_eq!(effect, FailureEffect::Benched);
    assert!(
        matches!(cell.verdict(1_000), BreakerVerdict::Cooling { until } if until > 1_000),
        "expected Cooling verdict during soft cooldown, got {:?}",
        cell.verdict(1_000)
    );

    let _ = cell.record_failure(1_000, &cfg, None, 86_400);
    let effect3 = cell.record_failure(1_000, &cfg, None, 86_400);
    assert_eq!(effect3, FailureEffect::Tripped);
    assert!(
        matches!(cell.verdict(1_000), BreakerVerdict::Open { until } if until > 1_000),
        "expected Open verdict after trip, got {:?}",
        cell.verdict(1_000)
    );
}

#[test]
fn state_reports_cooling_until_soft_cooldown_expires_and_open_after_trip() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg {
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        honor_retry_after: true,
        trip: TripConfig {
            mode: TripMode::Consecutive,
            consecutive_n: 3,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: true,
    };

    let _ = cell.record_failure(1_000, &cfg, None, 86_400);
    let cooling_until = match cell.state(1_000) {
        BreakerState::Cooling { until } if until > 1_000 => until,
        other => panic!("expected Cooling state during soft cooldown, got {other:?}"),
    };
    assert_eq!(
        cell.state(cooling_until),
        BreakerState::Closed,
        "expired soft cooldown must report Closed"
    );

    let _ = cell.record_failure(1_000, &cfg, None, 86_400);
    let _ = cell.record_failure(1_000, &cfg, None, 86_400);
    assert!(
        matches!(cell.state(1_000), BreakerState::Open { until } if until > 1_000),
        "expected Open state after trip, got {:?}",
        cell.state(1_000)
    );
}

#[test]
fn bench_below_trip_threshold_false_suppresses_soft_cooldown() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg {
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        honor_retry_after: true,
        trip: TripConfig {
            mode: TripMode::Consecutive,
            consecutive_n: 3,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: false,
    };

    for _ in 0..2 {
        assert_eq!(
            cell.record_failure(1_000, &cfg, None, 86_400),
            FailureEffect::Nothing
        );
        assert_eq!(cell.verdict(1_000), BreakerVerdict::Ready);
        assert_eq!(cell.state(1_000), BreakerState::Closed);
    }

    assert_eq!(
        cell.record_failure(1_000, &cfg, None, 86_400),
        FailureEffect::Tripped
    );
    assert!(matches!(cell.verdict(1_000), BreakerVerdict::Open { .. }));
    assert!(matches!(cell.state(1_000), BreakerState::Open { .. }));
}
