// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

pub(crate) fn to_state(s: FsmState) -> BreakerState {
    match s {
        FsmState::Closed => BreakerState::Closed,
        FsmState::Open { until } => BreakerState::Open { until },
        FsmState::HalfOpen => BreakerState::HalfOpen,
    }
}

pub(crate) fn fsm_cfg(c: &BreakerCfg) -> busbar_kernel_breaker::cfg::BreakerCfg {
    use busbar_kernel_breaker::cfg as b;
    b::BreakerCfg {
        base_cooldown_secs: c.base_cooldown_secs,
        max_cooldown_secs: c.max_cooldown_secs,
        honor_retry_after: c.honor_retry_after,
        bench_below_trip_threshold: c.bench_below_trip_threshold,
        trip: b::TripConfig {
            mode: match c.trip.mode {
                TripMode::ErrorRate => b::TripMode::ErrorRate,
                TripMode::Consecutive => b::TripMode::Consecutive,
            },
            window_s: c.trip.window_s,
            threshold: c.trip.threshold,
            min_requests: c.trip.min_requests,
            consecutive_n: c.trip.consecutive_n,
        },
    }
}
