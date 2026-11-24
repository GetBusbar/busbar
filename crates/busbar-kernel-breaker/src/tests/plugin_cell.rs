// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY N3: one [`BreakerCell`] per plugin instance, standing alone. Nothing here
//! builds a `BreakerUnit`: the cell, its configuration and its four verbs (`record_failure`,
//! `acquire`, `record_success`, `state`) are the whole breaker a plugin instance gets.

use busbar_contract::plugin::Kind;

use crate::cell::{BreakerCell, BreakerState, DeniedBy, FailureEffect, ProbeAdmit};
use crate::cfg::{
    plugin_base_cooldown_secs, plugin_cell_cfg, BreakerCfg, TripMode, PLUGIN_BASE_COOLDOWN_SECS,
    PLUGIN_CONSECUTIVE_N, PLUGIN_FAST_BASE_COOLDOWN_SECS, PLUGIN_MAX_COOLDOWN_SECS,
};
use crate::DEFAULT_MAX_HONORED_RETRY_AFTER_SECS as WAIT_CAP;

const T0: u64 = 1_700_000_000;

const KINDS: [Kind; 7] = [
    Kind::Auth,
    Kind::Store,
    Kind::Secret,
    Kind::Hook,
    Kind::Export,
    Kind::Plane,
    Kind::Transport,
];

fn open_until(cell: &BreakerCell) -> u64 {
    match cell.state() {
        BreakerState::Open { until } => until,
        other => panic!("the cell is not open: {other:?}"),
    }
}

/// Fault a closed cell `consecutive_n` times at `now`. Every fault before the last changes
/// nothing a caller sees (no bench below the trip count); the last trips it, and the cooldown
/// refuses a caller until it passes. Returns the cooldown deadline.
fn trip(cell: &BreakerCell, cfg: &BreakerCfg, now: u64) -> u64 {
    for fault in 1..cfg.trip.consecutive_n {
        assert_eq!(
            cell.record_failure(now, cfg, None, WAIT_CAP),
            FailureEffect::Nothing,
            "fault {fault} of {} must not open the cell",
            cfg.trip.consecutive_n
        );
        assert_eq!(cell.acquire(now), ProbeAdmit::ReadyNoProbe);
    }
    assert_eq!(
        cell.record_failure(now, cfg, None, WAIT_CAP),
        FailureEffect::Tripped
    );
    let until = open_until(cell);
    assert!(until > now, "a trip arms a cooldown");
    assert_eq!(
        cell.acquire(until - 1),
        ProbeAdmit::Denied(DeniedBy::Cooling { until })
    );
    until
}

#[test]
fn a_cell_trips_and_recovers_standalone() {
    let cfg = plugin_cell_cfg(Kind::Auth);
    let cell = BreakerCell::new();

    // N transient faults open it; the cooldown refuses every caller until it passes.
    let until = trip(&cell, &cfg, T0);

    // Once the cooldown has passed, exactly one caller wins the half-open probe.
    assert!(matches!(cell.acquire(until), ProbeAdmit::ProbeWon(_)));
    assert_eq!(cell.state(), BreakerState::HalfOpen);
    assert_eq!(
        cell.acquire(until),
        ProbeAdmit::Denied(DeniedBy::ProbeInFlight)
    );

    // The probe succeeds: the cell closes and admits again, its streak reset.
    assert!(
        cell.record_success(until),
        "a probe's success closes the cell"
    );
    assert_eq!(cell.state(), BreakerState::Closed);
    assert_eq!(cell.streak(), 0);
    assert_eq!(cell.acquire(until), ProbeAdmit::ReadyNoProbe);

    // Trip it again; this time the probe fails, and the cell reopens with a longer cooldown.
    let t1 = until;
    let until = trip(&cell, &cfg, t1);
    let tripped_for = until - t1;
    assert!(matches!(cell.acquire(until), ProbeAdmit::ProbeWon(_)));
    assert_eq!(
        cell.record_failure(until, &cfg, None, WAIT_CAP),
        FailureEffect::Reopened
    );
    let reopened = open_until(&cell);
    assert!(
        reopened - until > tripped_for,
        "a failed probe reopens with a longer cooldown: {} s after a {tripped_for} s one",
        reopened - until
    );
    assert_eq!(
        cell.acquire(reopened - 1),
        ProbeAdmit::Denied(DeniedBy::Cooling { until: reopened })
    );
    assert_eq!(
        cell.err_count(),
        u64::from(2 * PLUGIN_CONSECUTIVE_N + 1),
        "every fault is counted"
    );
}

#[test]
fn every_kind_has_a_plugin_breaker_default() {
    let upstream = BreakerCfg::default();
    assert_eq!(PLUGIN_BASE_COOLDOWN_SECS, upstream.base_cooldown_secs);
    assert_eq!(PLUGIN_MAX_COOLDOWN_SECS, upstream.max_cooldown_secs);
    assert_eq!(PLUGIN_CONSECUTIVE_N, upstream.trip.consecutive_n);
    for kind in KINDS {
        let cfg = plugin_cell_cfg(kind);
        let base = match kind {
            Kind::Auth | Kind::Store => PLUGIN_FAST_BASE_COOLDOWN_SECS,
            _ => PLUGIN_BASE_COOLDOWN_SECS,
        };
        assert_eq!(plugin_base_cooldown_secs(kind), base, "{kind}");
        assert_eq!(cfg.base_cooldown_secs, base, "{kind}");
        assert_eq!(cfg.max_cooldown_secs, PLUGIN_MAX_COOLDOWN_SECS, "{kind}");
        assert_eq!(cfg.trip.mode, TripMode::Consecutive, "{kind}");
        assert_eq!(cfg.trip.consecutive_n, PLUGIN_CONSECUTIVE_N, "{kind}");
        assert!(cfg.honor_retry_after, "{kind}");
        assert!(!cfg.bench_below_trip_threshold, "{kind}");
    }
}
