// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The behaviour of one standalone [`BreakerCell`] as its one user (a plugin instance) configures it: it trips on
//! faults in a row, admits one recovery probe, and doubles its cooldown for each probe that fails.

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

fn open_until(cell: &BreakerCell, now: u64) -> u64 {
    match cell.state(now) {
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
    let until = open_until(cell, now);
    assert!(until > now, "a trip arms a cooldown");
    assert_eq!(
        cell.acquire(until - 1),
        ProbeAdmit::Denied(DeniedBy::Cooling { until })
    );
    until
}

#[test]
fn a_cell_trips_and_recovers_standalone() {
    // A 15 s base: a doubled cooldown is longer than the first whatever the jitter draws.
    let cfg = plugin_cell_cfg(Kind::Hook);
    let cell = BreakerCell::escalating_on_reopen();

    // N transient faults open it; the cooldown refuses every caller until it passes.
    let until = trip(&cell, &cfg, T0);

    // Once the cooldown has passed, exactly one caller wins the half-open probe.
    assert!(matches!(cell.acquire(until), ProbeAdmit::ProbeWon(_)));
    assert_eq!(cell.state(until), BreakerState::HalfOpen);
    assert_eq!(
        cell.acquire(until),
        ProbeAdmit::Denied(DeniedBy::ProbeInFlight)
    );

    // The probe succeeds: the cell closes and admits again, its streak reset.
    assert!(
        cell.record_success(until),
        "a probe's success closes the cell"
    );
    assert_eq!(cell.state(until), BreakerState::Closed);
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
    let reopened = open_until(&cell, until);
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

/// `actual` is the `nominal` cooldown within the jitter the cell adds: a tenth of it (at least a
/// second) either way, never above the ceiling.
fn assert_cooldown(actual: u64, nominal: u64, cfg: &BreakerCfg, what: &str) {
    let jitter = (nominal / 10).max(1);
    let low = nominal.saturating_sub(jitter);
    let high = nominal.saturating_add(jitter).min(cfg.max_cooldown_secs);
    assert!(
        (low..=high).contains(&actual),
        "{what}: a {actual} s cooldown, expected {nominal} s (± {jitter} s)"
    );
}

/// Escalation counts failed PROBES, not the faults that caused the trip. The
/// trip arms the base; each failed probe in a row doubles the cooldown up to the ceiling; a probe
/// that succeeds closes the cell, and its next trip arms the base again.
#[test]
fn the_first_cooldown_is_the_base_and_each_failed_probe_doubles_it() {
    for kind in [Kind::Auth, Kind::Hook] {
        let cfg = plugin_cell_cfg(kind);
        let cell = BreakerCell::escalating_on_reopen();
        let mut now = T0;
        let mut until = trip(&cell, &cfg, now);
        assert_cooldown(
            until - now,
            cfg.base_cooldown_secs,
            &cfg,
            &format!("{kind}: the trip"),
        );

        let mut nominal = cfg.base_cooldown_secs;
        for probe in 1..=8 {
            now = until;
            assert!(
                matches!(cell.acquire(now), ProbeAdmit::ProbeWon(_)),
                "{kind}: probe {probe} is admitted once the cooldown passes"
            );
            assert_eq!(
                cell.record_failure(now, &cfg, None, WAIT_CAP),
                FailureEffect::Reopened,
                "{kind}: probe {probe} fails"
            );
            until = open_until(&cell, now);
            nominal = nominal.saturating_mul(2).min(cfg.max_cooldown_secs);
            assert_cooldown(
                until - now,
                nominal,
                &cfg,
                &format!("{kind}: failed probe {probe}"),
            );
        }
        assert_eq!(
            nominal, cfg.max_cooldown_secs,
            "{kind}: the ladder reached the ceiling"
        );

        now = until;
        assert!(matches!(cell.acquire(now), ProbeAdmit::ProbeWon(_)));
        assert!(
            cell.record_success(now),
            "{kind}: a probe's success closes the cell"
        );
        let again = trip(&cell, &cfg, now);
        assert_cooldown(
            again - now,
            cfg.base_cooldown_secs,
            &cfg,
            &format!("{kind}: the trip after a recovery"),
        );
    }
}

/// A release naming an older probe never frees the one in flight; the owner's release does, with no
/// escalation, and the next caller wins a probe at once.
#[test]
fn only_the_probes_owner_releases_it() {
    let cfg = plugin_cell_cfg(Kind::Hook);
    let cell = BreakerCell::escalating_on_reopen();
    let until = trip(&cell, &cfg, T0);
    let ProbeAdmit::ProbeWon(first) = cell.acquire(until) else {
        panic!("the first probe is won");
    };
    cell.release_probe_owned(first);
    assert_eq!(cell.cooldown_until(), until, "a release arms no cooldown");
    let ProbeAdmit::ProbeWon(second) = cell.acquire(until) else {
        panic!("a released probe is won again at once");
    };
    assert_ne!(first, second);
    cell.release_probe_owned(first);
    assert_eq!(
        cell.acquire(until),
        ProbeAdmit::Denied(DeniedBy::ProbeInFlight),
        "a stale release frees nothing"
    );
    assert!(cell.record_success(until));
    assert_eq!(cell.state(until), BreakerState::Closed);
}
