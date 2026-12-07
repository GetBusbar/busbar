// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::caps::{Pass, Route};
use busbar_kernel_breaker::cfg::BreakerCfg;
use busbar_kernel_breaker::{Breaker, BreakerUnit, DestinationId, LaneState, Outcome};

const NOW: u64 = 1_700_000_000;

fn route_token() -> Pass<Route> {
    Pass::<Route>::mint(&crate::seal::acquire())
}

const POOL: &str = "p";

fn every_cell() -> impl Fn(&str) -> Option<BreakerCfg> {
    |_| Some(BreakerCfg::default())
}

fn tripped() -> (BreakerUnit, DestinationId) {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(1);
    let _ = unit.cell(POOL, d);
    assert!(unit.hard_down_all(d, NOW));
    (unit, d)
}

fn state(unit: &BreakerUnit, pool: &str, d: DestinationId) -> LaneState {
    Breaker::state(unit, pool, d, NOW, &route_token())
}

#[test]
fn a_probe_success_recovers_a_tripped_destination_in_every_cell() {
    let (unit, d) = tripped();
    assert!(unit.suppressing(d, NOW));
    assert!(matches!(
        state(&unit, POOL, d),
        LaneState::Suppressed { .. }
    ));

    unit.probed(d, Outcome::Success, &every_cell(), NOW, &route_token());

    assert!(!unit.suppressing(d, NOW));
    assert_eq!(state(&unit, "", d), LaneState::Ready);
    assert_eq!(state(&unit, POOL, d), LaneState::Ready);

    assert_eq!(unit.cell(POOL, d).outcomes_in_window(NOW, 60), (1, 0));
}

#[test]
fn active_probe_recovers_only_suppressions_predating_its_dispatch() {
    for (first_down, intervening_down, stale) in [
        (false, false, false),
        (true, false, false),
        (false, true, true),
        (true, true, true),
    ] {
        let unit = BreakerUnit::new();
        let d = DestinationId::new(1);
        let _ = unit.cell(POOL, d);
        if first_down {
            unit.hard_down_all(d, NOW);
        }
        let dispatch = busbar_kernel_breaker::ProbeDispatch::begin();
        if intervening_down {
            unit.hard_down_stated(d, Some("new failure"), NOW);
        }
        let _ = unit.cell("late", d);
        unit.probed_after(
            d,
            Outcome::Success,
            &every_cell(),
            NOW,
            &route_token(),
            dispatch,
        );
        for pool in ["", POOL, "late"] {
            assert_eq!(state(&unit, pool, d) != LaneState::Ready, stale);
            assert_eq!(unit.reported_hard_down(pool, d).member_set, stale);
            assert_eq!(unit.cell(pool, d).outcomes_in_window(NOW, 60), (1, 0));
        }
    }
}

#[test]
fn a_background_failure_respects_the_organic_probe_at_dispatch() {
    for outcome in [
        Outcome::Transient { retry_after: None },
        Outcome::RateLimit {
            retry_after: Some(9),
        },
    ] {
        for held_before_dispatch in [false, true] {
            let (unit, d) = tripped();
            let cell = unit.cell(POOL, d);
            let now = cell.cooldown_until();
            let admit = || unit.try_admit(POOL, d, now).unwrap().probe_epoch.unwrap();
            if held_before_dispatch {
                admit();
            }
            let dispatch = busbar_kernel_breaker::ProbeDispatch::begin();
            if !held_before_dispatch {
                admit();
            }
            unit.probed_after(
                d,
                outcome,
                &|_| {
                    Some(BreakerCfg {
                        honor_retry_after: true,
                        ..BreakerCfg::default()
                    })
                },
                now,
                &route_token(),
                dispatch,
            );
            assert_eq!(cell.probe_in_flight(), !held_before_dispatch);
            assert_eq!(cell.outcomes_in_window(now, 60), (1, 1));
            if matches!(outcome, Outcome::RateLimit { .. }) {
                assert!(cell.cooldown_until() >= now + 9);
            }
        }
    }
}

fn probe_n(unit: &BreakerUnit, d: DestinationId, outcome: Outcome, n: usize) {
    for _ in 0..n {
        unit.probed(d, outcome, &every_cell(), NOW, &route_token());
    }
}

#[test]
fn test_probe_success_recorded_so_intermittent_failures_dont_trip() {
    use busbar_kernel_breaker::cell::BreakerState;
    let unit = BreakerUnit::new();
    let d = DestinationId::new(1);
    let _ = unit.cell(POOL, d);

    probe_n(&unit, d, Outcome::Success, 7);
    probe_n(&unit, d, Outcome::Transient { retry_after: None }, 5);

    assert_eq!(unit.cell("", d).outcomes_in_window(NOW, 60), (12, 5));
    assert_eq!(unit.cell(POOL, d).outcomes_in_window(NOW, 60), (12, 5));
    assert_eq!(
        unit.cell("", d).state(),
        BreakerState::Closed,
        "5 of 12 outcomes is below the 0.5 trip threshold: the default cell stays Closed"
    );
    assert_eq!(
        unit.cell(POOL, d).state(),
        BreakerState::Closed,
        "and so does the pool cell organic traffic routes against"
    );

    let bare = DestinationId::new(2);
    let _ = unit.cell(POOL, bare);
    probe_n(&unit, bare, Outcome::Transient { retry_after: None }, 5);
    assert!(
        matches!(unit.cell("", bare).state(), BreakerState::Open { .. }),
        "five failures alone are 5 of 5 and trip: got {:?}",
        unit.cell("", bare).state()
    );
}

#[test]
fn test_probe_success_recorded_even_on_healthy_lane() {
    use busbar_kernel_breaker::cell::BreakerState;
    let unit = BreakerUnit::new();
    let d = DestinationId::new(1);
    let _ = unit.cell(POOL, d);

    probe_n(&unit, d, Outcome::Success, 1);
    assert_eq!(
        unit.cell("", d).outcomes_in_window(NOW, 60),
        (1, 0),
        "the success on a healthy destination is in the window"
    );
    probe_n(&unit, d, Outcome::Transient { retry_after: None }, 4);

    assert!(
        matches!(unit.cell("", d).state(), BreakerState::Open { .. }),
        "1 success + 4 failures = 5 outcomes at 0.8 trips the default cell; got {:?}",
        unit.cell("", d).state()
    );

    let bare = DestinationId::new(2);
    probe_n(&unit, bare, Outcome::Transient { retry_after: None }, 4);
    assert_eq!(unit.cell("", bare).state(), BreakerState::Closed);
}

#[test]
fn a_client_fault_probe_records_nothing() {
    let (unit, d) = tripped();
    let parked = unit.cell(POOL, d).cooldown_until();
    unit.probed(
        d,
        Outcome::RecordNothing,
        &every_cell(),
        NOW,
        &route_token(),
    );
    assert!(unit.suppressing(d, NOW));
    assert_eq!(unit.cell(POOL, d).cooldown_until(), parked);

    let healthy = DestinationId::new(2);
    let cell = unit.cell(POOL, healthy);
    unit.probed(
        healthy,
        Outcome::RecordNothing,
        &every_cell(),
        NOW,
        &route_token(),
    );
    assert_eq!(cell.outcomes_in_window(NOW, 60), (0, 0));
    assert_eq!(unit.cell("", healthy).outcomes_in_window(NOW, 60), (0, 0));
    assert!(!unit.suppressing(healthy, NOW));
}

#[test]
fn a_transient_probe_failure_is_recorded_under_each_pools_own_configuration() {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(1);
    let _ = unit.cell(POOL, d);

    let only_pool = |pool: &str| (pool == POOL).then(BreakerCfg::default);
    unit.probed(
        d,
        Outcome::Transient { retry_after: None },
        &only_pool,
        NOW,
        &route_token(),
    );
    assert_eq!(unit.cell(POOL, d).err_count(), 1);
    assert_eq!(unit.cell("", d).err_count(), 0);
}

#[test]
fn a_callers_fault_answer_is_counted_beside_the_breaker_and_never_charges_it() {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(1);
    let cell = unit.cell(POOL, d);
    let cfg = BreakerCfg::default();
    for _ in 0..3 {
        let tripped = unit.observe_attempt(
            POOL,
            d,
            busbar_kernel_breaker::AttemptOutcome {
                outcome: Outcome::RecordNothing,
                probe_epoch: None,
                reason: None,
            },
            &cfg,
            NOW,
            &route_token(),
        );
        assert!(!tripped, "a caller's fault never trips the breaker");
    }
    assert_eq!(
        unit.client_faults(d),
        3,
        "each caller-fault answer increments the client_fault counter"
    );
    assert_eq!(cell.outcomes_in_window(NOW, 60), (0, 0));
    assert!(!unit.suppressing(d, NOW));
}
