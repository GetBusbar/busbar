// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for the breaker unit.

use crate::budget::LifetimeBudget;
use crate::cell::{BreakerCell, BreakerState, FailureEffect, ProbeAdmit};
use crate::cfg::{BreakerCfg, TripConfig, TripMode};
use crate::{BreakerUnit, DestinationId};

/// A fixed "now" for the tests that need one but are not ABOUT it — the kernel supplies this value
const NOW: u64 = 1_700_000_000;

/// The probe fold's one test that takes no token (it reads a crate-private cell census); the ones
mod probe;

mod hotpath_no_store;

mod plugin_cell;

mod limits;

fn consecutive_cfg(base_cooldown_secs: u64, max_cooldown_secs: u64) -> BreakerCfg {
    BreakerCfg {
        base_cooldown_secs,
        max_cooldown_secs,
        honor_retry_after: true,
        trip: TripConfig {
            mode: TripMode::Consecutive,
            consecutive_n: 1,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: true,
    }
}

#[test]
fn the_oracle_cooldown_pool_draws_a_whole_second_in_one_to_three() {
    let cfg = consecutive_cfg(1, 5);

    let cells: Vec<BreakerCell> = (0..256).map(|_| BreakerCell::new()).collect();
    let mut seen = std::collections::BTreeSet::new();
    for cell in &cells {
        let now = 1_000;
        assert!(
            cell.record_failure(now, &cfg, None, 86_400).tripped(),
            "consecutive_n=1 must trip"
        );
        let BreakerState::Open { until } = cell.state() else {
            panic!("expected Open immediately after the trip");
        };
        let draw = until - now;
        assert!(
            (1..=3).contains(&draw),
            "oracle-cd cooldown draw out of band: {draw}"
        );
        seen.insert(draw);
    }

    assert!(
        seen.len() > 1,
        "jitter never varied across 256 cells: {seen:?}"
    );
}

/// A CONFIGURATION THAT INVERTS THE COOLDOWN BOUNDS ANSWERS; IT DOES NOT BRING THE NODE DOWN.
#[test]
fn a_cooldown_ceiling_below_the_floor_is_answered_rather_than_panicked_on() {
    for (label, cfg) in [
        (
            "a zero ceiling",
            BreakerCfg {
                base_cooldown_secs: 15,
                max_cooldown_secs: 0,
                honor_retry_after: false,
                trip: TripConfig::default(),
                bench_below_trip_threshold: true,
            },
        ),
        (
            "a base cooldown above the ceiling",
            BreakerCfg {
                base_cooldown_secs: 1_000,
                max_cooldown_secs: 10,
                honor_retry_after: false,
                trip: TripConfig::default(),
                bench_below_trip_threshold: true,
            },
        ),
    ] {
        let cell = BreakerCell::new();
        let duration = cell.compute_cooldown_with_retry_after(NOW, &cfg, None, 86_400);
        assert_eq!(
            duration, cfg.max_cooldown_secs,
            "{label}: the ceiling is what a ceiling means"
        );
    }
}

#[test]
fn retry_after_is_honored_as_a_floor_under_the_computed_cooldown() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg {
        base_cooldown_secs: 15,
        max_cooldown_secs: 120,
        honor_retry_after: true,
        trip: TripConfig::default(),
        bench_below_trip_threshold: true,
    };

    let duration = cell.compute_cooldown_with_retry_after(NOW, &cfg, Some(500), 86_400);
    assert!(
        duration >= 500,
        "requested-wait floor was not applied: {duration}"
    );

    let duration = cell.compute_cooldown_with_retry_after(NOW, &cfg, Some(10_000_000), 86_400);
    assert_eq!(duration, 86_400);
}

#[test]
fn closed_failure_feedback_never_shortens_an_already_armed_wait() {
    for bench in [false, true] {
        for retry in [None, Some(0), Some(1)] {
            let cell = BreakerCell::new();
            let mut cfg = consecutive_cfg(1, 5);
            cfg.trip.consecutive_n = 100;
            cfg.bench_below_trip_threshold = bench;
            let effect = if bench {
                FailureEffect::Benched
            } else {
                FailureEffect::Nothing
            };
            assert_eq!(cell.record_failure(NOW, &cfg, Some(300), 600), effect);
            assert_eq!(cell.cooldown_until(), NOW + 300);
            assert_eq!(cell.record_failure(NOW + 1, &cfg, retry, 600), effect);
            assert_eq!(cell.state(), BreakerState::Closed);
            assert_eq!(
                cell.cooldown_until(),
                NOW + 300,
                "bench={bench}, retry={retry:?}"
            );
            assert_eq!((cell.streak(), cell.err_count()), (2, 2));

            assert!(!cell.record_success(NOW + 2));
            assert_eq!(cell.streak(), 0);
            assert_eq!(cell.cooldown_until(), NOW + 300);
            assert!(matches!(cell.acquire(NOW + 299), ProbeAdmit::Denied(_)));
            assert_eq!(cell.acquire(NOW + 300), ProbeAdmit::ReadyNoProbe);
            cell.close();
            assert_eq!(cell.cooldown_until(), 0);
            assert_eq!(cell.acquire(NOW + 301), ProbeAdmit::ReadyNoProbe);
            assert_eq!(cell.err_count(), 2);
        }
    }
}

#[test]
fn closed_failure_feedback_still_extends_a_wait_when_the_new_deadline_is_later() {
    for bench in [false, true] {
        let cell = BreakerCell::new();
        let mut cfg = consecutive_cfg(1, 5);
        cfg.trip.consecutive_n = 100;
        cfg.bench_below_trip_threshold = bench;
        cell.record_failure(NOW, &cfg, Some(200), 600);
        cell.record_failure(NOW + 1, &cfg, Some(400), 600);
        assert_eq!(cell.cooldown_until(), NOW + 401);
        assert!(matches!(cell.acquire(NOW + 400), ProbeAdmit::Denied(_)));
        assert_eq!(cell.acquire(NOW + 401), ProbeAdmit::ReadyNoProbe);
    }
}

#[test]
fn a_threshold_crossing_failure_keeps_the_previous_requested_wait() {
    for bench in [false, true] {
        let cell = BreakerCell::new();
        let mut cfg = consecutive_cfg(1, 5);
        cfg.trip.consecutive_n = 2;
        cfg.bench_below_trip_threshold = bench;
        assert!(!cell.record_failure(NOW, &cfg, Some(300), 600).tripped());
        assert_eq!(cell.cooldown_until(), NOW + 300);
        assert!(cell.record_failure(NOW + 1, &cfg, None, 600).tripped());
        assert_eq!(cell.state(), BreakerState::Open { until: NOW + 300 });
        assert!(matches!(cell.acquire(NOW + 299), ProbeAdmit::Denied(_)));
        assert!(matches!(cell.acquire(NOW + 300), ProbeAdmit::ProbeWon(_)));
        assert!(cell.record_success(NOW + 300));
        assert_eq!(cell.state(), BreakerState::Closed);
        assert_eq!(
            cell.cooldown_until(),
            0,
            "successful recovery still clears the wait"
        );
    }
}

/// THE TRIP IS A FUNCTION OF THE `now` IT WAS HANDED, not of the wall clock underneath it.
#[test]
fn the_armed_cooldown_is_a_function_of_the_now_the_caller_supplied() {
    let cfg = BreakerCfg {
        base_cooldown_secs: 100_000,
        max_cooldown_secs: 1_000_000,
        honor_retry_after: true,
        trip: TripConfig::default(),
        bench_below_trip_threshold: true,
    };
    let cell = BreakerCell::new();
    let now = 1_700_000_000_u64;

    // Compare the raw duration: rearming an Open cell takes the maximum deadline, which
    // could hide a smaller second draw if jitter accidentally started using wall time.
    let arm = || cell.compute_cooldown_with_retry_after(now, &cfg, Some(7), 86_400);

    let first = arm();

    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let second = arm();

    assert_eq!(
        first, second,
        "the same cell armed from the same `now` must arm the same cooldown a second later"
    );
}

/// `record_failure` says which arm it took, so a caller never has to guess from a state it read
#[test]
fn record_failure_says_which_arm_it_took() {
    let cfg = consecutive_cfg(100, 10_000);
    let now = 1_000;

    let fresh = BreakerCell::new();
    assert_eq!(
        fresh.record_failure(now, &cfg, None, 86_400),
        FailureEffect::Tripped
    );

    assert_eq!(
        fresh.record_failure(now, &cfg, None, 86_400),
        FailureEffect::Nothing
    );

    let mut lenient = consecutive_cfg(100, 10_000);
    lenient.trip.consecutive_n = 5;
    let benched = BreakerCell::new();
    assert_eq!(
        benched.record_failure(now, &lenient, None, 86_400),
        FailureEffect::Benched
    );

    let probing = BreakerCell::new();
    assert_eq!(
        probing.record_failure(now, &cfg, None, 86_400),
        FailureEffect::Tripped
    );
    let past = now + 100_000;
    assert!(matches!(probing.acquire(past), ProbeAdmit::ProbeWon(_)));
    assert_eq!(
        probing.record_failure(past, &cfg, None, 86_400),
        FailureEffect::Reopened
    );

    assert!(FailureEffect::Tripped.tripped());
    assert!(!FailureEffect::Reopened.tripped());
    assert!(!FailureEffect::Benched.tripped());
    assert!(!FailureEffect::Nothing.tripped());
}

/// A reader must never pair a cell's stale cooldown with its freshly stored state.
#[test]
fn a_verdict_never_pairs_a_stale_cooldown_with_a_fresh_state() {
    use crate::cell::BreakerVerdict;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    const CELLS: usize = 50_000;
    let now = 1_000u64;

    let cells: Vec<BreakerCell> = (0..CELLS).map(|_| BreakerCell::new()).collect();
    let violations = AtomicUsize::new(0);

    std::thread::scope(|scope| {
        scope.spawn(|| {
            for cell in &cells {
                cell.hard_down(now, 3_600);
            }
        });
        scope.spawn(|| {
            for cell in &cells {
                // Keep the concurrent sample bounded even if a regression always returns Ready.
                for _ in 0..1_000 {
                    match cell.verdict(now) {
                        BreakerVerdict::Ready => continue,
                        BreakerVerdict::ProbeWinnable => {
                            violations.fetch_add(1, AtomicOrdering::Relaxed);
                            break;
                        }
                        _ => break,
                    }
                }
            }
        });
    });

    for cell in &cells {
        assert_eq!(
            cell.verdict(now),
            BreakerVerdict::Open { until: now + 3_600 },
            "a completed hard-down must publish its deadline"
        );
    }

    assert_eq!(
        violations.load(AtomicOrdering::Relaxed),
        0,
        "a cell tripped with an hour of cooldown decoded as probe-winnable"
    );
}

/// A pool cell that a caller can reach is a pool cell a hard-down can reach.
#[test]
fn a_reachable_pool_cell_is_always_reachable_by_a_hard_down() {
    const NOISE: usize = 8;
    const NOISE_POOLS: usize = 64;
    let destination = DestinationId::new(3);

    let mut missed = 0usize;
    for round in 0..200 {
        let unit: BreakerUnit = BreakerUnit::new();
        let unit = &unit;
        let target = format!("target-{round}");
        let target = target.as_str();
        let started = std::sync::Barrier::new(NOISE + 2);
        let started = &started;
        std::thread::scope(|scope| {
            for n in 0..NOISE {
                scope.spawn(move || {
                    started.wait();
                    for p in 0..NOISE_POOLS {
                        let _ = unit.try_admit(&format!("noise-{n}-{p}"), destination, 1_000);
                    }
                });
            }
            scope.spawn(move || {
                started.wait();
                let _ = unit.try_admit(target, destination, 1_000);
            });
            scope.spawn(move || {
                started.wait();
                while !unit.has_cell(target, destination) {
                    std::hint::spin_loop();
                }
                unit.hard_down_all(destination, 1_000);
            });
        });

        if !matches!(
            unit.cell(target, destination).state(),
            crate::cell::BreakerState::Open { .. }
        ) {
            missed += 1;
        }
    }

    assert_eq!(
        missed, 0,
        "a hard-down skipped a pool cell that was already reachable when it ran"
    );
}

#[test]
fn a_stated_hard_down_keeps_the_reading_s_reason_on_its_destination() {
    let unit = BreakerUnit::new();
    let destination = DestinationId::new(5);
    let other = DestinationId::new(6);
    assert_eq!(unit.hard_down_reason(destination), None);
    assert!(unit.hard_down_stated(destination, Some("credential rejected"), 1_000));
    assert_eq!(
        unit.hard_down_reason(destination).as_deref(),
        Some("credential rejected")
    );
    assert!(unit.suppressing(destination, 1_001));
    assert_eq!(unit.hard_down_reason(other), None);
    let _ = unit.hard_down_stated(destination, None, 2_000);
    assert_eq!(
        unit.hard_down_reason(destination).as_deref(),
        Some("credential rejected"),
        "a hard-down that states no reason keeps the last stated one"
    );
}

#[test]
fn a_live_pool_inherits_the_report_but_a_persisted_snapshot_has_no_known_cause() {
    let unit = BreakerUnit::new();
    let dest = DestinationId::new(2);
    assert!(unit.hard_down_stated(dest, Some("operator detail"), NOW));
    let pool = unit.cell("pool", dest);
    assert!(unit.reported_hard_down("pool", dest).member_set);
    let snap = pool.snapshot();
    pool.restore(snap);
    assert_eq!(pool.snapshot(), snap);
    let report = unit.reported_hard_down("pool", dest);
    assert!(!report.member_set);
    assert!(report.destination);
    assert_eq!(
        unit.hard_down_reason(dest).as_deref(),
        Some("operator detail")
    );
}

#[test]
fn budget_spend_never_drives_the_counter_negative() {
    let budget = LifetimeBudget::limited(1);
    assert!(budget.spend());
    assert!(
        !budget.spend(),
        "a second spend against a budget of 1 must fail, not go negative"
    );
    assert_eq!(budget.remaining(), Some(0));
    budget.refund();
    assert_eq!(budget.remaining(), Some(1));
}

#[test]
fn concurrent_admitted_success_consumes_a_refunded_slot() {
    let budget = LifetimeBudget::limited(1);
    budget.debit_admitted();
    budget.debit_admitted();
    budget.refund();
    assert_eq!(budget.remaining(), Some(0));
    budget.refund();
    assert_eq!(budget.remaining(), Some(1));
}

#[test]
fn applying_a_cap_only_lowers_a_finite_balance() {
    let budget = LifetimeBudget::limited(1);
    budget.cap_remaining(5);
    assert_eq!(budget.remaining(), Some(1));
    budget.cap_remaining(0);
    assert_eq!(budget.remaining(), Some(0));
    let unlimited = LifetimeBudget::unlimited();
    unlimited.cap_remaining(0);
    assert_eq!(unlimited.remaining(), None);
}

/// AUDIT-RING-AND-SPEND-BUDGET: a raised cap is a freshly installed cap. Units spent under an
/// earlier cap are never refunded into it; it does not refill either.
#[test]
fn a_higher_cap_neither_refills_nor_takes_refunds_spent_under_an_earlier_cap() {
    let budget = LifetimeBudget::limited(4);
    assert!(budget.spend());
    assert!(budget.spend());
    budget.cap_remaining(1);
    assert_eq!(budget.remaining(), Some(1));
    budget.refund();
    assert_eq!(budget.remaining(), Some(1));
    budget.cap_remaining(3);
    assert_eq!(budget.remaining(), Some(1));
    budget.refund();
    assert_eq!(budget.remaining(), Some(1));
}

/// AUDIT-RING-AND-SPEND-BUDGET (1): two admitted requests racing for the last slot both count.
/// One takes the slot, the other is debited past it; a refund of the first is absorbed by the
/// second's debit, so the slot stays spent.
#[test]
fn two_admitted_requests_racing_for_the_last_slot_both_count() {
    for _ in 0..64 {
        let budget = LifetimeBudget::limited(1);
        let start = std::sync::Barrier::new(2);
        let (a, b) = std::thread::scope(|scope| {
            let other = scope.spawn(|| {
                start.wait();
                budget.debit_admitted()
            });
            start.wait();
            let mine = budget.debit_admitted();
            (mine, other.join().unwrap())
        });
        assert_ne!(a, b, "exactly one admitted request took the last slot");
        assert_eq!(budget.remaining(), Some(0));
        budget.refund();
        assert_eq!(
            budget.remaining(),
            Some(0),
            "the request debited past the last slot still counts"
        );
    }
}

/// AUDIT-RING-AND-SPEND-BUDGET (2): a retired generation's refund does not credit a freshly
/// installed cap, raised or lowered: the units it spent were spent under the cap it served.
#[test]
fn a_retired_generation_refund_does_not_credit_a_freshly_installed_cap() {
    let lowered = LifetimeBudget::limited(10);
    for _ in 0..10 {
        assert!(lowered.debit_admitted());
    }
    lowered.cap_remaining(2);
    for _ in 0..10 {
        lowered.refund();
    }
    assert_eq!(
        lowered.remaining(),
        Some(0),
        "old refunds do not fill the lowered cap"
    );

    let raised = LifetimeBudget::limited(1);
    assert!(raised.debit_admitted());
    raised.cap_remaining(5);
    raised.refund();
    assert_eq!(
        raised.remaining(),
        Some(0),
        "an old refund does not reach the raised cap"
    );
    assert!(!raised.debit_admitted());
}

/// AUDIT-RING-AND-SPEND-BUDGET (3): a refund within the same generation still credits its own
/// budget, including after an apply that republishes the same cap and under a new cap for a unit
/// spent after it was installed.
#[test]
fn a_refund_within_the_same_generation_credits_its_own_budget() {
    let budget = LifetimeBudget::limited(2);
    assert!(budget.debit_admitted());
    budget.refund();
    assert_eq!(budget.remaining(), Some(2));

    assert!(budget.debit_admitted());
    budget.cap_remaining(2);
    budget.refund();
    assert_eq!(
        budget.remaining(),
        Some(2),
        "republishing the same cap installs nothing new"
    );

    budget.cap_remaining(3);
    assert!(budget.debit_admitted());
    budget.refund();
    assert_eq!(
        budget.remaining(),
        Some(2),
        "a unit spent under the new cap is refunded to it"
    );
}

#[test]
fn a_zero_cap_or_an_unlimited_budget_ignores_outstanding_refunds() {
    let finite = LifetimeBudget::limited(1);
    assert!(finite.spend());
    finite.cap_remaining(0);
    finite.refund();
    assert_eq!(finite.remaining(), Some(0));

    let unlimited = LifetimeBudget::unlimited();
    assert!(unlimited.spend());
    unlimited.cap_remaining(1);
    unlimited.refund();
    assert_eq!(unlimited.remaining(), None);
}

#[test]
fn a_cap_update_racing_a_refund_leaves_the_balance_within_the_new_cap() {
    let budgets: Vec<_> = (0..64).map(|_| LifetimeBudget::limited(2)).collect();
    let start = std::sync::Barrier::new(2);
    for budget in &budgets {
        assert!(budget.spend());
    }
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for budget in &budgets {
                start.wait();
                budget.refund();
            }
        });
        for budget in &budgets {
            start.wait();
            budget.cap_remaining(1);
        }
    });
    for budget in &budgets {
        assert_eq!(budget.remaining(), Some(1));
    }
}

#[test]
fn refunding_at_the_counter_ceiling_preserves_the_balance() {
    let budget = LifetimeBudget::limited(i64::MAX);
    budget.refund();
    assert_eq!(budget.remaining(), Some(i64::MAX));
    assert!(budget.spend());
    budget.refund();
    assert_eq!(budget.remaining(), Some(i64::MAX));
}

/// A negative cap is the unlimited sentinel, whichever constructor it reaches.
#[test]
fn a_negative_cap_is_unlimited_and_never_an_admissible_budget_that_refuses_every_spend() {
    let budget = LifetimeBudget::limited(-1);
    assert_eq!(
        budget.remaining(),
        None,
        "a negative cap is the unlimited sentinel"
    );
    assert!(budget.spend(), "an unlimited budget admits every spend");

    let unit = BreakerUnit::new();
    let d = DestinationId::new(41);
    unit.set_budget(d, -7);
    assert_eq!(unit.budget_remaining(d), None);
    assert!(unit.try_admit("", d, NOW).is_ok());
    assert!(unit.spend_budget(d));
}

/// The requested-wait ceiling the cases below pass: they supply no upstream requested wait, so the
const MAX_RETRY_AFTER: u64 = 3_600;

#[test]
fn the_default_mode_will_not_trip_below_its_minimum_request_count() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg::default();
    assert_eq!(cfg.trip.mode, TripMode::ErrorRate, "the default mode");
    assert_eq!(cfg.trip.min_requests, 5, "the floor under test");

    for i in 1..cfg.trip.min_requests {
        assert_eq!(
            cell.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
            FailureEffect::Benched,
            "failure {i} of {} must not trip: the window holds fewer outcomes than the floor",
            cfg.trip.min_requests
        );
        assert!(
            matches!(cell.state(), BreakerState::Closed),
            "the cell must still be Closed after failure {i}"
        );
    }

    assert_eq!(
        cell.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
        FailureEffect::Tripped,
        "the outcome that reaches min_requests must trip at a 1.0 error rate"
    );
}

#[test]
fn a_failure_burst_can_reach_a_minimum_above_1024_requests() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg {
        trip: TripConfig {
            min_requests: 1025,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: false,
        ..BreakerCfg::default()
    };

    for _ in 1..cfg.trip.min_requests {
        assert_eq!(
            cell.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
            FailureEffect::Nothing
        );
    }
    assert_eq!(
        cell.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
        FailureEffect::Tripped
    );
    assert_eq!(
        cell.outcomes_in_window(NOW, cfg.trip.window_s),
        (1025, 1025)
    );
}

#[test]
fn a_failure_burst_keeps_all_successes_in_the_error_rate_denominator() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg {
        trip: TripConfig {
            threshold: 1.0,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: false,
        ..BreakerCfg::default()
    };

    for _ in 0..1024 {
        assert!(!cell.record_success(NOW));
    }
    for _ in 0..1024 {
        assert_eq!(
            cell.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
            FailureEffect::Nothing
        );
    }
    assert_eq!(cell.state(), BreakerState::Closed);
    assert_eq!(
        cell.outcomes_in_window(NOW + cfg.trip.window_s, cfg.trip.window_s),
        (2048, 1024)
    );
    assert_eq!(
        cell.outcomes_in_window(NOW + cfg.trip.window_s + 1, cfg.trip.window_s),
        (0, 0)
    );
}

#[test]
fn the_default_mode_trips_at_the_threshold_and_not_below_it() {
    let cfg = BreakerCfg::default();
    assert!(
        (cfg.trip.threshold - 0.5).abs() < f64::EPSILON,
        "the threshold under test"
    );

    let at = BreakerCell::new();
    for _ in 0..5 {
        at.record_success(NOW);
    }
    for i in 1..5 {
        assert_eq!(
            at.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
            FailureEffect::Benched,
            "failure {i} sits strictly below the threshold and must not trip"
        );
    }
    assert_eq!(
        at.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
        FailureEffect::Tripped,
        "an error rate exactly AT the threshold must trip: the comparison is >=, not >"
    );

    let below = BreakerCell::new();
    for _ in 0..7 {
        below.record_success(NOW);
    }
    for i in 1..=3 {
        assert_eq!(
            below.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER),
            FailureEffect::Benched,
            "failure {i} of 3 against 7 successes is a 0.3 error rate and must not trip"
        );
    }
    assert!(
        matches!(below.state(), BreakerState::Closed),
        "a cell under the threshold stays Closed"
    );
}

#[test]
fn outcomes_that_have_aged_out_of_the_window_do_not_count_toward_a_trip() {
    let cell = BreakerCell::new();
    let cfg = BreakerCfg::default();

    for _ in 1..cfg.trip.min_requests {
        cell.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER);
    }
    let later = NOW + cfg.trip.window_s + 1;
    assert_eq!(
        cell.record_failure(later, &cfg, None, MAX_RETRY_AFTER),
        FailureEffect::Benched,
        "aged-out failures must not be counted toward the trip of a much later one"
    );

    let inside = BreakerCell::new();
    for _ in 1..cfg.trip.min_requests {
        inside.record_failure(NOW, &cfg, None, MAX_RETRY_AFTER);
    }
    assert_eq!(
        inside.record_failure(NOW + cfg.trip.window_s, &cfg, None, MAX_RETRY_AFTER),
        FailureEffect::Tripped,
        "an outcome at exactly the window's edge is still inside it"
    );
}

#[test]
fn a_long_failure_streak_saturates_the_cooldown_instead_of_wrapping_it_to_zero() {
    let cfg = consecutive_cfg(2, 100);
    let cell = BreakerCell::new();
    let mut now = NOW;

    assert_eq!(
        cell.record_failure(now, &cfg, None, MAX_RETRY_AFTER),
        FailureEffect::Tripped
    );
    let BreakerState::Open { until } = cell.state() else {
        panic!("expected Open after the first failure of a consecutive_n=1 cell");
    };

    assert!(
        (3..=5).contains(&(until - now)),
        "the first cooldown is the un-escalated one; got {}",
        until - now
    );

    const REOPENS: u32 = 70;
    for i in 0..REOPENS {
        let BreakerState::Open { until } = cell.state() else {
            panic!("expected Open before reopen {i}");
        };
        now = until;
        assert!(
            matches!(cell.acquire(now), ProbeAdmit::ProbeWon(_)),
            "an expired cooldown must yield the probe at reopen {i}"
        );
        assert_eq!(
            cell.record_failure(now, &cfg, None, MAX_RETRY_AFTER),
            FailureEffect::Reopened,
            "a failed probe reopens at reopen {i}"
        );
    }

    let BreakerState::Open { until } = cell.state() else {
        panic!("expected Open after the last failed probe");
    };
    let saturated = until - now;
    assert!(
        (90..=100).contains(&saturated),
        "a lane failing {} times in a row must be held at the cooldown CEILING, not re-admitted \
         instantly; got {saturated}",
        REOPENS + 1
    );

    let computed = cell.compute_cooldown_with_retry_after(now, &cfg, None, MAX_RETRY_AFTER);
    assert!(
        (90..=100).contains(&computed),
        "the computed cooldown at a saturating streak must be at the ceiling; got {computed}"
    );
}

/// The consecutive-failure streak bump happens UNDER the transition lock, serialized with the
#[test]
fn streak_bump_is_serialized_under_the_transition_lock() {
    use std::sync::Arc;
    let cell = Arc::new(BreakerCell::new());
    let cfg = BreakerCfg {
        base_cooldown_secs: 10,
        max_cooldown_secs: 1000,
        honor_retry_after: false,
        bench_below_trip_threshold: true,
        trip: TripConfig {
            mode: TripMode::Consecutive,
            window_s: 30,
            threshold: 0.5,
            min_requests: 5,
            consecutive_n: 2,
        },
    };
    let guard = cell.transition_guard();
    let (attempted, acquisition) = std::sync::mpsc::channel();
    let handle = {
        let (cell, cfg) = (Arc::clone(&cell), cfg.clone());
        std::thread::spawn(move || {
            cell.observe_transition_lock(move || attempted.send(()).unwrap());
            cell.record_failure(1000, &cfg, None, 3600)
        })
    };
    let reached_lock = acquisition.recv_timeout(std::time::Duration::from_secs(5));
    let streak_while_locked = cell.streak();
    // Release before asserting so a failed observation cannot strand the worker.
    drop(guard);
    assert!(
        reached_lock.is_ok(),
        "the worker must attempt the transition lock"
    );
    assert_eq!(
        streak_while_locked, 0,
        "while the transition lock is held, a concurrent failure must NOT advance the streak"
    );
    assert!(
        !handle.join().expect("record thread").tripped(),
        "streak 1 < n=2 must not trip"
    );
    assert_eq!(cell.streak(), 1);
    assert!(
        cell.record_failure(1000, &cfg, None, 3600).tripped(),
        "streak 2 == n trips"
    );
    assert_eq!(cell.streak(), 2);

    let remaining = cell.cooldown_until() - 1000;
    assert!((36..=44).contains(&remaining), "got {remaining}s");
}

/// Park the default cell of `d` as a WON probe, exactly as an admission leaves it after winning the
fn win_probe(unit: &BreakerUnit, d: DestinationId) -> u64 {
    let _ = unit.cell("", d).hard_down(NOW, 0);
    let admit = unit
        .try_admit("", d, NOW + 86_400)
        .expect("precondition: an expired-Open cell admits");
    assert!(
        matches!(unit.cell("", d).state(), BreakerState::HalfOpen),
        "precondition: the won probe leaves the cell HalfOpen"
    );
    admit
        .probe_epoch
        .expect("precondition: this caller must WIN the single-flight probe")
}

/// A won probe given back without a dispatch (what an armed guard's drop does; the egress unit's
#[test]
fn dropping_armed_guard_releases_probe() {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(0);
    let epoch = win_probe(&unit, d);

    unit.release_probe("", d, epoch);

    let cell = unit.cell("", d);
    assert!(
        matches!(cell.state(), BreakerState::Open { .. }),
        "an armed guard's release must revert HalfOpen to Open, un-benching the lane; got {:?}",
        cell.state()
    );
    assert!(!cell.probe_in_flight(), "the probe is no longer held");
    let again = unit
        .try_admit("", d, NOW + 86_400)
        .expect("the released cell admits again");
    assert_eq!(
        again.probe_epoch,
        Some(epoch + 1),
        "and the next caller wins a fresh probe"
    );
}

#[test]
fn releasing_retired_probe_preserves_retirement() {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(0);
    let epoch = win_probe(&unit, d);
    unit.retire_destination(d);
    unit.release_probe("", d, epoch);
    assert_eq!(unit.lifetime(d), None);
}

/// A STALLED guard (it won an earlier probe, whose outcome was since recorded, and a newer probe
#[test]
fn stalled_guard_does_not_release_a_newer_probe() {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(0);

    let stale = win_probe(&unit, d);

    assert!(
        unit.cell("", d).record_success(NOW + 86_400),
        "the success closes the probing cell"
    );
    assert!(matches!(unit.cell("", d).state(), BreakerState::Closed));
    let fresh = win_probe(&unit, d);
    assert_ne!(fresh, stale, "a NEW probe was won on the re-opened lane");

    unit.release_probe("", d, stale);

    let cell = unit.cell("", d);
    assert!(
        matches!(cell.state(), BreakerState::HalfOpen),
        "a stalled guard from a superseded probe must NOT revert the current probe owner's \
         HalfOpen cell; got {:?}",
        cell.state()
    );
    assert!(
        cell.probe_in_flight(),
        "the current owner still holds its probe"
    );
}

/// A cell carried across a rebuild keeps its state, cooldown, streak and error count — and a
#[test]
fn snapshot_restore_round_trips_and_normalizes_a_mid_probe_capture() {
    use crate::cell::CellSnapshot;
    let cfg = BreakerCfg::default();
    let a = BreakerCell::new();
    for _ in 0..5 {
        let _ = a.record_failure(NOW, &cfg, None, 3600);
    }
    let snap = a.snapshot();
    assert_eq!(
        snap.state, 1,
        "five failures trip the default error-rate cell"
    );
    let b = BreakerCell::new();
    b.restore(snap);
    assert_eq!(b.snapshot(), snap);
    assert_eq!(b.err_count(), 5);

    let mid_probe = CellSnapshot { state: 2, ..snap };
    let c = BreakerCell::new();
    c.restore(mid_probe);
    assert_eq!(c.snapshot().state, 1);
    assert!(!c.probe_in_flight());
    assert!(matches!(
        c.acquire(snap.cooldown_until),
        ProbeAdmit::ProbeWon(_)
    ));
}

#[test]
fn a_restored_maximum_streak_still_trips_a_closed_cell() {
    let cfg = consecutive_cfg(10, 300);
    let cell = BreakerCell::new();
    cell.restore(crate::cell::CellSnapshot {
        streak: u32::MAX,
        ..cell.snapshot()
    });

    assert!(cell.record_failure(NOW, &cfg, None, 3600).tripped());
    assert_eq!(cell.streak(), u32::MAX);
}

#[test]
fn a_failed_recovery_probe_keeps_the_escalated_cooldown_at_maximum_streak() {
    let cfg = consecutive_cfg(10, 300);
    let cell = BreakerCell::new();
    assert!(cell.hard_down(NOW, 1));
    cell.restore(crate::cell::CellSnapshot {
        streak: u32::MAX,
        ..cell.snapshot()
    });
    let now = NOW + 1;
    assert!(matches!(cell.acquire(now), ProbeAdmit::ProbeWon(_)));

    let expected = cell.compute_cooldown_with_retry_after(now, &cfg, None, 3600);
    assert_eq!(
        cell.record_failure(now, &cfg, None, 3600),
        FailureEffect::Reopened
    );
    assert_eq!(cell.cooldown_until(), now + expected);
    assert_eq!(cell.streak(), u32::MAX);
}

#[test]
fn restored_lifetime_counts_saturate_after_concurrent_outcomes() {
    let cfg = consecutive_cfg(10, 300);
    let unit = BreakerUnit::new();
    let dest = DestinationId::new(9);
    let cell = unit.cell("", dest);
    cell.restore(crate::cell::CellSnapshot {
        ok: u64::MAX - 2,
        err: u64::MAX - 2,
        ..cell.snapshot()
    });
    unit.restore_client_faults(dest, u64::MAX - 2);

    for _ in 0..2 {
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    cell.count_ok();
                    let _ = cell.record_failure(NOW, &cfg, None, 3600);
                    unit.count_client_fault(dest);
                });
            }
        });
        assert_eq!(unit.lifetime(dest), Some((u64::MAX, u64::MAX)));
        assert_eq!(unit.client_faults(dest), u64::MAX);
    }
}

#[test]
fn fan_out_holds_the_destination_map_across_the_default_and_named_cells() {
    let unit = BreakerUnit::new();
    let dest = DestinationId::new(9);
    let pool = unit.cell("pool", dest);
    unit.fan_out(dest, None, |_, cell| {
        assert!(matches!(
            unit.destinations.try_read(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        cell.count_ok();
    });

    assert_eq!(pool.ok_count(), 1);
    assert_eq!(unit.lifetime(dest), Some((2, 0)));
}

/// A served success is counted on its cell, carried across a rebuild like the error count, and
/// never by the FSM's own success; the unit's lifetime sums every cell of the destination with the
/// count it keeps for pools no cell covers.
#[test]
fn served_successes_are_counted_per_cell_and_summed_per_destination() {
    let cfg = BreakerCfg::default();
    let unit = BreakerUnit::new();
    let dest = DestinationId::new(9);
    assert_eq!(
        unit.lifetime(dest),
        None,
        "a destination never recorded has no counts"
    );

    unit.cell("a", dest).count_ok();
    unit.cell("b", dest).count_ok();
    let _ = unit.cell("b", dest).record_failure(NOW, &cfg, None, 3600);
    unit.count_ok(dest);
    assert_eq!(unit.lifetime(dest), Some((3, 1)));

    let snap = unit.cell("a", dest).snapshot();
    assert_eq!(snap.ok, 1);
    let rebuilt = BreakerCell::new();
    rebuilt.restore(snap);
    assert_eq!(rebuilt.ok_count(), 1, "a rebuild keeps the count");
    let _ = rebuilt.record_success(NOW);
    assert_eq!(
        rebuilt.ok_count(),
        1,
        "the FSM's success is not a served answer"
    );
}

/// The unit's own budget object is what a holder spends: a spend through the shared handle is a
#[test]
fn a_shared_budget_is_the_units_budget() {
    let unit = BreakerUnit::new();
    let dest = DestinationId::new(3);
    unit.set_budget(dest, 2);
    let held = unit.budget(dest).expect("declared");
    assert!(held.spend());
    assert_eq!(unit.budget_remaining(dest), Some(1));
    held.restore(-4);
    assert_eq!(unit.budget_remaining(dest), Some(0));
    assert!(!unit.spend_budget(dest));
    held.restore(7);
    assert_eq!(unit.budget_remaining(dest), Some(2));
    held.cap_remaining(1);
    held.restore(7);
    assert_eq!(unit.budget_remaining(dest), Some(1));
    let unlimited = LifetimeBudget::unlimited();
    unlimited.restore(7);
    assert_eq!(unlimited.remaining(), None);
}

/// `with_limits` is the path the two `limits.*` knobs take: the unit reports them back, and a
#[test]
fn with_limits_drives_the_hard_down_cooldown() {
    let unit = BreakerUnit::new().with_limits(600, 7200);
    assert_eq!(unit.hard_down_cooldown_secs(), 600);
    assert_eq!(unit.max_honored_retry_after_secs(), 7200);
    let dest = DestinationId::new(1);
    let pooled = unit.cell("pool", dest);
    assert!(unit.hard_down_all(dest, NOW));
    assert_eq!(unit.cell("", dest).cooldown_until(), NOW + 600);
    assert_eq!(pooled.cooldown_until(), NOW + 600);
}

#[test]
fn a_background_success_sample_preserves_a_probe_won_after_a_newer_cooldown() {
    let cell = BreakerCell::new();
    assert!(cell.hard_down(NOW, 1));
    let dispatch = crate::ProbeDispatch::begin();
    assert!(!cell.hard_down(NOW, 2));
    let now = NOW + 2;
    assert!(matches!(cell.acquire(now), ProbeAdmit::ProbeWon(_)));

    cell.record_background_success(now, dispatch);
    assert_eq!(cell.state(), BreakerState::HalfOpen);
    assert!(cell.probe_in_flight());
    assert_eq!(cell.outcomes_in_window(now, 1), (1, 0));
    assert_eq!(cell.ok_count(), 0);
}

/// K3 standing ruling (2950f235de): a failed recovery probe changes the active diagnostic to
/// transient. The reopened suppression is the probe's failure, no longer the stated hard-down.
#[test]
fn a_failed_half_open_probe_changes_the_stated_hard_down_to_transient() {
    let unit = BreakerUnit::new().with_limits(1, 3600);
    let dest = DestinationId::new(9);
    let pool = unit.cell("pool", dest);
    assert!(unit.hard_down_stated(dest, Some("operator detail"), NOW));
    assert!(unit.reported_hard_down("pool", dest).member_set);
    assert!(matches!(pool.acquire(NOW + 1), ProbeAdmit::ProbeWon(_)));
    let cfg = consecutive_cfg(10, 300);
    assert_eq!(
        pool.record_failure(NOW + 1, &cfg, None, 3600),
        FailureEffect::Reopened
    );
    assert!(!unit.reported_hard_down("pool", dest).member_set);

    let deadline = pool.cooldown_until();
    assert!(matches!(pool.acquire(deadline), ProbeAdmit::ProbeWon(_)));
    assert!(pool.record_success(deadline));
    assert!(!unit.reported_hard_down("pool", dest).member_set);
}

#[test]
fn a_seeded_cell_inherits_the_live_suppression_start() {
    let unit = BreakerUnit::new();
    let dest = DestinationId::new(9);
    assert!(unit.hard_down_all(dest, NOW));
    let default = unit.cell("", dest);
    let pool = unit.cell_seeded("pool", dest, |fresh| fresh.inherit_health(&default));

    assert_eq!(pool.suppressed_since(), NOW);
    assert_eq!(unit.suppressed_since(dest, NOW), Some(NOW));
}

#[test]
fn an_unknown_restored_state_is_reported_as_suppressed() {
    use crate::cell::{BreakerVerdict, CellSnapshot, DeniedBy};
    let cell = BreakerCell::new();
    let snapshot = CellSnapshot {
        state: 3,
        ..CellSnapshot::default()
    };
    cell.restore(snapshot);

    let until = u64::MAX;
    assert_eq!(cell.state(), BreakerState::Open { until });
    assert_eq!(cell.verdict(NOW), BreakerVerdict::Open { until });
    assert_eq!(cell.verdict(NOW), snapshot.verdict(NOW));
    assert!(matches!(
        cell.acquire(NOW),
        ProbeAdmit::Denied(DeniedBy::Cooling { until: u64::MAX })
    ));
}

#[test]
fn a_fresh_recovered_or_restored_ready_cell_does_not_lock_its_transition() {
    use crate::cell::{BreakerVerdict, CellSnapshot};
    use std::sync::mpsc;
    use std::time::Duration;

    let cell = BreakerCell::new();
    let assert_fast_reads = || {
        let guard = cell.transition_guard();
        std::thread::scope(|scope| {
            let (send, receive) = mpsc::channel();
            let cell = &cell;
            scope.spawn(move || {
                send.send((cell.verdict(NOW), cell.state(), cell.suppression_start(NOW)))
                    .expect("send read observations");
            });
            let observed = receive.recv_timeout(Duration::from_secs(2));
            drop(guard);
            assert_eq!(
                observed,
                Ok((BreakerVerdict::Ready, BreakerState::Closed, None))
            );
        });
    };

    assert_fast_reads();
    assert!(cell.hard_down(NOW, 30));
    assert_eq!(cell.verdict(NOW), BreakerVerdict::Open { until: NOW + 30 });
    cell.close();
    assert_fast_reads();

    cell.restore(CellSnapshot {
        cooldown_until: u64::MAX,
        ..CellSnapshot::default()
    });
    assert_eq!(cell.verdict(NOW), BreakerVerdict::Open { until: u64::MAX });
    assert_eq!(cell.verdict(u64::MAX), BreakerVerdict::Ready);
    cell.restore(CellSnapshot::default());
    assert_fast_reads();
}

#[test]
fn restore_clears_stale_outcome_window() {
    use crate::cell::CellSnapshot;

    let cfg = BreakerCfg {
        base_cooldown_secs: 10,
        max_cooldown_secs: 60,
        honor_retry_after: false,
        trip: TripConfig {
            mode: TripMode::ErrorRate,
            window_s: 60,
            threshold: 0.5,
            min_requests: 3,
            ..TripConfig::default()
        },
        bench_below_trip_threshold: false,
    };
    let cell = BreakerCell::new();
    assert!(!cell.record_failure(NOW, &cfg, None, 3600).tripped());
    assert!(!cell.record_failure(NOW, &cfg, None, 3600).tripped());
    cell.restore(CellSnapshot::default());
    assert!(
        !cell.record_failure(NOW, &cfg, None, 3600).tripped(),
        "a clean snapshot restore must clear the pre-restore outcome window"
    );
}

#[test]
fn a_soft_cooldown_keeps_fast_verdicts_for_historical_and_current_times() {
    use crate::cell::BreakerVerdict;
    use std::sync::mpsc;
    use std::time::Duration;

    let mut cfg = consecutive_cfg(10, 300);
    cfg.trip.consecutive_n = 2;
    let cell = BreakerCell::new();
    assert_eq!(
        cell.record_failure(NOW, &cfg, Some(60), 3600),
        FailureEffect::Benched
    );
    let until = NOW + 60;
    assert!(!cell.record_success(until));

    let guard = cell.transition_guard();
    std::thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        let cell = &cell;
        scope.spawn(move || {
            let observations = (
                cell.verdict(until - 1),
                cell.verdict(until),
                cell.verdict(until - 1),
                cell.suppression_start(until),
            );
            let _ = send.send(observations);
        });
        let observed = receive.recv_timeout(Duration::from_secs(2));
        drop(guard);
        assert_eq!(
            observed,
            Ok((
                BreakerVerdict::Open { until },
                BreakerVerdict::Ready,
                BreakerVerdict::Open { until },
                None,
            )),
        );
    });
}

/// THE NOT-TRUSTED HOLD (PM decision on OWNER RULING 6, B13): a far end refused as not the destination
/// configured puts its member on a self-closing hold under its own reason, with the breaker's own cooldown
/// logic but never as a fault: the member is held out of the member set that met it (another member set
/// meets it on its own dial, and is held in turn), its error count stays 0, and once the cooldown ends
/// exactly one request re-dials it (the single-flight probe). A re-dial that SERVES on a member set no
/// breaker policy grades lifts the hold.
#[test]
fn a_not_trusted_hold_holds_the_member_out_uncharged_and_closes_itself_on_a_verified_redial() {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(7);
    assert!(unit.try_admit("pool", d, NOW).is_ok(), "ready before");
    assert!(
        unit.hold_untrusted("pool", d, &BreakerCfg::default(), NOW),
        "a fresh hold"
    );
    assert!(unit.held_untrusted("pool", d), "held out as not trusted");
    assert!(
        matches!(
            unit.try_admit("pool", d, NOW + 1),
            Err(crate::LaneState::Suppressed { .. })
        ),
        "the held member is passed over"
    );
    assert!(
        !unit.held_untrusted("another", d),
        "no other member set's admission is decided by it"
    );
    assert_eq!(
        unit.lifetime(d).map(|(_, err)| err),
        Some(0),
        "a not-trusted hold is never a fault"
    );
    let later = NOW + 10_000;
    let redial = unit
        .try_admit("pool", d, later)
        .expect("the hold closes itself: its cooldown ends in one re-dial");
    let epoch = redial
        .probe_epoch
        .expect("the re-dial is the single-flight probe");
    assert!(
        matches!(
            unit.try_admit("pool", d, later),
            Err(crate::LaneState::ProbeInFlight)
        ),
        "one handshake per cooldown, not one per request"
    );
    unit.release_probe_served("pool", d, epoch);
    assert!(
        !unit.held_untrusted("pool", d),
        "a re-dial that verified lifts the hold"
    );
    assert!(
        unit.try_admit("pool", d, later)
            .is_ok_and(|admit| admit.probe_epoch.is_none()),
        "and the member is ready again"
    );
}

/// The hold on a member set a breaker policy grades: the re-dial's success, recorded as any served answer
/// is, lifts it; a re-dial refused not trusted again holds the member again with the breaker's escalated
/// cooldown, still never a fault.
#[test]
fn a_redial_refused_again_holds_longer_and_a_served_one_lifts_the_hold() {
    let cfg = BreakerCfg::default();
    let unit = BreakerUnit::new();
    let d = DestinationId::new(8);
    let cell = unit.cell("pool", d);
    assert!(unit.hold_untrusted("pool", d, &cfg, NOW));
    let first = cell.cooldown_until().saturating_sub(NOW);
    assert!(first > 0, "the hold arms a cooldown");
    let at = NOW + 10_000;
    let redial = unit.try_admit("pool", d, at).expect("one re-dial");
    assert!(redial.probe_epoch.is_some());
    assert!(
        !unit.hold_untrusted("pool", d, &cfg, at),
        "a re-dial refused again is no fresh hold"
    );
    let second = cell.cooldown_until().saturating_sub(at);
    assert!(
        second > first,
        "the cooldown escalates as the breaker's does: {first}s then {second}s"
    );
    assert_eq!(cell.err_count(), 0, "still never a fault");
    let later = at + 10_000;
    assert!(unit.try_admit("pool", d, later).is_ok());
    assert!(
        cell.record_success(later),
        "the served re-dial closes the cell"
    );
    assert!(!unit.held_untrusted("pool", d), "and lifts the hold");
}

/// A breaker trip or a hard-down on a held member replaces the hold: the member is then down for that
/// reason, no longer held as not trusted.
#[test]
fn a_fault_on_a_held_member_replaces_its_not_trusted_hold() {
    let unit = BreakerUnit::new();
    let d = DestinationId::new(9);
    assert!(unit.hold_untrusted("pool", d, &BreakerCfg::default(), NOW));
    let _ = unit.hard_down_all(d, NOW + 1);
    assert!(
        !unit.held_untrusted("pool", d),
        "a hard-down is its own reason, not the not-trusted hold"
    );
}

/// Designer 2A landing condition L1: the not-trusted hold keeps its OWN count, never the fault streak the
/// Consecutive trip reads. N holds in a row (each re-dial refused again) leave the fault streak at 0, so
/// they can never trip the breaker by another name; and a real fault after the hold is lifted starts the
/// streak from 1, not N+1.
#[test]
fn untrusted_holds_in_a_row_never_charge_the_fault_streak_the_trip_reads() {
    let cfg = BreakerCfg {
        trip: TripConfig {
            mode: TripMode::Consecutive,
            consecutive_n: 3,
            ..TripConfig::default()
        },
        ..BreakerCfg::default()
    };
    let unit = BreakerUnit::new();
    let d = DestinationId::new(10);
    let cell = unit.cell("pool", d);
    let holds = 5u32;
    assert!(holds > cfg.trip.consecutive_n);
    let mut at = NOW;
    assert!(unit.hold_untrusted("pool", d, &cfg, at), "a fresh hold");
    assert_eq!(cell.streak(), 0, "a hold is no fault: the streak stays 0");
    for n in 1..holds {
        at += 10_000;
        assert!(
            unit.try_admit("pool", d, at)
                .is_ok_and(|admit| admit.probe_epoch.is_some()),
            "the hold's cooldown ends in one re-dial, the single-flight probe"
        );
        let _ = unit.hold_untrusted("pool", d, &cfg, at);
        assert_eq!(
            cell.streak(),
            0,
            "hold {} in a row leaves the fault streak at 0",
            n + 1
        );
        assert!(unit.held_untrusted("pool", d), "still held, not tripped");
    }
    assert_eq!(cell.err_count(), 0, "never a fault");
    at += 10_000;
    let epoch = unit
        .try_admit("pool", d, at)
        .ok()
        .and_then(|admit| admit.probe_epoch)
        .expect("one re-dial after the last hold, the single-flight probe");
    unit.release_probe_served("pool", d, epoch);
    assert!(
        !unit.held_untrusted("pool", d),
        "the verified re-dial lifts the hold"
    );
    assert_eq!(cell.streak(), 0, "lifted, the fault streak is still 0");
    let effect = cell.record_failure(at + 1, &cfg, None, 0);
    assert_eq!(
        cell.streak(),
        1,
        "a real fault after a lifted hold starts the streak from 1, not {}",
        holds + 1
    );
    assert!(
        !effect.tripped(),
        "one real fault under consecutive_n = 3 does not trip: {effect:?}"
    );
}

/// docs/circuit-breaker.md "Cooldown and backoff": `target = min(base_cooldown_secs x 2^streak,
/// max_cooldown_secs)` and `cooldown = clamp(target +/- 10% jitter, max(target / 2, 1s),
/// max_cooldown_secs)`. A cell is driven to each consecutive-failure streak 0..=70 with a trip
/// threshold it cannot reach and no benching (so the streak is the only thing that moves), and the
/// cooldown it computes is checked, over many seeds, against exactly `min(B x 2^streak, M)` plus the
/// published jitter band, through the doubling rungs and the saturated ceiling.
#[test]
fn the_cooldown_target_is_exactly_base_times_two_to_the_streak_capped_at_the_ceiling() {
    for (base, max) in [
        (15u64, 120u64),
        (2, 100),
        (1, 1_000_000),
        (7, 50),
        (1_000, 10),
    ] {
        let cfg = BreakerCfg {
            base_cooldown_secs: base,
            max_cooldown_secs: max,
            honor_retry_after: false,
            trip: TripConfig {
                mode: TripMode::Consecutive,
                consecutive_n: u32::MAX,
                ..TripConfig::default()
            },
            bench_below_trip_threshold: false,
        };
        let cell = BreakerCell::new();
        for streak in 0..=70u32 {
            if streak > 0 {
                assert_eq!(
                    cell.record_failure(NOW, &cfg, None, 86_400),
                    FailureEffect::Nothing
                );
            }
            assert_eq!(cell.streak(), streak);
            let exact = (u128::from(base) << streak).min(u128::from(max));
            let target = u64::try_from(exact).unwrap();
            let jitter = (target / 10).max(1);
            let floor = (target / 2).max(1).min(max);
            let low = target.saturating_sub(jitter).max(floor);
            let high = target.saturating_add(jitter).min(max);
            let mut seen = std::collections::BTreeSet::new();
            for now in NOW..NOW + 200 {
                let cooldown = cell.compute_cooldown_with_retry_after(now, &cfg, None, 86_400);
                assert!(
                    (low..=high).contains(&cooldown),
                    "base {base}, max {max}, streak {streak}: target {target}, got {cooldown}, \
                     expected within {low}..={high}"
                );
                seen.insert(cooldown);
            }
            if target == max {
                assert!(
                    seen.iter().all(|cooldown| *cooldown <= max),
                    "base {base}, max {max}, streak {streak}: the ceiling is never exceeded"
                );
            }
        }
    }
}
