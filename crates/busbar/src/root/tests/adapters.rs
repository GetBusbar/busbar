// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::{WireFault, WireStatusClass};
use busbar_kernel_egress::ports::Disposition;

fn route_token() -> Pass<Route> {
    Pass::mint(&busbar_kernel::seal::acquire())
}

#[test]
fn carrying_a_live_budget_preserves_parallel_spends_and_refunds() {
    let retained = RetainedBreaker::new();
    let budget = retained.carried_budget("member", 1_000);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..500 {
                assert!(budget.spend());
                assert!(budget.spend());
                budget.refund();
            }
        });
        for _ in 0..1_000 {
            let carried = retained.carried_budget("member", 1_000);
            assert!(Arc::ptr_eq(&carried, &budget));
        }
    });
    assert_eq!(budget.remaining(), Some(500));
}

#[test]
fn a_transient_fault_reading_is_recorded_against_the_destination_and_suppresses_the_lane() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(14);

    let classified = breaker.classify(
        dest,
        UpstreamStatus {
            class: Some(WireStatusClass::FarEndFault),
            fault: Some(WireFault::Transient),
            code: None,
            retry_after: None,
        },
    );

    assert_eq!(
        classified.disposition,
        Disposition::TransientUpstream,
        "the walk fails over rather than relaying the refusal"
    );
    assert_eq!(
        classified.outcome,
        Outcome::Transient { retry_after: None },
        "and the destination is held responsible"
    );
    assert!(
        breaker.observe("pool", dest, classified.outcome, 0, &route_token()),
        "the outcome was recorded"
    );
    assert!(
        !breaker.ready("pool", dest, 0, &route_token()),
        "one transient fault on this ladder takes the lane down"
    );
}

#[test]
fn the_breakers_classification_never_moves_with_the_number_beside_the_fault_reading() {
    const RESERVED: &[&str] = &["alpha-status", "beta-status"];
    use busbar_contract::WireStatus;
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(21);
    let codes = [
        None,
        Some(WireStatus::new(RESERVED[0], 429)),
        Some(WireStatus::new(RESERVED[0], 503)),
        Some(WireStatus::new(RESERVED[0], 400)),
        Some(WireStatus::new(RESERVED[0], 401)),
        Some(WireStatus::new(RESERVED[0], 200)),
        Some(WireStatus::new(RESERVED[1], 14)),
    ];
    let readings = [
        (
            Some(WireStatusClass::FarEndFault),
            Some(WireFault::Transient),
        ),
        (
            Some(WireStatusClass::CallerFault),
            Some(WireFault::RateLimit),
        ),
        (Some(WireStatusClass::CallerFault), Some(WireFault::Caller)),
        (Some(WireStatusClass::CallerFault), Some(WireFault::Hard)),
        (Some(WireStatusClass::Success), Some(WireFault::Healthy)),
        (Some(WireStatusClass::FarEndFault), None),
        (None, None),
    ];
    for (class, fault) in readings {
        let at = |code| {
            breaker.classify(
                dest,
                UpstreamStatus {
                    class,
                    fault,
                    code,
                    retry_after: Some(3),
                },
            )
        };
        let baseline = at(None);
        for code in &codes {
            let got = at(code.clone());
            assert_eq!(
                (got.disposition, got.outcome, got.label),
                (baseline.disposition, baseline.outcome, baseline.label),
                "{class:?} / {fault:?} classified differently with code {code:?}"
            );
        }
    }
}

/// OWED-095 G:39 (cut-root/TESTS.tsv:494): a plane's semantic rate-limit verdict (fault reading
/// `RateLimit`, its wait, beside a number in the vendor's own numbering) drives the stored cooldown
/// ladder exactly as a rate limit recorded directly does, step for step: the same trips, streak,
/// state and window, on the seat's breaker unit. The number is never read: a 429 beside a
/// `Transient` reading is a transient fault, not a rate limit.
#[test]
fn semantic_rate_limit_preserves_the_store_ladder_without_reading_protocol_numbers() {
    use busbar_contract::WireStatus;
    let breaker = adapter(
        BreakerPolicy::new()
            .with_group("semantic", a_slow_ladder())
            .with_group("reference", a_slow_ladder())
            .with_group("generic", a_slow_ladder()),
    );
    let dest = DestinationId::new(0);
    let token = route_token();
    let start = 1_700_000_000;
    let window = a_slow_ladder().trip.window_s;
    for step in 0..8 {
        let now = start + step * 60;
        let (classified, tripped) = breaker.judge(
            "semantic",
            dest,
            UpstreamStatus {
                class: Some(WireStatusClass::CallerFault),
                fault: Some(WireFault::RateLimit),
                code: Some(WireStatus::new("vendor-numbering", 42)),
                retry_after: Some(7),
            },
            now,
            &token,
        );
        assert_eq!(
            classified.outcome,
            Outcome::RateLimit {
                retry_after: Some(7)
            },
            "step {step}: the plane's verdict is a rate limit with its wait"
        );
        let reference = breaker.observe(
            "reference",
            dest,
            Outcome::RateLimit {
                retry_after: Some(7),
            },
            now,
            &token,
        );
        assert_eq!(tripped, reference, "step {step}: the same trip");
        let (semantic, recorded) = (
            breaker.unit.cell("semantic", dest),
            breaker.unit.cell("reference", dest),
        );
        // A cell's cooldown deadline carries its own jitter (seeded by the cell), so the two
        // ladders are compared by state kind, streak and window, not by the jittered deadline.
        assert_eq!(
            (
                std::mem::discriminant(&semantic.state()),
                semantic.streak(),
                semantic.err_count(),
                semantic.outcomes_in_window(now, window)
            ),
            (
                std::mem::discriminant(&recorded.state()),
                recorded.streak(),
                recorded.err_count(),
                recorded.outcomes_in_window(now, window)
            ),
            "step {step}: the semantic verdict and a recorded rate limit keep one ladder"
        );
        assert!(
            semantic.cooldown_until() >= now + 7,
            "step {step}: the stated wait is honoured on the ladder"
        );
    }

    let (generic, _) = breaker.judge(
        "generic",
        dest,
        UpstreamStatus {
            class: Some(WireStatusClass::FarEndFault),
            fault: Some(WireFault::Transient),
            code: Some(WireStatus::new("vendor-numbering", 429)),
            retry_after: Some(7),
        },
        start,
        &token,
    );
    assert_eq!(
        generic.outcome,
        Outcome::Transient {
            retry_after: Some(7)
        },
        "a 429 beside a transient reading is no rate limit: the number is never read"
    );
}

#[test]
fn the_adapter_reads_the_fault_reading_and_never_the_class() {
    let read = |class, fault| {
        reading(&UpstreamStatus {
            class,
            fault,
            code: None,
            retry_after: None,
        })
    };
    assert_eq!(
        read(Some(WireStatusClass::CallerFault), Some(WireFault::Hard)),
        Reading::Answered(Some(WireFault::Hard))
    );
    assert_eq!(
        read(
            Some(WireStatusClass::CallerFault),
            Some(WireFault::Transient)
        ),
        Reading::Answered(Some(WireFault::Transient))
    );
    assert_eq!(
        read(Some(WireStatusClass::FarEndFault), None),
        Reading::Answered(None),
        "a framer with no fault table states no reading, and the breaker reads the caller's"
    );
    assert_eq!(
        read(None, None),
        Reading::NoAnswer,
        "neither a class nor a reading: no answer came"
    );
}

fn a_slow_ladder() -> BreakerCfg {
    BreakerCfg {
        base_cooldown_secs: 300,
        max_cooldown_secs: 600,
        trip: busbar_kernel_breaker::cfg::TripConfig {
            mode: busbar_kernel_breaker::cfg::TripMode::Consecutive,
            consecutive_n: 1,
            ..busbar_kernel_breaker::cfg::TripConfig::default()
        },
        ..BreakerCfg::default()
    }
}

fn adapter_for(pool: &str) -> BreakerAdapter {
    adapter(BreakerPolicy::new().with_group(pool, a_slow_ladder()))
}

fn adapter(policy: BreakerPolicy) -> BreakerAdapter {
    BreakerAdapter::new(BreakerUnit::new(), policy)
}

#[test]
fn a_fresh_destination_is_ready_and_admits() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(3);
    assert!(breaker.ready("pool", dest, 0, &route_token()));
    assert!(breaker.admissible(dest));
    assert_eq!(
        breaker.try_admit("pool", dest, 0),
        Ok(Admit { probe_epoch: None })
    );
}

#[test]
fn the_configured_ladder_reaches_the_unit_and_not_the_default() {
    let dest = DestinationId::new(1);
    let failure = Outcome::Transient { retry_after: None };

    let configured = adapter_for("pool");
    assert!(
        configured.observe("pool", dest, failure, 0, &route_token()),
        "the configured ladder trips on the first failure"
    );
    let under_configured = configured.cooldown_remaining("pool", dest, 0, &route_token());

    let defaulted = adapter(BreakerPolicy::new().with_group("pool", BreakerCfg::default()));
    assert!(
        !defaulted.observe("pool", dest, failure, 0, &route_token()),
        "the default ladder waits for an error rate and logs no trip on one failure"
    );
    let under_default = defaulted.cooldown_remaining("pool", dest, 0, &route_token());

    assert!(under_default > 0);
    assert!(
        under_configured > under_default * 4,
        "the cooldown came from the default ladder, not the configured one: \
         {under_configured} against {under_default}"
    );
}

#[test]
fn an_unconfigured_pool_records_nothing_rather_than_guessing() {
    let breaker = adapter(BreakerPolicy::new());
    let dest = DestinationId::new(2);

    assert!(!breaker.observe("unknown-pool", dest, Outcome::HardDown, 0, &route_token()));
    assert!(
        breaker.ready("unknown-pool", dest, 0, &route_token()),
        "nothing was recorded, so nothing tripped"
    );
}

#[test]
fn the_default_cells_ladder_does_not_stand_in_for_a_named_pool() {
    let breaker = adapter(BreakerPolicy::new().with_default_cell(a_slow_ladder()));
    let dest = DestinationId::new(5);

    assert!(
        !breaker.observe(
            "unconfigured-pool",
            dest,
            Outcome::HardDown,
            0,
            &route_token()
        ),
        "a named pool with no entry is unconfigured, whatever the default cell declared"
    );
    assert!(
        breaker.ready("unconfigured-pool", dest, 0, &route_token()),
        "nothing was recorded, so nothing tripped"
    );
}

#[test]
fn the_default_cell_takes_its_own_declared_ladder() {
    let breaker = adapter(BreakerPolicy::new().with_default_cell(a_slow_ladder()));
    let dest = DestinationId::new(4);
    assert!(breaker.observe("", dest, Outcome::HardDown, 0, &route_token()));
    assert!(breaker.cooldown_remaining("", dest, 0, &route_token()) > 0);
}

#[test]
fn a_callers_fault_reading_records_nothing() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(9);

    let out = breaker.classify(
        dest,
        UpstreamStatus {
            class: Some(WireStatusClass::CallerFault),
            fault: Some(WireFault::Caller),
            code: None,
            retry_after: None,
        },
    );
    assert_eq!(out.disposition, Disposition::ClientFault);
    assert_eq!(out.outcome, Outcome::RecordNothing);
    assert!(
        !breaker.observe("pool", dest, out.outcome, 0, &route_token()),
        "nothing recorded against the destination"
    );
    assert!(breaker.ready("pool", dest, 0, &route_token()));
}

#[test]
fn a_transient_reading_carries_the_stated_wait() {
    let breaker = adapter_for("pool");
    let out = breaker.classify(
        DestinationId::new(1),
        UpstreamStatus {
            class: Some(WireStatusClass::CallerFault),
            fault: Some(WireFault::Transient),
            code: None,
            retry_after: Some(5),
        },
    );
    assert_eq!(out.disposition, Disposition::TransientUpstream);
    assert_eq!(
        out.outcome,
        Outcome::Transient {
            retry_after: Some(5)
        }
    );
}

#[test]
fn a_hard_reading_is_hard_down() {
    let breaker = adapter_for("pool");
    let out = breaker.classify(
        DestinationId::new(2),
        UpstreamStatus {
            class: Some(WireStatusClass::CallerFault),
            fault: Some(WireFault::Hard),
            code: None,
            retry_after: Some(5),
        },
    );
    assert_eq!(out.disposition, Disposition::HardDown);
    assert_eq!(out.outcome, Outcome::HardDown);
}

#[test]
fn the_shared_labels_are_the_expected_wire_values() {
    use busbar_kernel_breaker::port::label;
    use busbar_kernel_egress::ports::disposition;

    assert_eq!(label::TRANSIENT_UPSTREAM, "transient_upstream");
    assert_eq!(label::HARD_DOWN, "hard_down");
    assert_eq!(label::CONTEXT_LENGTH, "context_length");
    assert_eq!(disposition::TRANSIENT, "transient_upstream");
    assert_eq!(disposition::HARD_DOWN, "hard_down");
    assert_eq!(disposition::CONTEXT_LENGTH, "context_length");

    assert_eq!(label::CLIENT_FAULT, "client_fault");
    assert_eq!(disposition::ATTEMPT_TIMEOUT, "attempt_timeout");
}

#[test]
fn a_probe_answer_reaches_every_cell_of_the_member() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(21);
    let t = route_token();
    assert!(breaker.observe("pool", dest, Outcome::HardDown, 0, &t));
    assert!(breaker.suppressing(dest, 0));

    breaker.probed(dest, Outcome::RecordNothing, 0, &t);
    assert!(
        breaker.suppressing(dest, 0),
        "a client fault records nothing"
    );

    breaker.probed(dest, Outcome::Success, 0, &t);
    assert!(!breaker.suppressing(dest, 0), "the probe recovered it");
    assert!(breaker.ready("pool", dest, 0, &t));
}

#[test]
fn a_served_success_on_a_configured_pool_counts_as_ok_on_its_destination() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(6);
    let t = route_token();

    assert!(!breaker.observe("pool", dest, Outcome::Success, 0, &t));
    assert!(!breaker.observe("pool", dest, Outcome::Success, 0, &t));
    assert_eq!(
        breaker.unit.lifetime(dest),
        Some((2, 0)),
        "each served success is one ok, what /stats reports"
    );

    breaker.probed(dest, Outcome::Success, 0, &t);
    assert_eq!(
        breaker.unit.lifetime(dest),
        Some((2, 0)),
        "a health probe's success is no served answer"
    );
}

#[test]
fn a_served_success_on_an_unconfigured_pool_still_counts_as_ok() {
    let breaker = adapter(BreakerPolicy::new());
    let dest = DestinationId::new(7);
    let t = route_token();

    assert!(
        !breaker.observe("unknown-pool", dest, Outcome::Success, 0, &t),
        "no policy, so nothing trips"
    );
    assert_eq!(
        breaker.unit.lifetime(dest),
        Some((1, 0)),
        "the answer was served, so it counts"
    );
    assert!(breaker.ready("unknown-pool", dest, 0, &t));
}

#[test]
fn late_attempts_count_but_only_the_current_probe_resolves_half_open() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(6);
    let token = route_token();
    let observe = |admit: Admit, outcome, now| {
        breaker.observe_attempt(
            "pool",
            dest,
            AttemptOutcome {
                outcome,
                probe_epoch: admit.probe_epoch,
                reason: None,
            },
            now,
            &token,
        )
    };
    let ordinary = breaker.try_admit("pool", dest, 0).unwrap();
    let failure = Outcome::Transient { retry_after: None };
    assert!(observe(ordinary, failure, 0));
    let cell = breaker.unit.cell("pool", dest);
    let now = cell.cooldown_until();
    let first = breaker.try_admit("pool", dest, now).unwrap();
    breaker.release_probe("pool", dest, first.probe_epoch.unwrap(), now);
    let owner = breaker.try_admit("pool", dest, now).unwrap();
    assert_ne!(first, owner);

    for late in [ordinary, first] {
        assert!(!observe(late, Outcome::Success, now));
        assert!(!observe(late, failure, now));
        assert_eq!(cell.state(), CellState::HalfOpen);
        assert!(cell.probe_in_flight());
        assert_eq!(cell.streak(), 1);
    }
    assert_eq!(cell.outcomes_in_window(now, now), (5, 3));
    assert_eq!(breaker.unit.lifetime(dest), Some((2, 3)));

    assert!(!observe(owner, failure, now));
    assert!(matches!(cell.state(), CellState::Open { until } if until > now));
    assert_eq!(cell.streak(), 2);
    let later = cell.cooldown_until();
    let next = breaker.try_admit("pool", dest, later).unwrap();
    assert!(!observe(next, Outcome::Success, later));
    assert_eq!(cell.state(), CellState::Closed);
    assert_eq!(breaker.unit.lifetime(dest), Some((3, 4)));
}

#[test]
fn a_late_requested_wait_survives_probe_recovery_and_hard_down() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(6);
    let token = route_token();
    breaker.unit.set_limits(5, 60);
    let observe = |outcome, probe_epoch, now| {
        breaker.observe_attempt(
            "pool",
            dest,
            AttemptOutcome {
                outcome,
                probe_epoch,
                reason: Some("upstream account"),
            },
            now,
            &token,
        )
    };
    let cell = breaker.unit.cell("pool", dest);
    assert!(observe(Outcome::HardDown, None, 0));
    assert!(!observe(
        Outcome::Transient {
            retry_after: Some(0)
        },
        None,
        6
    ));
    assert_eq!(cell.cooldown_until(), 5);
    assert!(!observe(
        Outcome::RateLimit {
            retry_after: Some(12)
        },
        None,
        6
    ));
    assert_eq!(cell.cooldown_until(), 18);
    let owner = breaker.try_admit("pool", dest, 18).unwrap();
    assert!(!observe(
        Outcome::RateLimit {
            retry_after: Some(600)
        },
        None,
        19
    ));
    assert_eq!(cell.state(), CellState::HalfOpen);
    assert!(!observe(Outcome::Success, owner.probe_epoch, 20));
    assert_eq!(cell.state(), CellState::Closed);
    assert_eq!(cell.cooldown_until(), 79);
    assert!(!observe(Outcome::HardDown, None, 21));
    assert_eq!(cell.state(), CellState::Open { until: 79 });
    assert_eq!(
        breaker.hard_down_reason(dest).as_deref(),
        Some("upstream account")
    );
    assert!(breaker.try_admit("pool", dest, 78).is_err());
    assert!(breaker.try_admit("pool", dest, 79).is_ok());
}

#[test]
fn reporting_tracks_each_unresolved_hard_down_and_keeps_the_last_diagnostic() {
    let breaker = adapter_for("pool");
    let dest = DestinationId::new(6);
    let token = route_token();
    breaker.unit.set_limits(5, 900);
    assert!(breaker.observe_stated(
        "pool",
        dest,
        Outcome::HardDown,
        Some("operator detail"),
        0,
        &token
    ));
    let owner = breaker.try_admit("pool", dest, 5).unwrap().probe_epoch;
    let observe = |outcome, probe_epoch| {
        breaker.observe_attempt(
            "pool",
            dest,
            AttemptOutcome {
                outcome,
                probe_epoch,
                reason: None,
            },
            6,
            &token,
        )
    };
    let failure = Outcome::RateLimit {
        retry_after: Some(90),
    };
    assert!(!observe(failure, None));
    assert!(!observe(Outcome::Success, None));
    assert!(breaker.reported_hard_down("pool", dest).pool);
    assert!(!observe(Outcome::Success, owner));
    assert_eq!(breaker.cooldown_remaining("pool", dest, 6, &token), 90);
    let partial = breaker.reported_hard_down("pool", dest);
    assert!(!partial.pool);
    assert!(partial.destination);
    assert!(breaker.reported_hard_down("fresh", dest).pool);

    breaker.probed(dest, Outcome::Success, 7, &token);
    assert!(breaker.observe("pool", dest, failure, 8, &token));
    assert!(breaker.suppressing(dest, 8));
    assert_eq!(
        breaker.reported_hard_down("pool", dest),
        ReportedHardDown::default()
    );
    assert_eq!(
        breaker.hard_down_reason(dest).as_deref(),
        Some("operator detail")
    );

    assert!(breaker.observe("pool", dest, Outcome::HardDown, 9, &token));
    assert_eq!(
        breaker.reported_hard_down("pool", dest),
        ReportedHardDown::default()
    );
}

#[test]
fn a_failed_recovery_probe_changes_the_active_diagnostic_to_transient() {
    let breaker = adapter(BreakerPolicy::new().with_default_cell(a_slow_ladder()));
    let dest = DestinationId::new(6);
    let token = route_token();
    breaker.unit.set_limits(5, 900);
    assert!(breaker.observe_stated(
        "",
        dest,
        Outcome::HardDown,
        Some("operator detail"),
        0,
        &token
    ));
    let owner = breaker.try_admit("", dest, 5).unwrap().probe_epoch;
    assert!(!breaker.observe_attempt(
        "",
        dest,
        AttemptOutcome {
            outcome: Outcome::Transient {
                retry_after: Some(900)
            },
            probe_epoch: owner,
            reason: None,
        },
        5,
        &token
    ));
    assert!(!breaker.ready("", dest, 6, &token));
    assert!(!breaker.ready("new", dest, 6, &token));
    assert_eq!(
        breaker.reported_hard_down("", dest),
        ReportedHardDown::default()
    );
    assert!(breaker.try_admit("new", dest, 6).is_err());
    assert_eq!(
        breaker.reported_hard_down("new", dest),
        ReportedHardDown::default()
    );
}

#[test]
fn a_success_without_group_policy_counts_and_returns_an_inherited_probe() {
    let breaker = adapter(BreakerPolicy::new().with_default_cell(a_slow_ladder()));
    let dest = DestinationId::new(6);
    let token = route_token();
    assert!(breaker.observe("", dest, Outcome::HardDown, 0, &token));
    let now = breaker.unit.hard_down_cooldown_secs();
    let owner = breaker.try_admit("other", dest, now).unwrap();
    assert!(owner.probe_epoch.is_some());
    assert!(!breaker.observe_attempt(
        "other",
        dest,
        AttemptOutcome {
            outcome: Outcome::Success,
            probe_epoch: owner.probe_epoch,
            reason: None
        },
        now,
        &token,
    ));
    assert_eq!(breaker.unit.lifetime(dest), Some((1, 0)));
    assert!(breaker.try_admit("other", dest, now).is_ok());
}
