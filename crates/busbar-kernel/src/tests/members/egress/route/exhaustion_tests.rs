// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::harness::{ok_frames, Health, Script};
use super::{member, Node, Routed};
use busbar_contract::caps::Pass;
use busbar_contract::dest::DestinationId;
use busbar_kernel_egress::exhaustion::AT_CAPACITY_RETRY_AFTER_SECS;
use busbar_kernel_egress::member_set::OnExhausted;
use busbar_kernel_egress::wire::{DETAIL_OVERLOADED, KIND_OVERLOADED, STATUS_SERVICE_UNAVAILABLE};

fn exhausted_pool(n: usize, cooldowns: &[u64]) -> Node {
    let lanes: Vec<&'static str> = ["a", "b", "c", "d"][..n].to_vec();
    let mut node = Node::with_lanes(&lanes);
    node.pool(
        "primary",
        (0..n)
            .map(|d| member(DestinationId::new(d as u64), ["a", "b", "c", "d"][d]))
            .collect(),
    );
    for (d, cooldown) in cooldowns.iter().enumerate() {
        node.breaker.set(
            DestinationId::new(d as u64),
            Health {
                cooldown: *cooldown,
                ..Health::default()
            },
        );
    }
    node
}

#[test]
fn the_default_terminal_is_the_shed_and_it_says_the_words_that_shipped() {
    let node = exhausted_pool(2, &[30, 45]);
    let shed = node.walker("primary").shed();
    assert_eq!(shed.status, STATUS_SERVICE_UNAVAILABLE);
    assert_eq!(shed.kind, KIND_OVERLOADED);
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert!(!shed.gate_rejected);
}

#[test]
fn the_shed_advertises_the_soonest_genuine_cooldown() {
    let node = exhausted_pool(3, &[90, 30, 60]);
    assert_eq!(
        node.walker("primary").shed().retry_after_secs,
        Some(30),
        "the client should come back when the first benched member is due to be probed"
    );
}

#[test]
fn a_member_that_is_merely_busy_does_not_mask_a_sibling_in_a_long_cooldown() {
    let mut node = exhausted_pool(2, &[600, 0]);

    node.capacity.set_ceiling(DestinationId::new(1), 1);
    let held = node.capacity.saturate(DestinationId::new(1));
    node.tune("primary", |pool| pool.on_exhausted = OnExhausted::Status503);

    assert_eq!(node.walker("primary").shed().retry_after_secs, Some(600));
    drop(held);
}

#[test]
fn a_purely_saturated_pool_gets_the_floor_and_never_the_bare_one_second() {
    let mut node = Node::with_lanes(&["a", "b"]);
    node.pool(
        "primary",
        vec![
            member(DestinationId::new(0), "a"),
            member(DestinationId::new(1), "b"),
        ],
    );
    node.capacity.set_ceiling(DestinationId::new(0), 1);
    node.capacity.set_ceiling(DestinationId::new(1), 1);
    let held: Vec<_> = (0..2)
        .map(|d| node.capacity.saturate(DestinationId::new(d as u64)))
        .collect();

    assert_eq!(
        node.walker("primary").shed().retry_after_secs,
        Some(AT_CAPACITY_RETRY_AFTER_SECS),
        "a bare one second reads as retry immediately, which just re-collides with the saturation"
    );
    assert_eq!(AT_CAPACITY_RETRY_AFTER_SECS, 2);
    assert_eq!(
        node.route("primary").shed().map(|r| r.retry_after),
        Some(Some(2)),
        "and the far end hands the same wait on"
    );
    drop(held);
}

#[test]
fn an_empty_candidate_set_gets_the_floor_too() {
    let node = Node::with_lanes(&[]);
    let token = Pass::<busbar_contract::caps::Route>::mint(&crate::seal::acquire());
    let wait = busbar_kernel_egress::exhaustion::retry_after_secs(
        node.breaker.as_ref(),
        &[],
        "unknown-pool",
        node.clock.now_secs(),
        &token,
    );
    assert_eq!(
        wait, AT_CAPACITY_RETRY_AFTER_SECS,
        "an empty set is where least is known about when a slot frees, so it gets the honest floor"
    );
}

#[test]
fn a_pool_with_no_members_at_all_refuses() {
    let mut node = Node::with_lanes(&[]);
    node.pool("primary", Vec::new());
    let shed = node.walker("primary").shed();
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert_eq!(shed.retry_after_secs, None);
}

fn spill_node() -> Node {
    let mut node = Node::with_lanes(&["a", "b"]);
    node.pool("primary", vec![member(DestinationId::new(0), "a")]);
    node.pool("overflow", vec![member(DestinationId::new(1), "b")]);
    node.tune("primary", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("overflow".to_string());
    });
    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 60,
            ..Health::default()
        },
    );
    node.conns.script("b", Script::Frames(ok_frames()));
    node
}

#[test]
fn a_spill_reaches_the_other_pools_healthy_member() {
    let node = spill_node();
    let taken = node.walker("primary").take();
    assert_eq!(taken.member.destination, DestinationId::new(1));
    assert_eq!(taken.set, "overflow");
    assert!(taken.degraded, "a spill's dispatch is a degraded one");
    drop(taken);

    let outcome = node.route("primary");
    match outcome {
        Routed::Delivered(delivered) => {
            assert_eq!(delivered.destination, DestinationId::new(1));
            assert_eq!(
                delivered.pool, "overflow",
                "the outcome is recorded against the pool that actually served it"
            );
        }
        other => panic!("expected the spill to serve, got {other:?}"),
    }
    assert_eq!(
        node.breaker.outcomes("overflow", DestinationId::new(1)),
        vec![busbar_kernel_egress::ports::Outcome::Success]
    );
}

#[test]
fn a_transport_error_on_a_spill_hop_emits_the_primary_hops_failure_and_failover_series() {
    use busbar_contract::conn::ConnError;
    use busbar_kernel_egress::ports::{disposition, net};

    let mut primary = Node::with_lanes(&["a"]);
    primary.pool("primary", vec![member(DestinationId::new(0), "a")]);
    primary
        .conns
        .script("a", Script::DialError(ConnError::Refused));
    let _ = primary.route("primary");
    let primary_failures = primary.telemetry.failures.lock().unwrap().clone();
    let primary_failovers = primary.telemetry.failovers.lock().unwrap().clone();
    assert!(
        !primary_failures.is_empty(),
        "the primary hop counts its failure"
    );
    assert!(primary_failures.iter().all(|f| *f
        == (
            "primary".to_string(),
            DestinationId::new(0),
            disposition::TRANSIENT
        )));
    assert!(primary_failovers
        .iter()
        .all(|f| *f == ("primary".to_string(), net::CONNECT)));
    assert_eq!(primary_failovers.len(), primary_failures.len());

    let node = spill_node();
    node.conns
        .script("b", Script::DialError(ConnError::Refused));
    let _ = node.route("primary");
    let failures = node.telemetry.failures.lock().unwrap().clone();
    let failovers = node.telemetry.failovers.lock().unwrap().clone();
    assert!(
        !failures.is_empty(),
        "a refused dial on the spill hop counts an upstream failure"
    );
    assert!(
        failures.iter().all(|f| *f
            == (
                "overflow".to_string(),
                DestinationId::new(1),
                disposition::TRANSIENT
            )),
        "the spill hop's failure carries the primary hop's disposition: {failures:?}"
    );
    assert_eq!(
        failovers.len(),
        failures.len(),
        "and each failure is followed by its failover: {failovers:?}"
    );
    assert!(
        failovers
            .iter()
            .all(|f| *f == ("overflow".to_string(), net::CONNECT)),
        "with the primary hop's connect reason: {failovers:?}"
    );
}

#[test]
fn a_spill_hop_honors_its_members_attempt_timeout_override() {
    let mut node = Node::with_lanes(&["a", "b"]);
    node.pool("primary", vec![member(DestinationId::new(0), "a")]);
    let mut spare = member(DestinationId::new(1), "b");
    spare.attempt_timeout_ms = Some(500);
    node.pool("overflow", vec![spare]);
    node.tune("primary", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("overflow".to_string());
    });
    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 60,
            ..Health::default()
        },
    );
    node.conns.script("b", Script::Hang);
    let started = node.clock.now_millis();

    let _ = node.route("primary");

    let elapsed = node.clock.now_millis() - started;
    assert!(
        elapsed < u128::from(node.timeout_secs * 1000),
        "the member's 500 ms cap, not the walk's budget, ends the degraded attempt: {elapsed} ms"
    );
    let failures = node.telemetry.failures.lock().unwrap().clone();
    assert!(!failures.is_empty(), "the hung spill attempt is counted");
    assert!(
        failures.iter().all(|f| *f
            == (
                "overflow".to_string(),
                DestinationId::new(1),
                busbar_kernel_egress::ports::disposition::ATTEMPT_TIMEOUT
            )),
        "the degraded attempt ended under the member's own attempt_timeout_ms: {failures:?}"
    );
}

#[test]
fn a_spill_that_comes_back_round_terminates() {
    let mut node = spill_node();

    node.tune("overflow", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("primary".to_string());
    });
    node.breaker.set(
        DestinationId::new(1),
        Health {
            cooldown: 90,
            ..Health::default()
        },
    );

    let shed = node.walker("primary").shed();
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
}

#[test]
fn a_spill_at_an_unconfigured_pool_refuses_with_the_floor() {
    let mut node = spill_node();
    node.tune("primary", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("nowhere".to_string());
    });

    assert_eq!(
        node.walker("primary").shed().retry_after_secs,
        Some(AT_CAPACITY_RETRY_AFTER_SECS)
    );
}

#[test]
fn a_spill_applies_the_target_pools_own_blocklist() {
    let mut node = Node::with_lanes(&["a", "b", "c"]);
    node.pool("primary", vec![member(DestinationId::new(0), "a")]);
    node.pool(
        "overflow",
        vec![
            member(DestinationId::new(1), "b"),
            member(DestinationId::new(2), "c"),
        ],
    );
    node.tune("primary", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("overflow".to_string());
    });

    node.tune("overflow", |p| {
        p.set_failover(busbar_kernel_egress::Failover {
            exclusions: vec!["b".to_string()],
            ..p.failover().clone()
        });
    });
    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 60,
            ..Health::default()
        },
    );
    node.conns.script("b", Script::Frames(ok_frames()));
    node.conns.script("c", Script::Frames(ok_frames()));

    let outcome = node.route("primary");
    assert!(
        matches!(&outcome, Routed::Delivered(d) if d.destination == DestinationId::new(2)),
        "the blocklisted member must be unreachable through the spill: {outcome:?}"
    );
}

fn excluded_primary_spill_node() -> Node {
    let mut node = spill_node();
    node.breaker.set(DestinationId::new(0), Health::default());
    node.tune("primary", |p| {
        p.set_failover(busbar_kernel_egress::Failover {
            exclusions: vec!["a".to_string()],
            ..p.failover().clone()
        });
    });
    node
}

#[test]
fn a_fully_blocklisted_primary_spills_to_its_configured_overflow_pool() {
    let node = excluded_primary_spill_node();
    let taken = node.walker("primary").take();
    assert_eq!(taken.member.destination, DestinationId::new(1));
    assert_eq!(taken.set, "overflow");
    assert!(taken.degraded);
}

#[test]
fn a_fully_blocklisted_primary_honors_a_shaping_veto_before_spilling() {
    let node = excluded_primary_spill_node();
    let shed = node
        .walker("primary")
        .shaped(Restrict(vec![DestinationId::new(1)]))
        .shed();
    assert_eq!(shed, busbar_kernel_egress::wire::Shed::restrict_no_lane());
}

#[test]
fn a_spill_carries_the_deadline_across_the_hop() {
    let node = spill_node();
    let mut walker = node.walker("primary");
    node.clock.advance_secs(node.timeout_secs + 1);
    assert_eq!(
        walker.shed().detail,
        busbar_kernel_egress::wire::DETAIL_REQUEST_TIMEOUT,
        "a spill is not a fresh request"
    );
}

fn least_bad_node() -> Node {
    let mut node = Node::with_lanes(&["a", "b", "c"]);
    node.pool(
        "primary",
        vec![
            member(DestinationId::new(0), "a"),
            member(DestinationId::new(1), "b"),
            member(DestinationId::new(2), "c"),
        ],
    );
    node.tune("primary", |p| p.on_exhausted = OnExhausted::LeastBad);
    for lane in ["a", "b", "c"] {
        node.conns.script(lane, Script::Frames(ok_frames()));
    }
    node
}

#[test]
fn the_last_resort_takes_the_soonest_cooldown() {
    let node = least_bad_node();
    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 300,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(1),
        Health {
            cooldown: 10,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(2),
        Health {
            cooldown: 120,
            ..Health::default()
        },
    );

    let taken = node.walker("primary").take();
    assert_eq!(taken.member.destination, DestinationId::new(1), "{taken:?}");
    assert!(
        taken.degraded,
        "the last resort's dispatch is a degraded one"
    );
}

#[test]
fn the_last_resort_ranks_only_usable_members() {
    let node = least_bad_node();

    node.breaker.set(
        DestinationId::new(0),
        Health {
            dead: true,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(1),
        Health {
            cooldown: 10,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(2),
        Health {
            cooldown: 120,
            ..Health::default()
        },
    );

    let taken = node.walker("primary").take();
    assert_eq!(taken.member.destination, DestinationId::new(1), "{taken:?}");
    assert!(
        taken.degraded,
        "the last resort's dispatch is a degraded one"
    );
}

#[test]
fn the_last_resort_skips_a_saturated_best_member_for_a_free_sibling() {
    let node = least_bad_node();
    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 10,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(1),
        Health {
            cooldown: 20,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(2),
        Health {
            cooldown: 30,
            ..Health::default()
        },
    );
    node.capacity.set_ceiling(DestinationId::new(0), 1);
    let held = node.capacity.saturate(DestinationId::new(0));

    let taken = node.walker("primary").take();
    assert_eq!(
        taken.member.destination,
        DestinationId::new(1),
        "refusing because the single best member is momentarily busy defeats the whole point"
    );
    drop(taken);
    drop(held);
}

#[test]
fn the_last_resort_never_reaches_a_blocklisted_member() {
    let mut node = least_bad_node();
    node.tune("primary", |p| {
        p.set_failover(busbar_kernel_egress::Failover {
            exclusions: vec!["b".to_string()],
            ..p.failover().clone()
        });
    });
    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 300,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(1),
        Health {
            cooldown: 10,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(2),
        Health {
            cooldown: 120,
            ..Health::default()
        },
    );

    let taken = node.walker("primary").take();
    assert_eq!(
        taken.member.destination,
        DestinationId::new(2),
        "the blocklist is applied before anything reads the membership: {taken:?}"
    );
}

#[test]
fn the_last_resort_owns_no_probe() {
    let node = least_bad_node();

    for d in 0..3 {
        node.breaker.set(
            DestinationId::new(d as u64),
            Health {
                cooldown: 10,
                offers_probe: Some(7),
                probe_in_flight: true,
                ..Health::default()
            },
        );
    }

    for lane in ["a", "b", "c"] {
        node.conns
            .script(lane, Script::Frames(super::walk_tests::answer(200)));
    }
    let taken = node.walker("primary").take();
    assert!(taken.degraded, "the fixture must reach the last resort");
    assert_eq!(taken.probe, None, "the bypass owns no probe");
    drop(taken);
    let Routed::Delivered(served) = node.route("primary") else {
        panic!("the last resort must dispatch despite the peer's probe");
    };
    assert_eq!(served.status, ok_200());
    assert!(
        node.breaker.probe_releases().is_empty(),
        "the one documented breaker bypass owns no probe and so can never release one"
    );
}

#[test]
fn the_last_resort_sheds_when_every_member_is_saturated() {
    let node = least_bad_node();
    for d in 0..3 {
        node.breaker.set(
            DestinationId::new(d as u64),
            Health {
                cooldown: 10,
                ..Health::default()
            },
        );
        node.capacity.set_ceiling(DestinationId::new(d as u64), 1);
    }
    let held: Vec<_> = (0..3)
        .map(|d| node.capacity.saturate(DestinationId::new(d as u64)))
        .collect();

    let shed = node.walker("primary").shed();
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert_eq!(shed.retry_after_secs, Some(10));
    drop(held);
}

use busbar_kernel_breaker::cfg::BreakerCfg;
use busbar_kernel_egress::ports::{Breaker, Outcome, Permit};
use busbar_kernel_egress::walk::Step;

use super::walk_tests::{answer, ok_200, real_egress, route_over, RealBreaker};
use super::STREAM_CEILING_SECS;

fn saturated(node: &Node, lane: DestinationId) -> Permit {
    node.capacity.set_ceiling(lane, 1);
    node.capacity.saturate(lane)
}

#[test]
fn least_bad_still_serves_the_only_member_after_it_was_tried() {
    let solo = DestinationId::new(0);
    let mut node = Node::with_lanes(&["a"]);
    node.pool("ps", vec![member(solo, "solo")]);
    node.tune("ps", |p| p.on_exhausted = OnExhausted::LeastBad);
    node.conns.script("a", Script::Frames(answer(200)));
    let real = RealBreaker::new();
    let _ = real.cell("ps", solo).hard_down(node.clock.now_secs(), 30);

    let outcome = route_over(&node, &real_egress(&node, &real), "ps");

    assert!(
        matches!(&outcome, Routed::Delivered(d) if d.destination == solo && d.status == ok_200()),
        "least_bad must still override the Open breaker for a non-excluded member: {outcome:?}"
    );
}

#[test]
fn test_forward_once_records_success_and_spends_budget() {
    let lane = DestinationId::new(0);
    let mut node = Node::with_lanes(&["a"]);
    node.pool("leastbad", vec![member(lane, "lane0")]);
    node.tune("leastbad", |p| p.on_exhausted = OnExhausted::LeastBad);
    node.conns.script("a", Script::Frames(answer(200)));
    let real = RealBreaker::new();
    real.unit.set_budget(lane, 2);
    let now = node.clock.now_secs();
    let cell = real.cell("leastbad", lane);
    for _ in 0..5 {
        let _ = cell.record_failure(now, &BreakerCfg::default(), None, 3_600);
    }
    let _ = cell.hard_down(now, 600);
    assert_eq!(cell.err_count(), 5, "precondition: five failures");
    assert_eq!(
        cell.outcomes_in_window(now, 60),
        (5, 5),
        "precondition: no success yet"
    );
    assert_eq!(
        real.unit.budget_remaining(lane),
        Some(2),
        "precondition: budget 2"
    );

    let outcome = route_over(&node, &real_egress(&node, &real), "leastbad");

    assert!(
        matches!(&outcome, Routed::Delivered(d) if d.status == ok_200()),
        "least_bad serves the 2xx: {outcome:?}"
    );
    assert_eq!(real.outcomes("leastbad", lane), vec![Outcome::Success]);
    assert_eq!(
        cell.outcomes_in_window(now, 60),
        (6, 5),
        "the degraded 2xx records a success against the lane"
    );
    assert_eq!(cell.err_count(), 5);
    assert_eq!(
        real.unit.budget_remaining(lane),
        Some(1),
        "the degraded 2xx spends one unit of the lane's budget"
    );
}

#[test]
fn a_black_holed_stream_send_on_the_degraded_walk_times_out_at_the_ceiling() {
    let lane = DestinationId::new(0);
    let mut node = Node::with_lanes(&["a"]);
    node.pool("p", vec![member(lane, "gpt-4o")]);
    node.tune("p", |p| p.on_exhausted = OnExhausted::LeastBad);
    node.wants_stream = true;
    node.conns.script("a", Script::Hang);
    let real = RealBreaker::new();
    let _ = real.cell("p", lane).hard_down(node.clock.now_secs(), 300);
    let started = node.clock.now_millis();

    let outcome = route_over(&node, &real_egress(&node, &real), "p");

    // The stream ceiling bounds the whole streamed send, the wait for its headers included, and
    // nothing waits past the walk's budget (far_end.rs, "Deadlines"): this ceiling is past the
    // budget, so the budget is what ends it. A shorter ceiling ends it first (deadline_tests).
    let walk_budget_ms = node.timeout_secs * 1000;
    assert!(walk_budget_ms < STREAM_CEILING_SECS * 1000);
    assert_eq!(
        node.clock.now_millis() - started,
        u128::from(walk_budget_ms),
        "the degraded stream send's headers resolve at the walk's budget, never past it"
    );
    assert_eq!(
        outcome.shed().map(|r| r.status),
        Some(u32::from(STATUS_SERVICE_UNAVAILABLE)),
        "black-holed headers on the degraded walk are an upstream failure: {outcome:?}"
    );
    assert_eq!(
        real.outcomes("p", lane),
        vec![Outcome::Transient { retry_after: None }]
    );
    assert_eq!(
        real.cell("p", lane).err_count(),
        1,
        "the degraded-path ceiling expiry records the breaker transient"
    );
}

fn spill_world(lanes: &[&'static str], primary: usize) -> Node {
    let mut node = Node::with_lanes(lanes);
    node.timeout_secs = 300;
    let members = |range: std::ops::Range<usize>| {
        range
            .map(|i| member(DestinationId::new(i as u64), lanes[i]))
            .collect::<Vec<_>>()
    };
    node.pool("primary", members(0..primary));
    node.pool("overflow", members(primary..lanes.len()));
    node.tune("primary", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("overflow".to_string());
    });
    for lane in lanes {
        node.conns.script(lane, Script::Frames(answer(200)));
    }
    node
}

#[test]
fn at_capacity_fallback_spills_to_fast_member() {
    let (slow, fast) = (DestinationId::new(0), DestinationId::new(1));
    let node = spill_world(&["a", "b"], 1);
    let _held = saturated(&node, slow);
    let started = node.clock.now_millis();

    let outcome = node.route("primary");

    assert!(
        matches!(&outcome, Routed::Delivered(d)
            if d.pool == "overflow" && d.destination == fast && d.status == ok_200()),
        "a saturated primary must spill to the fast overflow pool and be served: {outcome:?}"
    );
    assert_eq!(
        node.clock.now_millis() - started,
        0,
        "spilled at once, never parked"
    );
    assert_eq!(
        node.breaker.outcomes("overflow", fast),
        vec![Outcome::Success],
        "the fast overflow member serves the spilled request"
    );
    assert!(
        node.breaker.outcomes("primary", slow).is_empty(),
        "the saturated primary never serializes the request"
    );
    assert_eq!(node.conns.dialled(), vec!["b".to_string()]);
}

#[test]
fn at_capacity_bounded_burst_all_spill_not_serialized() {
    const N: usize = 4;
    let (slow, fast) = (DestinationId::new(0), DestinationId::new(1));
    let node = spill_world(&["a", "b"], 1);
    node.capacity.set_ceiling(fast, 20);
    node.conns.script(
        "b",
        Script::Drip {
            replies: answer(200),
            step_ms: 100,
            complete: true,
        },
    );
    let _held = saturated(&node, slow);
    let egress = node.egress();
    let started = node.clock.now_millis();

    let burst = node.run(futures::future::join_all(
        (0..N).map(|_| node.route_on(&egress, "primary", |_, _| {})),
    ));

    for outcome in &burst {
        assert!(
            matches!(outcome, Routed::Delivered(d)
                if d.pool == "overflow" && d.destination == fast && d.status == ok_200()),
            "every request in the burst is served by the overflow pool, not queued: {outcome:?}"
        );
    }
    assert_eq!(
        node.clock.now_millis() - started,
        200,
        "the {N} spilled requests ran in parallel, not one after another"
    );
    assert_eq!(
        node.breaker.outcomes("overflow", fast),
        vec![Outcome::Success; N]
    );
    assert!(
        node.breaker.outcomes("primary", slow).is_empty(),
        "the single saturated slot served none of them"
    );
    assert_eq!(node.conns.dialled(), vec!["b".to_string(); N]);
}

#[test]
fn at_capacity_all_members_busy_two_member_pool_spills() {
    let (a, b, fast) = (
        DestinationId::new(0),
        DestinationId::new(1),
        DestinationId::new(2),
    );
    let node = spill_world(&["a", "b", "c"], 2);
    let _held = [saturated(&node, a), saturated(&node, b)];
    let started = node.clock.now_millis();

    let outcome = node.route("primary");

    assert!(
        matches!(&outcome, Routed::Delivered(d)
            if d.pool == "overflow" && d.destination == fast && d.status == ok_200()),
        "with every member at capacity the pool is exhausted and must spill: {outcome:?}"
    );
    assert_eq!(node.clock.now_millis() - started, 0, "spilled at once");
    assert_eq!(
        node.breaker.outcomes("overflow", fast),
        vec![Outcome::Success]
    );
    assert!(node.breaker.outcomes("primary", a).is_empty());
    assert!(node.breaker.outcomes("primary", b).is_empty());
    assert_eq!(node.conns.dialled(), vec!["c".to_string()]);
}

#[test]
fn at_capacity_fallback_chain_spills_through_to_third_pool() {
    let (a, b, c) = (
        DestinationId::new(0),
        DestinationId::new(1),
        DestinationId::new(2),
    );
    let mut node = Node::with_lanes(&["a", "b", "c"]);
    node.timeout_secs = 300;
    node.pool("pa", vec![member(a, "a")]);
    node.pool("pb", vec![member(b, "b")]);
    node.pool("pc", vec![member(c, "c")]);
    node.tune("pa", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("pb".to_string());
    });
    node.tune("pb", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("pc".to_string());
    });
    for lane in ["a", "b", "c"] {
        node.conns.script(lane, Script::Frames(answer(200)));
    }
    let _held = [saturated(&node, a), saturated(&node, b)];

    let outcome = node.route("pa");

    assert!(
        matches!(&outcome, Routed::Delivered(d)
            if d.pool == "pc" && d.destination == c && d.status == ok_200()),
        "A to B to C: the at-capacity signal cascades to the fast pool: {outcome:?}"
    );
    assert_eq!(node.breaker.outcomes("pc", c), vec![Outcome::Success]);
    assert!(node.breaker.outcomes("pa", a).is_empty());
    assert!(node.breaker.outcomes("pb", b).is_empty());
    assert_eq!(node.conns.dialled(), vec!["c".to_string()]);
}

#[test]
fn at_capacity_self_referential_fallback_stays_503() {
    let busy = DestinationId::new(0);
    let mut node = Node::with_lanes(&["a"]);
    node.timeout_secs = 300;
    node.pool("loop", vec![member(busy, "busy")]);
    node.tune("loop", |p| {
        p.on_exhausted = OnExhausted::FallbackMemberSet("loop".to_string());
    });
    let _held = saturated(&node, busy);

    let shed = node.walker("loop").shed();
    assert_eq!(shed.status, STATUS_SERVICE_UNAVAILABLE);
    assert_eq!(shed.detail, DETAIL_OVERLOADED);

    let started = node.clock.now_millis();
    let outcome = node.route("loop");
    assert_eq!(
        outcome.shed(),
        Some(&super::Refusal {
            status: u32::from(STATUS_SERVICE_UNAVAILABLE),
            retry_after: Some(2),
        }),
        "a self-referential fallback stops at the loop guard with 503: {outcome:?}"
    );
    assert_eq!(node.clock.now_millis() - started, 0, "never parked");
    assert_eq!(*node.telemetry.queue_parks.lock().unwrap(), 0);
    assert!(node.conns.dialled().is_empty(), "never dispatched");
}

#[test]
fn at_capacity_fallback_to_also_exhausted_pool_cascades_to_503() {
    let (primary, overflow) = (DestinationId::new(0), DestinationId::new(1));
    let node = spill_world(&["a", "b"], 1);
    let _held = [saturated(&node, primary), saturated(&node, overflow)];
    let started = node.clock.now_millis();

    let outcome = node.route("primary");

    assert_eq!(
        outcome.shed(),
        Some(&super::Refusal {
            status: u32::from(STATUS_SERVICE_UNAVAILABLE),
            retry_after: Some(2),
        }),
        "spilling into an also-at-capacity pool cascades to a 503 shed: {outcome:?}"
    );
    assert_eq!(node.clock.now_millis() - started, 0, "shed, not queued");
    assert!(node.conns.dialled().is_empty());
}

#[test]
fn bug1_witness_fallback_spills_served_by_fallback_not_primary() {
    let (primary, spare) = (DestinationId::new(0), DestinationId::new(1));
    let mut node = spill_world(&["a", "b"], 1);
    node.timeout_secs = 2;
    node.capacity.set_ceiling(primary, 1);
    node.capacity.saturate_until_waited(primary);

    let outcome = node.route("primary");

    assert!(
        matches!(&outcome, Routed::Delivered(d)
            if d.pool == "overflow" && d.destination == spare && d.status == ok_200()),
        "fallback_pool with an eligible fallback must SPILL, not shed: {outcome:?}"
    );
    assert!(
        node.breaker.outcomes("primary", primary).is_empty(),
        "the at-capacity primary must serve ZERO: never park-then-serve the primary"
    );
    assert_eq!(
        node.breaker.outcomes("overflow", spare),
        vec![Outcome::Success],
        "the eligible fallback serves exactly the one spilled request"
    );
    assert_eq!(*node.telemetry.queue_parks.lock().unwrap(), 0);
}

#[test]
fn budget_contract_holds_under_full_saturation_for_every_policy() {
    for (policy, waited_ms) in [
        (OnExhausted::Status503, 0_u64),
        (OnExhausted::LeastBad, 0),
        (OnExhausted::Queue { max_ms: 50 }, 50),
        (OnExhausted::FallbackMemberSet("overflow".to_string()), 0),
    ] {
        let (busy, overflow) = (DestinationId::new(0), DestinationId::new(1));
        let mut node = spill_world(&["a", "b"], 1);
        node.timeout_secs = 2;
        node.tune("primary", |p| p.on_exhausted = policy.clone());
        let _held = [saturated(&node, busy), saturated(&node, overflow)];
        let started = node.clock.now_millis();

        let outcome = node.route("primary");

        let elapsed = node.clock.now_millis() - started;
        assert_eq!(
            outcome.shed(),
            Some(&super::Refusal {
                status: u32::from(STATUS_SERVICE_UNAVAILABLE),
                retry_after: Some(2),
            }),
            "a fully-saturated pool sheds 503 under {policy:?}: {outcome:?}"
        );
        assert!(
            elapsed <= u128::from(node.timeout_secs * 1000),
            "ingress to disposition {elapsed} ms exceeded the failover budget for {policy:?}"
        );
        assert_eq!(elapsed, u128::from(waited_ms), "{policy:?}");
        assert!(node.conns.dialled().is_empty(), "{policy:?}");
        assert_eq!(*node.telemetry.queue_depth.lock().unwrap(), 0, "{policy:?}");
    }
}

const FAILOVER_SECS: u64 = 2;

const LANES: [&str; 9] = ["l0", "l1", "l2", "l3", "l4", "l5", "l6", "l7", "l8"];

/// A member's breaker cell at the decision.
#[derive(Clone, Copy, Debug)]
enum CellAt {
    Closed,
    /// Open, its cooldown a day away.
    OpenActive,
    /// Open, its cooldown passed: probe-winnable.
    OpenExpired,
    /// A peer holds the recovery probe.
    HalfOpen,
}

/// A member's concurrency.
#[derive(Clone, Copy, Debug)]
enum CapAt {
    Unbounded,
    /// Bounded, with a free slot.
    BoundedFree(usize),
    /// One slot, held for the whole case.
    Saturated,
}

#[derive(Clone, Copy, Debug)]
struct LaneAt {
    dead: bool,
    budget_out: bool,
    cell: CellAt,
    cap: CapAt,
}

#[derive(Clone, Copy, Debug)]
enum PolicyAt {
    Reject,
    LeastBad,
    Fallback,
    Queue(u64),
}

#[derive(Clone, Debug)]
struct World {
    primary: Vec<LaneAt>,
    fallback: Vec<LaneAt>,
    policy: PolicyAt,
}

struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn lane(&mut self) -> LaneAt {
        LaneAt {
            dead: self.below(2) == 1,
            budget_out: self.below(2) == 1,
            cell: match self.below(4) {
                0 => CellAt::Closed,
                1 => CellAt::OpenActive,
                2 => CellAt::OpenExpired,
                _ => CellAt::HalfOpen,
            },
            cap: match self.below(3) {
                0 => CapAt::Unbounded,
                1 => CapAt::BoundedFree(1 + self.below(8) as usize),
                _ => CapAt::Saturated,
            },
        }
    }

    fn world(&mut self) -> World {
        let primary = (0..1 + self.below(5)).map(|_| self.lane()).collect();
        let fallback = (0..1 + self.below(4)).map(|_| self.lane()).collect();
        let policy = match self.below(4) {
            0 => PolicyAt::Reject,
            1 => PolicyAt::LeastBad,
            2 => PolicyAt::Fallback,
            _ => PolicyAt::Queue(5 + self.below(46)),
        };
        World {
            primary,
            fallback,
            policy,
        }
    }
}

fn run_world(world: &World) -> &'static str {
    let p = world.primary.len();
    let total = p + world.fallback.len();
    let spills = matches!(world.policy, PolicyAt::Fallback);
    let id = |i: usize| DestinationId::new(i as u64);

    let mut node = Node::with_lanes(&LANES[..total]);
    node.timeout_secs = FAILOVER_SECS;
    node.pool("primary", (0..p).map(|i| member(id(i), LANES[i])).collect());
    if spills {
        node.pool(
            "fallback",
            (p..total).map(|i| member(id(i), LANES[i])).collect(),
        );
    }
    node.tune("primary", |pool| {
        pool.on_exhausted = match world.policy {
            PolicyAt::Reject => OnExhausted::Status503,
            PolicyAt::LeastBad => OnExhausted::LeastBad,
            PolicyAt::Fallback => OnExhausted::FallbackMemberSet("fallback".to_string()),
            PolicyAt::Queue(max_ms) => OnExhausted::Queue { max_ms },
        };
    });
    for lane in &LANES[..total] {
        node.conns.script(lane, Script::Frames(answer(200)));
    }

    let real = RealBreaker::new();
    let now = node.clock.now_secs();
    let mut held = Vec::new();
    for (i, lane) in world.primary.iter().chain(&world.fallback).enumerate() {
        let d = id(i);
        if lane.dead {
            real.kill(d);
        }
        if lane.budget_out {
            real.unit.set_budget(d, 0);
        }
        match lane.cap {
            CapAt::Unbounded => {}
            CapAt::BoundedFree(slots) => node.capacity.set_ceiling(d, slots),
            CapAt::Saturated => held.push(saturated(&node, d)),
        }
        let cell = real.cell(if i < p { "primary" } else { "fallback" }, d);
        match lane.cell {
            CellAt::Closed => {}
            CellAt::OpenActive => {
                let _ = cell.hard_down(now, 86_400);
            }
            CellAt::OpenExpired => {
                let _ = cell.hard_down(now.saturating_sub(1), 0);
            }
            CellAt::HalfOpen => {
                let _ = cell.hard_down(now.saturating_sub(1), 0);
                let _ = cell.acquire(now);
            }
        }
    }

    let token = Pass::<busbar_contract::caps::Route>::mint(&crate::seal::acquire());
    let free = |d: DestinationId| node.capacity.try_acquire(d).is_some();
    let ready =
        |pool: &str, d: DestinationId| real.admissible(d) && real.ready(pool, d, now, &token);
    let elig_primary: Vec<DestinationId> = (0..p)
        .map(id)
        .filter(|d| ready("primary", *d) && free(*d))
        .collect();
    let soonest = (0..p)
        .map(id)
        .filter(|d| real.admissible(*d))
        .map(|d| real.cooldown_remaining("primary", d, now, &token))
        .filter(|r| *r > 0)
        .min();
    let any_waitable = (0..p).map(id).any(|d| ready("primary", d) && !free(d));
    let ls_serve = (0..p).map(id).any(|d| real.admissible(d) && free(d));
    let fb_elig = spills && (p..total).map(id).any(|d| ready("fallback", d) && free(d));

    let started = node.clock.now_millis();
    let outcome = route_over(&node, &real_egress(&node, &real), "primary");
    let elapsed = node.clock.now_millis() - started;
    let primary_ok = real.successes("primary");
    let fallback_ok = real.successes("fallback");
    let refused = outcome.shed().map(|r| (r.status, r.retry_after));
    let shed_503 = Some(u32::from(STATUS_SERVICE_UNAVAILABLE));

    assert!(
        elapsed <= u128::from(FAILOVER_SECS * 1000),
        "ingress to disposition {elapsed} ms exceeded the failover budget: {world:?}"
    );
    let branch = if !elig_primary.is_empty() {
        assert!(
            matches!(&outcome, Routed::Delivered(d) if d.pool == "primary"
                && elig_primary.contains(&d.destination) && d.status == ok_200()),
            "an eligible primary member {elig_primary:?} existed but did not serve: \
             {outcome:?} {world:?}"
        );
        assert_eq!(primary_ok, 1, "{world:?}");
        assert_eq!(fallback_ok, 0, "{world:?}");
        "primary"
    } else {
        match world.policy {
            PolicyAt::Reject => {
                let wait = soonest.unwrap_or(AT_CAPACITY_RETRY_AFTER_SECS);
                assert_eq!(
                    refused,
                    Some((
                        u32::from(STATUS_SERVICE_UNAVAILABLE),
                        Some(u32::try_from(wait).expect("a representable wait"))
                    )),
                    "reject sheds 503 with the soonest genuine cooldown, else the at-capacity \
                     floor: {world:?}"
                );
                assert_eq!(elapsed, 0, "{world:?}");
                "reject"
            }
            PolicyAt::LeastBad if ls_serve => {
                assert!(
                    matches!(&outcome, Routed::Delivered(d)
                        if d.pool == "primary" && d.status == ok_200()),
                    "least_bad degrades onto a free admissible member: {outcome:?} {world:?}"
                );
                assert_eq!(primary_ok, 1, "{world:?}");
                assert_eq!(fallback_ok, 0, "{world:?}");
                "least_bad served"
            }
            PolicyAt::LeastBad => {
                assert_eq!(refused.map(|r| r.0), shed_503, "{world:?}");
                assert!(refused.and_then(|r| r.1).is_some(), "{world:?}");
                "least_bad shed"
            }
            PolicyAt::Fallback if fb_elig => {
                assert!(
                    matches!(&outcome, Routed::Delivered(d)
                        if d.pool == "fallback" && d.status == ok_200()),
                    "fallback_pool with an eligible fallback must SPILL: {outcome:?} {world:?}"
                );
                assert_eq!(primary_ok, 0, "the primary serves ZERO: {world:?}");
                assert_eq!(fallback_ok, 1, "{world:?}");
                "fallback spill"
            }
            PolicyAt::Fallback => {
                assert_eq!(refused.map(|r| r.0), shed_503, "{world:?}");
                assert!(refused.and_then(|r| r.1).is_some(), "{world:?}");
                assert_eq!(primary_ok, 0, "{world:?}");
                "fallback cascade"
            }
            PolicyAt::Queue(max_ms) => {
                assert_eq!(refused.map(|r| r.0), shed_503, "{world:?}");
                assert!(refused.and_then(|r| r.1).is_some(), "{world:?}");
                assert_eq!(
                    elapsed,
                    u128::from(if any_waitable { max_ms } else { 0 }),
                    "the queue waits its own bound when a member is at capacity, not at all \
                     otherwise; never toward the failover budget: {world:?}"
                );
                assert_eq!(primary_ok + fallback_ok, 0, "{world:?}");
                "queue shed"
            }
        }
    };
    drop(held);
    branch
}

#[test]
fn strengthened_lane_availability_invariant() {
    let mut draw = Draw(0x9E37_79B9_7F4A_7C15);
    let mut reached = std::collections::BTreeSet::new();
    for _ in 0..512 {
        reached.insert(run_world(&draw.world()));
    }
    assert_eq!(
        reached.into_iter().collect::<Vec<_>>(),
        vec![
            "fallback cascade",
            "fallback spill",
            "least_bad served",
            "least_bad shed",
            "primary",
            "queue shed",
            "reject",
        ],
        "the generated worlds reach every disposition"
    );
}

fn queue_node(max_ms: u64) -> Node {
    let mut node = Node::with_lanes(&["a", "b"]);
    node.pool(
        "primary",
        vec![
            member(DestinationId::new(0), "a"),
            member(DestinationId::new(1), "b"),
        ],
    );
    node.tune("primary", |p| {
        p.on_exhausted = OnExhausted::Queue { max_ms };
    });
    for lane in ["a", "b"] {
        node.conns.script(lane, Script::Frames(ok_frames()));
    }
    node
}

#[test]
fn the_wait_sheds_at_once_when_nothing_it_could_wait_for_is_busy() {
    let node = queue_node(250);

    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 60,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(1),
        Health {
            cooldown: 60,
            ..Health::default()
        },
    );

    assert_eq!(node.walker("primary").shed().retry_after_secs, Some(60));

    assert_eq!(
        *node.telemetry.queue_parks.lock().unwrap(),
        0,
        "the request never parked"
    );
}

#[test]
fn the_wait_dispatches_on_the_member_that_freed_a_slot() {
    let node = queue_node(250);
    node.capacity.set_ceiling(DestinationId::new(0), 1);
    node.capacity.set_ceiling(DestinationId::new(1), 1);

    let held_a = node.capacity.saturate(DestinationId::new(0));
    node.capacity.saturate_until_waited(DestinationId::new(1));

    let taken = node.walker("primary").take();

    assert_eq!(
        *node.telemetry.queue_parks.lock().unwrap(),
        1,
        "the request reached its member by parking, not by the ordered walk"
    );
    assert_eq!(
        taken.member.destination,
        DestinationId::new(1),
        "the answer comes off the member that freed a slot"
    );
    assert!(
        taken.degraded,
        "an answer served out of the wait terminal is a degraded one"
    );
    drop(taken);
    assert_eq!(
        *node.telemetry.queue_depth.lock().unwrap(),
        0,
        "the waiter is counted back out on the dispatching exit too"
    );
    drop(held_a);
}

#[test]
fn the_wait_sheds_when_no_slot_frees_and_the_gauge_balances() {
    let node = queue_node(250);
    node.capacity.set_ceiling(DestinationId::new(0), 1);
    node.capacity.set_ceiling(DestinationId::new(1), 1);
    let held: Vec<_> = (0..2)
        .map(|d| node.capacity.saturate(DestinationId::new(d as u64)))
        .collect();

    let shed = node.walker("primary").shed();
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert_eq!(shed.retry_after_secs, Some(AT_CAPACITY_RETRY_AFTER_SECS));
    assert_eq!(*node.telemetry.queue_parks.lock().unwrap(), 1);
    assert_eq!(
        *node.telemetry.queue_depth.lock().unwrap(),
        0,
        "the depth gauge is decremented on every exit, so it can never leak a phantom waiter"
    );
    drop(held);
}

#[test]
fn queue_won_permit_but_breaker_now_open_never_dispatches() {
    let svc = DestinationId::new(0);
    let mut node = Node::with_lanes(&["a"]);
    node.timeout_secs = 300;
    node.pool("p", vec![member(svc, "svc")]);
    node.tune("p", |p| {
        p.on_exhausted = OnExhausted::Queue { max_ms: 2_000 }
    });
    node.conns.script("a", Script::Frames(ok_frames()));

    node.capacity.set_ceiling(svc, 1);
    node.capacity.saturate_until_waited(svc);

    let mut walker = node.walker("p");
    let super::Walker {
        node: n,
        permits,
        pools,
        token,
        walk,
        shape: _,
    } = &mut walker;
    let ports = super::ports(n, permits, pools);
    let at = n.clock.now();
    let Step::Wait(wait) = walk.next(&ports, n.affinity, token, at) else {
        panic!("expected the queue terminal's wait");
    };
    let parked = walk
        .park(&ports, &wait, token, at)
        .unwrap_or_else(|shed| panic!("expected a wait, got the shed {shed:?}"));

    node.breaker.set(
        svc,
        Health {
            cooldown: 300,
            ..Health::default()
        },
    );
    let started = node.clock.now_millis();
    let waited = node.wait_parked(parked, &ports);
    let woke = waited.at();
    let shed = walk
        .waited(&ports, waited, token, woke)
        .expect_err("a member whose breaker opened while queued must never be dispatched to");

    assert_eq!(shed.status, STATUS_SERVICE_UNAVAILABLE);
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert_eq!(shed.retry_after_secs, Some(300));
    assert_eq!(
        node.clock.now_millis() - started,
        0,
        "the won slot is refused at once; the wait does not run on to its bound"
    );
    assert_eq!(
        node.breaker.pick_order(),
        vec![svc],
        "admitted once, at the pick; the re-check on the won slot refused it"
    );
    assert_eq!(*node.telemetry.queue_parks.lock().unwrap(), 1);
    assert_eq!(*node.telemetry.queue_depth.lock().unwrap(), 0);
    assert!(
        node.breaker.outcomes("p", svc).is_empty(),
        "the now-Open member served nothing"
    );
}

#[test]
fn the_wait_gives_the_depth_gauge_back_when_the_parked_request_is_dropped() {
    let node = queue_node(250);
    node.capacity.set_ceiling(DestinationId::new(0), 1);
    node.capacity.set_ceiling(DestinationId::new(1), 1);
    let held: Vec<_> = (0..2)
        .map(|d| node.capacity.saturate(DestinationId::new(d as u64)))
        .collect();

    node.walker("primary").abandon_wait();

    assert_eq!(
        *node.telemetry.queue_parks.lock().unwrap(),
        1,
        "the request did park, so the gauge was incremented"
    );
    assert_eq!(
        *node.telemetry.queue_depth.lock().unwrap(),
        0,
        "an abandoned waiter must not leave a phantom behind in the depth gauge"
    );
    drop(held);
}

#[test]
fn the_wait_is_bounded_by_what_is_left_of_the_walk_and_not_only_by_its_own_setting() {
    let node = queue_node(u64::MAX);
    node.capacity.set_ceiling(DestinationId::new(0), 1);
    node.capacity.set_ceiling(DestinationId::new(1), 1);
    let held: Vec<_> = (0..2)
        .map(|d| node.capacity.saturate(DestinationId::new(d as u64)))
        .collect();

    let started = node.clock.now_millis();
    let shed = node.walker("primary").shed();
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert_eq!(
        node.clock.now_millis() - started,
        u128::from(node.timeout_secs * 1000),
        "the wait ended at the walk's own deadline"
    );
    drop(held);
}

#[test]
fn a_stated_member_reads_its_own_wait_and_a_stranger_reads_none() {
    use crate::plane_driver::FarEnd as _;
    let mut node = Node::with_lanes(&["a", "b"]);
    node.pool(
        "p",
        vec![
            member(DestinationId::new(0), "a"),
            member(DestinationId::new(1), "b"),
        ],
    );
    node.breaker.set(
        DestinationId::new(0),
        Health {
            cooldown: 30,
            ..Health::default()
        },
    );
    node.breaker.set(
        DestinationId::new(1),
        Health {
            cooldown: 110,
            ..Health::default()
        },
    );
    let egress = node.egress();
    let far = egress.unit(node.unit_route("p"));
    let token = Pass::<busbar_contract::caps::Route>::mint(&crate::seal::acquire());
    assert_eq!(far.member_wait(&token, "b"), Some(110));
    assert_eq!(far.member_wait(&token, "a"), Some(30));
    assert_eq!(far.member_wait(&token, "stranger"), None);
}

struct Restrict(Vec<DestinationId>);

impl busbar_kernel_egress::walk::Shape for Restrict {
    fn shape(
        &self,
        _set: &str,
        members: &[busbar_kernel_egress::member_set::Member],
        _primary: bool,
        _order: &mut Vec<DestinationId>,
        kept: &mut Vec<busbar_kernel_egress::member_set::Member>,
    ) -> Option<busbar_kernel_egress::Shaped> {
        kept.extend(
            members
                .iter()
                .filter(|m| self.0.contains(&m.destination))
                .cloned(),
        );
        (!kept.is_empty()).then_some(busbar_kernel_egress::Shaped::Kept)
    }
}

fn bench(node: &Node, cooldowns: &[u64]) {
    for (d, cooldown) in cooldowns.iter().enumerate() {
        node.breaker.set(
            DestinationId::new(d as u64),
            Health {
                cooldown: *cooldown,
                ..Health::default()
            },
        );
    }
}

#[test]
fn the_last_resort_never_reaches_a_member_the_restriction_excludes() {
    let node = least_bad_node();
    bench(&node, &[10, 300, 120]);

    let taken = node
        .walker("primary")
        .shaped(Restrict(vec![DestinationId::new(1), DestinationId::new(2)]))
        .take();
    assert_eq!(
        taken.member.destination,
        DestinationId::new(2),
        "the last resort ranks the members the hooks kept, never the whole pool: {taken:?}"
    );
    assert!(taken.degraded);
}

#[test]
fn the_last_resort_sheds_rather_than_reach_an_excluded_member() {
    let node = least_bad_node();
    bench(&node, &[10, 300, 120]);
    let held = saturated(&node, DestinationId::new(1));

    let shed = node
        .walker("primary")
        .shaped(Restrict(vec![DestinationId::new(1)]))
        .shed();
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert!(!shed.gate_rejected);
    assert_eq!(
        shed.retry_after_secs,
        Some(300),
        "the wait is read off the members the restriction kept (v1.5.5 handle_status_503 over the \
         restricted cands)"
    );
    drop(held);
}

#[test]
fn the_shed_advertises_only_the_kept_members_cooldown() {
    let node = exhausted_pool(3, &[10, 300, 120]);
    let shed = node
        .walker("primary")
        .shaped(Restrict(vec![DestinationId::new(1), DestinationId::new(2)]))
        .shed();
    assert_eq!(shed.detail, DETAIL_OVERLOADED);
    assert_eq!(shed.retry_after_secs, Some(120));
}

#[test]
fn the_wait_terminals_shed_advertises_only_the_kept_members_cooldown() {
    let node = queue_node(250);
    bench(&node, &[10, 300]);
    let shed = node
        .walker("primary")
        .shaped(Restrict(vec![DestinationId::new(1)]))
        .shed();
    assert_eq!(shed.retry_after_secs, Some(300));
}

#[test]
fn drained_members_do_not_extend_the_queue_retry_hint() {
    let mut node = exhausted_pool(2, &[0, 60]);
    node.tune("primary", |set| {
        set.edit_members(|members| members[1].weight = 0)
    });
    let first = DestinationId::new(0);
    node.capacity.set_ceiling(first, 1);
    let _held = node.capacity.saturate(first);
    assert_eq!(
        node.walker("primary").shed().retry_after_secs,
        Some(AT_CAPACITY_RETRY_AFTER_SECS)
    );
}

#[test]
fn dropping_a_completed_queue_wait_releases_its_probe() {
    let mut node = Node::with_lanes(&["a"]);
    let destination = DestinationId::new(0);
    node.pool("primary", vec![member(destination, "a")]);
    node.tune("primary", |set| {
        set.on_exhausted = OnExhausted::Queue { max_ms: 250 }
    });
    node.capacity.set_ceiling(destination, 1);
    node.capacity.saturate_until_waited(destination);
    let mut walker = node.walker("primary");
    let ports = super::ports(&node, &walker.permits, &walker.pools);
    let at = node.clock.now();
    let Step::Wait(wait) = walker.walk.next(&ports, None, &walker.token, at) else {
        panic!("expected queue")
    };
    assert_eq!(walker.walk.walking(), Some(("primary", true)));
    let parked = walker.walk.park(&ports, &wait, &walker.token, at).unwrap();
    node.breaker.set(
        destination,
        Health {
            offers_probe: Some(9),
            ..Health::default()
        },
    );
    let waited = node.wait_parked(parked, &ports);
    assert!(node.breaker.probe_releases().is_empty());
    drop(waited);
    assert_eq!(
        node.breaker.probe_releases(),
        vec![("primary".to_owned(), destination, 9)]
    );
}

#[test]
fn a_queued_continuation_uses_the_shaped_member_and_remains_degraded() {
    struct Tier;
    impl busbar_kernel_egress::walk::Shape for Tier {
        fn shape(
            &self,
            _: &str,
            members: &[busbar_kernel_egress::Member],
            primary: bool,
            _: &mut Vec<DestinationId>,
            kept: &mut Vec<busbar_kernel_egress::Member>,
        ) -> Option<busbar_kernel_egress::Shaped> {
            assert!(primary);
            kept.extend(members.iter().cloned().map(|mut m| {
                m.tier = 23;
                m
            }));
            Some(busbar_kernel_egress::Shaped::Kept)
        }
    }
    let mut node = Node::with_lanes(&["a"]);
    let destination = DestinationId::new(0);
    node.pool("primary", vec![member(destination, "a")]);
    node.tune("primary", |set| {
        set.on_exhausted = OnExhausted::Queue { max_ms: 250 }
    });
    node.capacity.set_ceiling(destination, 1);
    node.capacity.saturate_until_waited(destination);
    let mut walker = node.walker("primary").shaped(Tier);
    let taken = walker.take();
    assert_eq!(taken.member.tier, 23);
    drop(taken);
    let ports = super::ports(&node, &walker.permits, &walker.pools);
    let continued = walker
        .walk
        .continue_member(
            &ports,
            "primary",
            destination,
            &Tier,
            &walker.token,
            node.clock.now(),
        )
        .unwrap();
    assert_eq!(continued.member.tier, 23);
    assert!(continued.degraded);
}

#[test]
fn a_terminal_shape_change_queues_only_the_still_eligible_destination() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Narrow(AtomicBool);
    impl busbar_kernel_egress::Shape for Narrow {
        fn shape(
            &self,
            _: &str,
            members: &[busbar_kernel_egress::Member],
            _: bool,
            _: &mut Vec<DestinationId>,
            kept: &mut Vec<busbar_kernel_egress::Member>,
        ) -> Option<busbar_kernel_egress::Shaped> {
            if self.0.swap(true, Ordering::Relaxed) {
                kept.extend(
                    members
                        .iter()
                        .filter(|m| m.destination == DestinationId::new(1))
                        .cloned(),
                );
                Some(busbar_kernel_egress::Shaped::Kept)
            } else {
                Some(busbar_kernel_egress::Shaped::AsLent)
            }
        }
    }
    let node = queue_node(250);
    let a = DestinationId::new(0);
    let b = DestinationId::new(1);
    node.capacity.set_ceiling(a, 1);
    node.capacity.set_ceiling(b, 1);
    let stale = node.capacity.saturate(a);
    node.capacity.saturate_until_waited(b);
    let mut walker = node.walker("primary");
    let ports = super::ports(&node, &walker.permits, &walker.pools);
    let at = node.clock.now();
    let Step::Wait(wait) = walker.walk.next_shaped(
        &ports,
        Some(0),
        Some(&Narrow(AtomicBool::new(false))),
        &walker.token,
        at,
    ) else {
        panic!("expected queue")
    };
    let parked = walker.walk.park(&ports, &wait, &walker.token, at).unwrap();
    drop(stale);
    let waited = node.wait_parked(parked, &ports);
    let woke = waited.at();
    let taken = walker
        .walk
        .waited(&ports, waited, &walker.token, woke)
        .unwrap();
    assert_eq!(taken.member.destination, b);
}

#[test]
fn a_queue_win_held_past_the_request_deadline_releases_capacity_and_probe() {
    let mut node = Node::with_lanes(&["a"]);
    let member = DestinationId::new(0);
    node.timeout_secs = 1;
    node.pool("primary", vec![super::member(member, "a")]);
    node.tune("primary", |set| {
        set.on_exhausted = OnExhausted::Queue { max_ms: 250 }
    });
    node.capacity.set_ceiling(member, 1);
    node.capacity.saturate_until_waited(member);
    let mut walker = node.walker("primary");
    let ports = super::ports(&node, &walker.permits, &walker.pools);
    let at = node.clock.now();
    let Step::Wait(wait) = walker.walk.next(&ports, None, &walker.token, at) else {
        panic!("expected queue")
    };
    let parked = walker.walk.park(&ports, &wait, &walker.token, at).unwrap();
    node.breaker.set(
        member,
        Health {
            offers_probe: Some(7),
            ..Health::default()
        },
    );
    let waited = node.wait_parked(parked, &ports);
    let woke = waited.at();
    node.clock.advance_secs(1);
    assert_eq!(
        walker
            .walk
            .waited(&ports, waited, &walker.token, woke)
            .unwrap_err(),
        busbar_kernel_egress::wire::Shed::request_timeout()
    );
    assert!(ports.capacity.try_acquire(member).is_some());
    assert_eq!(
        node.breaker.probe_releases(),
        vec![("primary".to_owned(), member, 7)]
    );
}
