// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::harness::{frame, ok_frames, Script};
use super::{member, Node, Refusal, Routed, STREAM_CEILING_SECS};
use busbar_contract::conn::ConnError;
use busbar_contract::dest::DestinationId;
use busbar_contract::transport::wire::WireStatusClass;
use busbar_kernel_egress::ports::disposition;

const CEILING_MS: u64 = STREAM_CEILING_SECS * 1000;

fn one_lane_pool(stream: bool) -> Node {
    let mut node = Node::with_lanes(&["a"]);
    node.pool("primary", vec![member(DestinationId::new(0), "a")]);
    node.wants_stream = stream;
    node
}

fn timed_out() -> Refusal {
    Refusal {
        status: u32::from(busbar_kernel_egress::wire::STATUS_SERVICE_UNAVAILABLE),
        retry_after: None,
    }
}

#[test]
fn a_spent_deadline_refuses_before_the_first_attempt() {
    let node = one_lane_pool(false);

    let mut walker = node.walker("primary");
    node.clock.advance_secs(node.timeout_secs + 1);
    let shed = walker.shed();
    assert_eq!(
        shed.detail,
        busbar_kernel_egress::wire::DETAIL_REQUEST_TIMEOUT
    );
    assert_eq!(
        shed.status,
        busbar_kernel_egress::wire::STATUS_SERVICE_UNAVAILABLE
    );

    let node = one_lane_pool(false);
    let outcome = node.route_with("primary", |node, attempt| {
        if attempt == 1 {
            node.clock.advance_secs(node.timeout_secs + 1);
        }
    });
    assert_eq!(outcome.shed(), Some(&timed_out()), "{outcome:?}");
    assert!(
        node.conns.dialled().is_empty(),
        "nothing is dialled once the walk's budget is spent"
    );
}

#[test]
fn a_spent_deadline_refuses_before_a_streamed_attempt_too() {
    let node = one_lane_pool(true);
    let outcome = node.route_with("primary", |node, attempt| {
        if attempt == 1 {
            node.clock.advance_secs(node.timeout_secs + 1);
        }
    });
    assert_eq!(
        outcome.shed(),
        Some(&timed_out()),
        "a streamed answer is bounded by the client ceiling once under way, never excused from \
         the check that there was budget to start it: {outcome:?}"
    );
    assert!(node.conns.dialled().is_empty());
}

#[test]
fn a_deadline_that_expires_between_hops_stops_the_walk() {
    let mut node = Node::with_lanes(&["a", "b"]);
    node.pool(
        "primary",
        vec![
            member(DestinationId::new(0), "a"),
            member(DestinationId::new(1), "b"),
        ],
    );
    node.timeout_secs = 1;
    node.conns
        .script("a", Script::DialError(ConnError::Refused));
    node.conns.script("b", Script::Frames(ok_frames()));
    assert!(node.route("primary").is_delivered());

    let mut node = Node::with_lanes(&["a", "b"]);
    node.pool(
        "primary",
        vec![
            member(DestinationId::new(0), "a"),
            member(DestinationId::new(1), "b"),
        ],
    );
    node.timeout_secs = 1;
    node.conns
        .script("a", Script::DialError(ConnError::Refused));
    node.conns.script("b", Script::Frames(ok_frames()));
    let outcome = node.route_with("primary", |node, attempt| {
        if attempt == 2 {
            node.clock.advance_secs(2);
        }
    });
    assert_eq!(outcome.shed(), Some(&timed_out()), "{outcome:?}");
    assert_eq!(
        node.conns.dialled(),
        vec!["a".to_string()],
        "the sibling is never dialled once the budget is spent"
    );

    let mut walker = node.walker("primary");
    drop(walker.take());
    node.clock.advance_secs(2);
    assert_eq!(
        walker.shed().detail,
        busbar_kernel_egress::wire::DETAIL_REQUEST_TIMEOUT
    );
}

#[test]
fn an_upstream_that_says_nothing_is_cut_by_the_per_attempt_cap() {
    let mut node = Node::with_lanes(&["a", "b"]);
    let mut members = vec![
        member(DestinationId::new(0), "a"),
        member(DestinationId::new(1), "b"),
    ];
    members[0].attempt_timeout_ms = Some(500);
    node.pool("primary", members);
    node.conns.script("a", Script::Hang);
    node.conns.script("b", Script::Frames(ok_frames()));

    let outcome = node.route("primary");
    assert!(
        matches!(&outcome, Routed::Delivered(d) if d.destination == DestinationId::new(1)),
        "{outcome:?}"
    );
    let failures = node.telemetry.failures.lock().unwrap();
    assert_eq!(
        failures.as_slice(),
        &[(
            "primary".to_string(),
            DestinationId::new(0),
            disposition::ATTEMPT_TIMEOUT
        )],
        "a hang is counted under its own label, not lumped in with a refusal (v1.5.5 \
         `crates/busbar/src/proxy/engine/mod.rs:1713-1743`: the member cap's own arm)"
    );
    assert!(
        node.journal
            .abandoned
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.destination == DestinationId::new(0)),
        "the attempt that hung is explicitly abandoned"
    );
}

#[test]
fn a_per_attempt_cap_larger_than_the_walk_budget_is_clamped_to_it_before_it_reaches_the_clock() {
    let mut node = Node::with_lanes(&["a"]);
    let mut members = vec![member(DestinationId::new(0), "a")];
    members[0].attempt_timeout_ms = Some(500_000);
    node.pool("primary", members);
    node.timeout_secs = 2;
    node.conns.script("a", Script::Hang);

    let _ = node.route("primary");

    let caps: Vec<u64> = node
        .conns
        .opened
        .lock()
        .unwrap()
        .iter()
        .map(|(_, cap)| *cap)
        .collect();
    assert!(
        !caps.contains(&500_000),
        "the raw per-member cap must never reach the connector unclamped: {caps:?}"
    );
    assert_eq!(
        caps,
        vec![2_000],
        "the cap must be floored to the walk's remaining budget in ms"
    );
}

#[test]
fn an_upstream_that_says_nothing_and_has_no_cap_is_cut_by_the_walk_budget() {
    let node = one_lane_pool(false);
    node.conns.script("a", Script::Hang);

    let started = node.clock.now_millis();
    let outcome = node.route("primary");
    assert!(outcome.shed().is_some(), "{outcome:?}");
    assert_eq!(
        node.clock.now_millis() - started,
        u128::from(node.timeout_secs * 1000),
        "with no per-attempt cap the walk's budget is what ends it"
    );
    assert_eq!(
        node.breaker.outcomes("primary", DestinationId::new(0)),
        vec![busbar_kernel_egress::ports::Outcome::Transient { retry_after: None }],
        "and the member that never answered is recorded against"
    );

    assert_eq!(
        node.telemetry.failures.lock().unwrap().as_slice(),
        &[(
            "primary".to_string(),
            DestinationId::new(0),
            disposition::TRANSIENT
        )]
    );
    assert_eq!(
        node.telemetry.failovers.lock().unwrap().as_slice(),
        &[(
            "primary".to_string(),
            busbar_kernel_egress::ports::net::TIMEOUT
        )]
    );
}

use super::walk_tests::{real_egress, route_over, RealBreaker};

#[test]
fn a_black_holed_stream_send_times_out_at_the_ceiling_and_records_the_failure() {
    let node = one_lane_pool(true);
    node.conns.script("a", Script::Hang);
    let real = RealBreaker::new();
    let started = node.clock.now_millis();

    let outcome = route_over(&node, &real_egress(&node, &real), "primary");

    // Headers that never come are the first answer, bounded by the attempt cap and by the stream
    // ceiling (it bounds the whole streamed send, the header wait included), never beyond what the
    // walk has left (far_end.rs, "Deadlines"; failover.md, a hang eats the whole budget). This
    // ceiling is past the walk's budget, so the budget ends it; `cut_after` holds a shorter one.
    let walk_budget_ms = node.timeout_secs * 1000;
    assert!(walk_budget_ms < CEILING_MS);
    assert_eq!(
        node.clock.now_millis() - started,
        u128::from(walk_budget_ms),
        "the stream send's headers resolve at the walk's budget, never past it"
    );
    assert_eq!(
        outcome.shed(),
        Some(&timed_out()),
        "black-holed headers are an upstream failure, never a 2xx and never a hang: {outcome:?}"
    );
    assert_eq!(
        real.outcomes("primary", DestinationId::new(0)),
        vec![busbar_kernel_egress::ports::Outcome::Transient { retry_after: None }]
    );
    assert_eq!(
        real.cell("primary", DestinationId::new(0)).err_count(),
        1,
        "the ceiling expiry records exactly one breaker transient, not just an error status"
    );
    let caps: Vec<u64> = node
        .conns
        .opened
        .lock()
        .unwrap()
        .iter()
        .map(|(_, cap)| *cap)
        .collect();
    assert_eq!(caps, vec![walk_budget_ms]);
}

fn cut_after(secs: u64) -> u128 {
    let node = one_lane_pool(true);
    node.conns.script("a", Script::Hang);
    let mut egress = node.egress();
    egress.stream_ceiling_secs = secs;
    let started = node.clock.now_millis();

    let outcome = route_over(&node, &egress, "primary");

    assert_eq!(
        outcome.shed().map(|r| r.status),
        Some(u32::from(
            busbar_kernel_egress::wire::STATUS_SERVICE_UNAVAILABLE
        )),
        "a cut stream is an upstream failure: {outcome:?}"
    );
    // The ceiling is shorter than the walk's budget: a silent far end holds its socket for the
    // configured seconds, not the budget.
    assert!(secs < node.timeout_secs);
    let caps: Vec<u64> = node
        .conns
        .opened
        .lock()
        .unwrap()
        .iter()
        .map(|(_, cap)| *cap)
        .collect();
    assert_eq!(
        caps,
        vec![secs * 1000],
        "the socket opens with the ceiling as its cap"
    );
    node.clock.now_millis() - started
}

#[test]
fn a_proxied_stream_is_cut_at_the_configured_second_and_by_nothing_earlier() {
    assert_eq!(cut_after(7), 7_000, "cut at the configured seven seconds");
    assert_eq!(
        cut_after(23),
        23_000,
        "the same hole, cut at twenty-three: the deadline tracks the configuration"
    );
}

fn drip(count: usize, step_ms: u64, complete: bool) -> Script {
    Script::Drip {
        replies: (0..count)
            .map(|_| frame(Some(WireStatusClass::Success), "head"))
            .collect(),
        step_ms,
        complete,
    }
}

#[test]
fn the_stream_ceiling_bounds_the_whole_answer_not_each_frame() {
    let node = one_lane_pool(true);

    node.conns.script("a", drip(20, CEILING_MS / 4, false));

    let started = node.clock.now_millis();
    let outcome = node.route("primary");
    let elapsed = node.clock.now_millis() - started;

    let Routed::Delivered(delivered) = &outcome else {
        panic!("the pieces that did arrive are relayed, not shed: {outcome:?}");
    };
    assert_eq!(
        u64::try_from(elapsed).unwrap(),
        CEILING_MS,
        "the send is cut at the ceiling, measured from the send start"
    );
    assert_eq!(
        delivered.pieces, 4,
        "only the pieces that fit inside the ceiling are relayed"
    );

    assert_eq!(
        node.breaker.outcomes("primary", DestinationId::new(0)),
        vec![
            busbar_kernel_egress::ports::Outcome::Success,
            busbar_kernel_egress::ports::Outcome::Transient { retry_after: None }
        ],
        "a cut answer is a partial one: the transfer is recorded as failed"
    );

    assert_eq!(node.breaker.budget_net(DestinationId::new(0)), 1);
}

#[test]
fn a_buffered_answer_whose_deadline_passes_mid_body_refunds_the_budget_unit() {
    let node = one_lane_pool(false);

    node.conns
        .script("a", drip(20, node.timeout_secs * 1000 / 4, false));

    let outcome = node.route("primary");
    let Routed::Delivered(delivered) = &outcome else {
        panic!("the cut answer is handed on, not shed: {outcome:?}");
    };
    assert!(delivered.pieces >= 1, "a piece arrived before the cut");
    assert_eq!(
        node.breaker.outcomes("primary", DestinationId::new(0)),
        vec![
            busbar_kernel_egress::ports::Outcome::Success,
            busbar_kernel_egress::ports::Outcome::Transient { retry_after: None }
        ],
        "a cut answer is a partial one: the transfer is recorded as failed"
    );
    assert_eq!(
        node.breaker.budget_net(DestinationId::new(0)),
        0,
        "nothing reached the caller, so the unit spent on the head is given back"
    );
}

#[test]
fn a_buffered_answer_is_cut_at_the_walks_budget_not_half_of_it() {
    let node = one_lane_pool(false);
    let budget_ms = node.timeout_secs * 1000;
    node.conns.script("a", drip(20, budget_ms * 3 / 16, false));

    let started = node.clock.now_millis();
    let outcome = node.route("primary");
    let elapsed = node.clock.now_millis() - started;

    let Routed::Delivered(delivered) = &outcome else {
        panic!("the cut answer is handed on, not shed: {outcome:?}");
    };
    assert_eq!(
        u64::try_from(elapsed).unwrap(),
        budget_ms,
        "the buffered answer is cut at the walk's budget, measured from the unit's start"
    );
    assert_eq!(
        delivered.pieces, 5,
        "every piece due inside the budget is relayed: {delivered:?}"
    );
}

#[test]
fn a_streamed_answer_that_finishes_inside_the_ceiling_is_untouched() {
    let node = one_lane_pool(true);

    node.conns.script("a", drip(3, CEILING_MS / 4, true));

    let outcome = node.route("primary");
    let Routed::Delivered(delivered) = &outcome else {
        panic!("a whole answer is delivered: {outcome:?}");
    };
    assert_eq!(delivered.pieces, 3);
    assert_eq!(
        node.breaker.budget_net(DestinationId::new(0)),
        1,
        "the answer ended on its own completion, so its charge stands"
    );
}
