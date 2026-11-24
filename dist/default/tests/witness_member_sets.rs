// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WITNESS (GENERIC-MEMBERS section 5): a non-LLM plane that declares its own words gets every member-set
//! policy from core with zero core change: weighted order, failover, the breaker, affinity, exhaustion, a
//! capacity walk, and the member-set rules at boot in its own nouns. The witness plane and its harness are
//! `tests/witness_support/mod.rs`; the scope kinds, hook targets and metric words it gets from the same
//! declaration are `tests/witness_declared_words.rs`.
//!
//! Notes, stated so nothing here pretends:
//! - `on_exhausted` names its fallback with the engine's existing key `fallback_pool`: the design keeps
//!   `on_exhausted` a core policy word and states no plane word for the fallback reference.
//! - Affinity is the plane's: it states the sticky-routing key (`W_STICKY`) from its own request header
//!   (`x-witness-sticky`), as the llm plane states one from a request body; core prefers one stable member
//!   per key. The convoy's `affinity:` block is the operator's statement that the convoy is sticky.
//! - A section plane's member sets are read where boot builds its seats, not by `--validate`, so the
//!   member-set rules are proved at boot: a refused document never serves, an accepted one serves a haul.
//! - `downgrade_to` is not exercised: it needs a priced unit, and the witness plane declares no usage class.

#![cfg(unix)]

mod common;
mod e2e_support;
mod witness_support;

use std::net::TcpListener;
use std::time::Duration;

use witness_support::{
    boot, fleet, haul, hauler, served_by, witness, Truck, AXLES_HEADER, NOWHERE, STICKY_HEADER,
};

#[test]
fn weighted_order_follows_the_convoy_weights() {
    let (a, b) = (Truck::start(200), Truck::start(200));
    let node = boot(
        "witness-weights",
        &[("a", &a), ("b", &b)],
        "    north:\n      members: [a, b]\n      weights: { a: 3, b: 1 }\n",
        "",
    );
    let key = hauler(&node, "witness-weights", &["north"]);
    let mut served = Vec::new();
    for _ in 0..8 {
        served.push(served_by(&haul(node.data, &key.token, "north", &[])));
    }
    let count = |name: &str| served.iter().filter(|s| *s == name).count();
    assert_eq!(
        (count("a"), count("b")),
        (6, 2),
        "two full rounds of weights 3:1 serve a six times and b twice: {served:?}"
    );
    assert_eq!((a.hits(), b.hits()), (6, 2));
}

/// A section convoy moves a haul to another truck only while nothing has been sent (docs/circuit-breaker.md,
/// "A REROUTE IS NOT A RETRY"): a truck that cannot be connected to is passed for the next one, while a
/// truck that answered a dispatched haul with a failure ends the walk (a 503, no second truck dialled).
#[test]
fn failover_reaches_the_second_truck_on_a_retryable_failure() {
    // Truck a's address refuses connections: its haul is never sent, so the walk moves on to b.
    let rooted_a = Truck::start(200);
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a port to close");
        let port = listener.local_addr().expect("its address").port();
        drop(listener);
        format!("https://127.0.0.1:{port}")
    };
    let b = Truck::start(200);
    let (extra_a, extra_b) = (rooted_a.rooted(), b.rooted());
    let node = witness("witness-failover")
        .section(&fleet(
            &[
                ("a", dead, extra_a.as_str()),
                ("b", b.url(), extra_b.as_str()),
            ],
            "    north:\n      members: [a, b]\n",
        ))
        .boot();
    let key = hauler(&node, "witness-failover", &["north"]);
    assert_eq!(served_by(&haul(node.data, &key.token, "north", &[])), "b");
    assert_eq!(
        (rooted_a.hits(), b.hits()),
        (0, 1),
        "the unreachable first truck received nothing, and the walk failed over to the second"
    );

    // A truck that answers a dispatched haul with a retryable failure is not repeated elsewhere.
    let (c, d) = (Truck::start(503), Truck::start(200));
    let node = boot(
        "witness-no-retry",
        &[("c", &c), ("d", &d)],
        "    north:\n      members: [c, d]\n",
        "",
    );
    let key = hauler(&node, "witness-no-retry", &["north"]);
    let reply = haul(node.data, &key.token, "north", &[]);
    assert_eq!(
        reply.status,
        503,
        "a dispatched haul that failed is not moved: {}",
        reply.text()
    );
    assert_eq!(
        (c.hits(), d.hits()),
        (1, 0),
        "the first truck was dialled once and the second never"
    );
}

#[test]
fn breaker_trips_after_hard_failures_and_recovers_half_open() {
    let (a, b) = (Truck::start(500), Truck::start(200));
    let node = boot(
        "witness-breaker",
        &[("a", &a), ("b", &b)],
        "    north:\n      members: [a, b]\n      breaker: { base_cooldown_secs: 1, max_cooldown_secs: 1, \
         trip: { mode: consecutive, consecutive_n: 2 } }\n",
        "",
    );
    let key = hauler(&node, "witness-breaker", &["north"]);
    for _ in 0..2 {
        let reply = haul(node.data, &key.token, "north", &[]);
        assert_eq!(
            reply.status,
            503,
            "a hard failure of a dispatched haul is not moved to b: {}",
            reply.text()
        );
    }
    assert_eq!(
        (a.hits(), b.hits()),
        (2, 0),
        "two hard failures on a, neither repeated on b"
    );
    assert_eq!(
        served_by(&haul(node.data, &key.token, "north", &[])),
        "b",
        "the tripped a is skipped before anything is sent, so the haul is rerouted to b"
    );
    assert_eq!(
        a.hits(),
        2,
        "the tripped breaker skips a without dialling it"
    );

    a.answer(200);
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(
        served_by(&haul(node.data, &key.token, "north", &[])),
        "a",
        "after the cooldown the half-open trial reaches a and it serves"
    );
    assert_eq!(
        served_by(&haul(node.data, &key.token, "north", &[])),
        "a",
        "the recovered breaker is closed again"
    );
}

#[test]
fn sticky_affinity_keeps_one_truck_per_key() {
    let (a, b) = (Truck::start(200), Truck::start(200));
    let node = boot(
        "witness-affinity",
        &[("a", &a), ("b", &b)],
        &format!(
            "    north:\n      members: [a, b]\n      weights: {{ a: 1, b: 1 }}\n      \
             affinity: {{ header_name: {STICKY_HEADER} }}\n"
        ),
        "",
    );
    let key = hauler(&node, "witness-affinity", &["north"]);
    let unpinned: Vec<String> = (0..2)
        .map(|_| served_by(&haul(node.data, &key.token, "north", &[])))
        .collect();
    assert!(
        unpinned.iter().any(|s| s == "a") && unpinned.iter().any(|s| s == "b"),
        "without a sticky key equal weights spread over both trucks: {unpinned:?}"
    );
    let pinned: Vec<String> = (0..6)
        .map(|_| {
            served_by(&haul(
                node.data,
                &key.token,
                "north",
                &[(STICKY_HEADER, "session-1")],
            ))
        })
        .collect();
    assert!(
        pinned.iter().all(|s| *s == pinned[0]),
        "one sticky key is served by one truck: {pinned:?}"
    );
}

#[test]
fn on_exhausted_falls_back_to_another_convoy() {
    let (a, b) = (Truck::start(500), Truck::start(200));
    let node = boot(
        "witness-fallback",
        &[("a", &a), ("b", &b)],
        "    north:\n      members: [a]\n      breaker: { base_cooldown_secs: 30, max_cooldown_secs: 30, \
         trip: { mode: consecutive, consecutive_n: 1 } }\n      on_exhausted: { fallback_set: south }\n    \
         south:\n      members: [b]\n",
        "",
    );
    let key = hauler(&node, "witness-fallback", &["north", "south"]);
    // The first haul trips a; whatever it was answered, north is then exhausted.
    let _ = haul(node.data, &key.token, "north", &[]);
    assert_eq!(a.hits(), 1, "the first haul reached a and tripped it");
    assert_eq!(
        served_by(&haul(node.data, &key.token, "north", &[])),
        "b",
        "an exhausted north falls back to the south convoy"
    );
    assert_eq!(a.hits(), 1, "the tripped truck was not dialled again");
}

#[test]
fn on_exhausted_queue_waits_for_a_free_truck() {
    let a = Truck::start(200);
    a.hold(Duration::from_millis(1500));
    let extra = format!("{}      max_concurrent: 1\n", a.rooted());
    let trucks = [("a", a.url(), extra.as_str())];
    let node = witness("witness-queue")
        .section(&fleet(
            &trucks,
            "    north:\n      members: [a]\n      on_exhausted: { queue: { max_ms: 5000 } }\n",
        ))
        .boot();
    let key = hauler(&node, "witness-queue", &["north"]);
    let (port, token) = (node.data, key.token.clone());
    let first = std::thread::spawn(move || haul(port, &token, "north", &[]));
    std::thread::sleep(Duration::from_millis(300));
    let second = haul(node.data, &key.token, "north", &[]);
    let first = first.join().expect("the first haul");
    assert_eq!(served_by(&first), "a");
    assert_eq!(
        served_by(&second),
        "a",
        "the second haul waited for the one permit instead of being refused"
    );
    assert_eq!(a.hits(), 2);
}

#[test]
fn a_raised_need_walks_to_a_truck_with_the_capacity() {
    let (a, c, b) = (Truck::start(200), Truck::start(200), Truck::start(200));
    a.mark(3);
    let node = boot(
        "witness-capacity",
        &[("a", &a), ("c", &c), ("b", &b)],
        "    north:\n      members:\n        - { truck: a, axles: 2 }\n        - { truck: c, axles: 2 }\n        \
         - { truck: b, axles: 4 }\n",
        "",
    );
    let key = hauler(&node, "witness-capacity", &["north"]);
    // A need a truck raises after the haul was sent does not move it (a section convoy never repeats a
    // dispatched haul: docs/circuit-breaker.md, "A REROUTE IS NOT A RETRY").
    let reply = haul(node.data, &key.token, "north", &[]);
    assert_eq!(
        reply.status,
        503,
        "a need raised after dispatch does not move the haul: {}",
        reply.text()
    );
    assert_eq!((a.hits(), c.hits(), b.hits()), (1, 0, 0));
    // The same need stated with the request is walked before anything is sent.
    assert_eq!(
        served_by(&haul(
            node.data,
            &key.token,
            "north",
            &[(AXLES_HEADER, "3")]
        )),
        "b"
    );
    assert_eq!(
        (a.hits(), c.hits(), b.hits()),
        (1, 0, 1),
        "a need of 3 axles skipped a and c (2 axles) without dialling them, and b (4 axles) served"
    );
}

#[test]
fn an_empty_convoy_is_refused_under_the_member_set_number_in_the_planes_words() {
    let (status, printed) = witness("witness-empty")
        .section(&fleet(
            &[("a", NOWHERE.to_owned(), "")],
            "    empty:\n      members: []\n",
        ))
        .refused();
    assert!(
        !status.success(),
        "an empty convoy refuses the boot: {printed}"
    );
    assert!(
        printed.contains("BUSBAR-3105: convoy 'empty' has no members"),
        "the refusal carries the member-set number an llm config gets, in the plane's noun: {printed}"
    );
}

#[test]
fn a_member_written_with_the_planes_noun_or_name_both_load() {
    let (a, b) = (Truck::start(200), Truck::start(200));
    let node = boot(
        "witness-member-keys",
        &[("a", &a), ("b", &b)],
        "    north:\n      members: [{ truck: a }]\n    south:\n      members: [{ name: b }]\n",
        "",
    );
    let key = hauler(&node, "witness-member-keys", &["north", "south"]);
    assert_eq!(
        served_by(&haul(node.data, &key.token, "north", &[])),
        "a",
        "`{{truck: a}}` (the declared noun) names truck a"
    );
    assert_eq!(
        served_by(&haul(node.data, &key.token, "south", &[])),
        "b",
        "`{{name: b}}` names truck b"
    );
}

#[test]
fn an_unknown_member_key_is_refused() {
    let (status, printed) = witness("witness-unknown-key")
        .section(&fleet(
            &[("a", NOWHERE.to_owned(), "")],
            "    north:\n      members: [{ truck: a, colour: red }]\n",
        ))
        .refused();
    assert!(
        !status.success(),
        "a member key nobody owns refuses the boot: {printed}"
    );
    let line = printed
        .lines()
        .find(|line| line.contains("unknown field `colour`"))
        .unwrap_or_else(|| panic!("the refusal names the unknown key: {printed}"));
    assert!(
        line.contains("BUSBAR-3127"),
        "the refusal comes under the plane member-set number: {line}"
    );
    assert!(
        line.contains("`truck`"),
        "the keys it lists name the member by the plane's noun: {line}"
    );
}

#[test]
fn a_member_key_the_planes_schema_owns_loads() {
    let a = Truck::start(200);
    let node = boot(
        "witness-owned-key",
        &[("a", &a)],
        "    north:\n      members: [{ truck: a, cargo: grain }]\n",
        "",
    );
    let key = hauler(&node, "witness-owned-key", &["north"]);
    assert_eq!(
        served_by(&haul(node.data, &key.token, "north", &[])),
        "a",
        "`cargo` is owned by the plane's member schema: the convoy loads and serves"
    );
}
