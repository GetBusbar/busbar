// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A realtime call's media session is a unit of its route, and only an admitted caller ever has
//! one (D-MEDIA-GENERIC-PATH; GENERIC-UNITS):
//!
//! - D-ANON-MINT-NO-DIAL: a caller with no credential, or with a ticket nobody minted, never causes
//!   a provider dial and never makes the node bind a media port, under the keys chain and under a
//!   chain that admits anonymous callers with streams granted;
//! - a second concurrent call beyond the key's concurrent limit is refused (429) and never dialled,
//!   and binds no port;
//! - a media session's open and its close are rows on the audit chain.
//!
//! Every refusal is measured beside a call that is admitted on the same node: it connects, the
//! provider is dialled and the node holds a new UDP port for it, so "never dialled" and "no port"
//! are read by detectors shown to see a real call. The node's UDP sockets are read from the
//! outside, from its own socket table (`/proc/<pid>/fd` and `/proc/<pid>/net/{udp,udp6}`).

#![cfg(target_os = "linux")]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;
mod realtime_calls;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{wait_until, Caller, Deployment, Node, WAIT};
use realtime_calls::{
    call, calls_deployment, connect, mint_ticket_as, mint_ticket_for, mint_ticket_with, Provider,
    CALLS, CHANNEL,
};

/// How long a refused call is given to cause anything it would cause (a dial, a bound port)
/// before the test reads that it did not.
const SETTLE: Duration = Duration::from_secs(2);

/// How long a session whose caller went away may take to end: core ends a session whose bound
/// path is silent for SILENCE_LIMIT (30 s), and its row is then written.
const ENDED_WITHIN: Duration = Duration::from_secs(30 + 20);

/// The forged ticket: one nobody minted.
const FORGED: &str = "ek_not_a_ticket_anyone_minted";

/// The UDP sockets process `pid` holds, each as `table local-address inode`.
fn udp_sockets(pid: u32) -> BTreeSet<String> {
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap_or_else(|why| panic!("the node's descriptors read: {why}"));
    let inodes: BTreeSet<String> = fds
        .flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .filter_map(|link| {
            link.to_string_lossy()
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .map(str::to_owned)
        })
        .collect();
    let mut held = BTreeSet::new();
    for table in ["udp", "udp6"] {
        let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")) else {
            continue;
        };
        for row in text.lines().skip(1) {
            let cols: Vec<&str> = row.split_whitespace().collect();
            if cols.len() >= 10 && inodes.contains(cols[9]) {
                held.insert(format!("{table} {} {}", cols[1], cols[9]));
            }
        }
    }
    held
}

/// The UDP sockets `node` holds now that it did not hold in `before`.
fn new_udp(node: &Node, before: &BTreeSet<String>) -> Vec<String> {
    udp_sockets(node.pid())
        .difference(before)
        .cloned()
        .collect()
}

/// The audit rows of `action`, as the operator reads them.
fn audit(node: &Node, action: &str) -> Vec<Value> {
    let reply = node.operator(
        "GET",
        &format!("/api/v1/admin/audit?action={action}&limit=100"),
        None,
    );
    assert_eq!(reply.status, 200, "the audit read: {}", reply.text());
    reply.json()["items"]
        .as_array()
        .unwrap_or_else(|| panic!("an audit page has items: {}", reply.text()))
        .iter()
        .cloned()
        .collect()
}

/// The audit rows of `action` once there is at least one, waited for up to `within`.
fn audited(node: &Node, action: &str, within: Duration) -> Vec<Value> {
    let deadline = Instant::now() + within;
    loop {
        let rows = audit(node, action);
        if !rows.is_empty() {
            return rows;
        }
        assert!(
            Instant::now() < deadline,
            "no `{action}` audit row was ever written"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A call `refused` was not placed: never answered as an accepted call, no provider dial, and no
/// new UDP port on the node, read after [`SETTLE`].
fn never_placed(
    what: &str,
    refused: &e2e_support::Reply,
    node: &Node,
    provider: &Provider,
    dials: usize,
    before: &BTreeSet<String>,
) {
    assert!(
        !(200..300).contains(&refused.status),
        "{what}: answered as a placed call: {} {}",
        refused.status,
        refused.text()
    );
    std::thread::sleep(SETTLE);
    assert_eq!(
        provider.posts(CALLS),
        dials,
        "{what}: the provider was dialled: {:?}",
        provider.post_heads(CALLS)
    );
    let bound = new_udp(node, before);
    assert!(
        bound.is_empty(),
        "{what}: the node bound a media port: {bound:?}"
    );
}

/// The control beside every refusal: a ticket's call on the same node connects, reaches the
/// provider (its `dials`-th placed call) and holds a new UDP port on the node while it is up.
fn admitted_call(node: &Node, provider: &Provider, dials: usize) -> Caller {
    let before = udp_sockets(node.pid());
    let (_, ticket) = mint_ticket_as(node, &format!("e2e-media-control-{dials}"));
    let mut caller = Caller::new(CHANNEL);
    let placed = call(node, Some(&ticket), &caller);
    assert!(
        placed.admitted(),
        "the control call: answered {} {}",
        placed.status,
        placed.text()
    );
    connect(&placed, &mut caller, provider, dials);
    assert!(
        wait_until(WAIT, || !new_udp(node, &before).is_empty()),
        "the control call is up, and the node holds no media port for it: the port detector is \
         blind"
    );
    caller
}

/// D-ANON-MINT-NO-DIAL under the keys chain: no credential, and a forged ticket, are the one
/// unverified answer; neither dials the provider nor binds a media port.
#[test]
fn a_caller_with_no_credential_or_a_forged_ticket_never_dials_nor_binds_a_media_port() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-anon-keys"), &provider, "").boot();
    let before = udp_sockets(node.pid());

    let bare = call(&node, None, &Caller::new(CHANNEL));
    assert!(
        bare.is_the_unverified_answer(),
        "a call with no credential: answered {} {}",
        bare.status,
        bare.text()
    );
    never_placed("no credential", &bare, &node, &provider, 0, &before);

    let forged = call(&node, Some(FORGED), &Caller::new(CHANNEL));
    assert!(
        forged.is_the_unverified_answer(),
        "a forged ticket: answered {} {}",
        forged.status,
        forged.text()
    );
    never_placed("a forged ticket", &forged, &node, &provider, 0, &before);

    let _control = admitted_call(&node, &provider, 1);
}

/// D-ANON-MINT-NO-DIAL where the chain admits anonymous callers and grants them every stream: an
/// anonymous caller holds no ticket, so its call is never placed (no dial with the deployment's
/// key, no media port), and neither is one presenting a forged ticket.
#[test]
fn an_anonymous_caller_granted_streams_never_dials_nor_binds_a_media_port() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-anon-open"), &provider, "")
        .chain("[keys, anonymous]")
        .role_binding("anonymous", "{ allowed_streams: [\"*\"] }")
        .boot();
    let before = udp_sockets(node.pid());

    let anonymous = call(&node, None, &Caller::new(CHANNEL));
    never_placed(
        "an anonymous call",
        &anonymous,
        &node,
        &provider,
        0,
        &before,
    );

    let forged = call(&node, Some(FORGED), &Caller::new(CHANNEL));
    never_placed(
        "an anonymous call with a forged ticket",
        &forged,
        &node,
        &provider,
        0,
        &before,
    );

    let _control = admitted_call(&node, &provider, 1);
}

/// A media session is a unit of its route, held in flight while its call is up: with the key's
/// group at one concurrent unit, a second call while the first is live is refused (429, the
/// concurrent limit's answer), is never dialled and binds no port.
#[test]
fn a_second_concurrent_call_beyond_the_keys_limit_is_refused_and_never_dialled() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-concurrent"), &provider, "")
        .section("groups:\n  one-at-a-time:\n    limits:\n      - { concurrent: 1 }\n")
        .boot();
    let (token, first_ticket) = mint_ticket_with(
        &node,
        &json!({ "name": "e2e-media-one", "group": "one-at-a-time", "allowed_streams": ["test-model"] }),
    );
    let second_ticket = mint_ticket_for(&node, &token);
    let before = udp_sockets(node.pid());
    let mut first = Caller::new(CHANNEL);
    let placed = call(&node, Some(&first_ticket), &first);
    assert!(
        placed.admitted(),
        "the key's one call: answered {} {}",
        placed.status,
        placed.text()
    );
    connect(&placed, &mut first, &provider, 1);
    assert!(
        wait_until(WAIT, || !new_udp(&node, &before).is_empty()),
        "the first call is up, and the node holds no media port for it"
    );
    let during = udp_sockets(node.pid());

    let second = call(&node, Some(&second_ticket), &Caller::new(CHANNEL));

    assert_eq!(
        second.status,
        429,
        "a second call while the key's one slot is held: answered {} {}",
        second.status,
        second.text()
    );
    never_placed(
        "a call beyond the key's concurrent limit",
        &second,
        &node,
        &provider,
        1,
        &during,
    );
    drop(first);
}

/// A media session's open and its close are on the audit chain: the open once the call is up, the
/// close once its caller has gone and core ended the session.
#[test]
fn a_media_sessions_open_and_close_are_on_the_audit_chain() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-audit"), &provider, "").boot();
    assert!(
        audit(&node, "media_session_opened").is_empty(),
        "a media session is audited open before any call"
    );

    let caller = admitted_call(&node, &provider, 1);

    // The live call's media session has its open row.
    audited(&node, "media_session_opened", WAIT);
    // Its caller goes away: core ends the session, and its close is on the chain.
    drop(caller);
    audited(&node, "media_session_closed", ENDED_WITHIN);
}

/// From its answer on, a call's life is its media session's, not its request's: a caller that
/// closes its connection once it has the answer (`Connection: close`, as a torn-down `fetch` or a
/// proxy may) has not left the call. Held past the listener's drain grace after that close (5 s)
/// and ended by its caller's media past the request's own deadline (30 s from its arrival), the
/// session's plane is still driven to the end: no answer of it is refused as one of a request no
/// longer live.
#[test]
fn a_call_outlives_its_callers_connection_and_its_requests_deadline() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-closed-line"), &provider, "").boot();
    let (_, ticket) = mint_ticket_as(&node, "e2e-media-closed-line");
    let mut caller = Caller::new(CHANNEL);
    let authorization = e2e_support::bearer(&ticket);
    let offer = caller.offer();

    // `send` asks `Connection: close` and reads the answer to the connection's end.
    let placed = e2e_support::send(
        node.data,
        "POST",
        CALLS,
        &[
            ("Content-Type", "application/sdp"),
            ("Authorization", authorization.as_str()),
        ],
        offer.as_bytes(),
    );
    assert!(
        placed.admitted(),
        "the call: answered {} {}",
        placed.status,
        placed.text()
    );
    connect(&placed, &mut caller, &provider, 1);

    // Past the drain grace from the connection's end: the call is still the media session's.
    std::thread::sleep(Duration::from_secs(8));
    // Its caller's media goes away: core ends the session (its silence bound), past the request's
    // deadline, and the plane's answers to that end are driven.
    drop(caller);
    audited(&node, "media_session_closed", ENDED_WITHIN);
    let log = node.log();
    assert!(
        !log.contains("the admitted request is no longer live"),
        "the call was cut with its request (its connection's end or its deadline); log:\n{log}"
    );
}
