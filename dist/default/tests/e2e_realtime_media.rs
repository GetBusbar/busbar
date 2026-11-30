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

use crate::e2e_support;
use crate::realtime_calls;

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

// ---- MEDIA-OWNED: what ends a call whose caller closed its line --------------------------------

/// How soon core ends a live call for a revocation or a drain: well inside the carrier's silence
/// bound (30 s), so the end read is core's and not the media's own.
const CORE_ENDS_WITHIN: Duration = Duration::from_secs(10);

/// Place a call as a caller that closes its line once it has the answer (`Connection: close`).
fn closed_line_call(node: &Node, ticket: &str, caller: &Caller) -> e2e_support::Reply {
    let authorization = e2e_support::bearer(ticket);
    let offer = caller.offer();
    e2e_support::send(
        node.data,
        "POST",
        CALLS,
        &[
            ("Content-Type", "application/sdp"),
            ("Authorization", authorization.as_str()),
        ],
        offer.as_bytes(),
    )
}

/// The node log's `media_session_closed` lines.
fn closed_lines(node: &Node) -> Vec<String> {
    node.log()
        .lines()
        .filter(|line| line.contains("media_session_closed"))
        .map(str::to_owned)
        .collect()
}

/// r3 (2A-sec REALTIME-CALLS-CORE): every `media_session_closed` row of the node says `word`, the
/// end core decided, never `client_gone`.
fn assert_closed_as(node: &Node, word: &str) {
    let lines = closed_lines(node);
    assert!(
        !lines.is_empty()
            && lines.iter().all(|line| {
                line.contains(&format!("reason=\"{word}\""))
                    || line.contains(&format!("reason={word} "))
                    || line.ends_with(&format!("reason={word}"))
            }),
        "the call's close rows do not say {word}: {lines:#?}"
    );
}

/// A connected closed-line call on a new key: the key, and its caller (driven by the test).
fn connected_closed_line_call(
    node: &Node,
    provider: &Provider,
    name: &str,
) -> (e2e_support::Key, Caller) {
    let key = node.mint(&json!({ "name": name, "allowed_streams": ["test-model"] }));
    let ticket = mint_ticket_for(node, &key.token);
    let mut caller = Caller::new(CHANNEL);
    let placed = closed_line_call(node, &ticket, &caller);
    assert!(
        placed.admitted(),
        "the call: answered {} {}",
        placed.status,
        placed.text()
    );
    connect(&placed, &mut caller, provider, 1);
    (key, caller)
}

/// r2 (2A-sec REALTIME-CALLS-CORE): a closed-line call whose caller never connects is not kept by
/// being media-owned: the carrier's own bound reaps it, its media port is released, and its unit
/// is sealed once.
#[test]
fn a_closed_line_call_that_never_connects_is_reaped_its_port_released_and_sealed_once() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-never-connected"), &provider, "").boot();
    let key = node.mint(&json!({ "name": "e2e-media-never", "allowed_streams": ["test-model"] }));
    let ticket = mint_ticket_for(&node, &key.token);
    std::thread::sleep(SETTLE);
    let records = node.records_of(&key).len();
    let before = udp_sockets(node.pid());

    let caller = Caller::new(CHANNEL);
    let placed = closed_line_call(&node, &ticket, &caller);
    assert!(
        placed.admitted(),
        "the call: answered {} {}",
        placed.status,
        placed.text()
    );
    assert!(
        wait_until(WAIT, || !new_udp(&node, &before).is_empty()),
        "the placed call holds no media port"
    );
    // Its caller never applies the answer: nothing ever connects.
    drop(caller);

    audited(&node, "media_session_closed", ENDED_WITHIN);
    assert!(
        wait_until(WAIT, || new_udp(&node, &before).is_empty()),
        "the reaped call's media port is still held: {:?}",
        new_udp(&node, &before)
    );
    assert!(
        wait_until(WAIT, || node.records_of(&key).len() > records),
        "the reaped call was never sealed; log:\n{}",
        node.log()
    );
    std::thread::sleep(SETTLE);
    assert_eq!(
        node.records_of(&key).len(),
        records + 1,
        "the reaped call is sealed once"
    );
}

/// r2: revoking the key a closed-line call's ticket was minted by ends the live call at once.
#[test]
fn a_revoked_key_closes_its_closed_line_call() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-revoked"), &provider, "").boot();
    let (key, mut caller) = connected_closed_line_call(&node, &provider, "e2e-media-revoked");
    audited(&node, "media_session_opened", WAIT);

    let revoked = node.operator(
        "POST",
        &format!("/api/v1/admin/keys/{}/revoke", key.id),
        None,
    );
    assert_eq!(revoked.status, 200, "the revoke: {}", revoked.text());

    assert!(
        caller.run_until(CORE_ENDS_WITHIN, || !closed_lines(&node).is_empty()),
        "the revoked key's call was not closed; log:\n{}",
        node.log()
    );
    assert_closed_as(&node, "revoked");
}

/// r2: a drain (SIGTERM) ends a live closed-line call at once.
#[test]
fn a_drain_closes_a_closed_line_call() {
    let provider = Provider::start();
    let node = calls_deployment(Deployment::new("media-drained"), &provider, "").boot();
    let (_key, mut caller) = connected_closed_line_call(&node, &provider, "e2e-media-drained");
    audited(&node, "media_session_opened", WAIT);

    node.terminate();

    assert!(
        caller.run_until(CORE_ENDS_WITHIN, || !closed_lines(&node).is_empty()),
        "the drained node's call was not closed; log:\n{}",
        node.log()
    );
    assert_closed_as(&node, "draining");
}

/// m1 (1A REALTIME-CALLS-CORE): a call that outlives its request is billed as one unit for its
/// whole life. Its duration is priced (`session_ms`, one micro a millisecond) under a 4-cent budget
/// (40,000 micros): it is live past the request's deadline (30 s), the budget dries after it, at
/// about 40 s of session, and the call is cut there (within the plane's checkpoint), its close row
/// saying budget; ONE unit is sealed for it, its usage counting the session past the deadline.
#[test]
fn an_outliving_call_is_one_unit_billed_past_its_deadline_and_cut_when_its_budget_dries() {
    let provider = Provider::start();
    let rates = "  rate_card:\n    test-model:\n      units: { text_tokens_in: 0, text_tokens_out: 0, audio_tokens_in: 0, audio_tokens_out: 0, audio_seconds_in: 0, image_tokens_in: 0, video_tokens_in: 0, tool_calls: 0, unitemized_tokens: 0, session_ms: 1 }\n  fees: { per_request: 0, per_session: 0 }\n";
    let node = calls_deployment(Deployment::new("media-outlives-billed"), &provider, rates)
        .section("groups:\n  timed:\n    limits:\n      - { budget: 4, per: total }\n")
        .boot();
    let key = node.mint(&json!({
        "name": "e2e-media-timed", "group": "timed", "allowed_streams": ["test-model"]
    }));
    let ticket = mint_ticket_for(&node, &key.token);
    std::thread::sleep(SETTLE);
    let records = node.records_of(&key).len();

    let placed_at = Instant::now();
    let mut caller = Caller::new(CHANNEL);
    let placed = closed_line_call(&node, &ticket, &caller);
    assert!(
        placed.admitted(),
        "the call: answered {} {}",
        placed.status,
        placed.text()
    );
    connect(&placed, &mut caller, &provider, 1);

    // The caller stays on the call: only the dried budget ends it.
    let cut = caller.run_until(Duration::from_secs(70), || !closed_lines(&node).is_empty());
    let lasted = placed_at.elapsed();
    assert!(cut, "the call was never cut; log:\n{}", node.log());
    assert!(
        lasted >= Duration::from_secs(30),
        "the call was cut before its request's deadline ({lasted:?}); log:\n{}",
        node.log()
    );
    assert_closed_as(&node, "budget");

    assert!(
        wait_until(WAIT, || node.records_of(&key).len() > records),
        "the cut call was never sealed; log:\n{}",
        node.log()
    );
    std::thread::sleep(SETTLE);
    let sealed = node.records_of(&key);
    assert_eq!(
        sealed.len(),
        records + 1,
        "the call is ONE unit: {sealed:#?}"
    );
    let record = &sealed[sealed.len() - 1];
    let session_ms = record["usage"]["classes"]["session_ms"]
        .as_u64()
        .or_else(|| {
            record["usage"]["classes"]["session_ms"]
                .as_str()?
                .parse()
                .ok()
        });
    assert!(
        session_ms.is_some_and(|ms| ms >= 30_000),
        "the call's usage does not count its session past the deadline: {record}"
    );
}
