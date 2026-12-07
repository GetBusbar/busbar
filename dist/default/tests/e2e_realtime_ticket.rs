// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The realtime ticket: a key's holder mints one (`POST /v1/realtime/client_secrets`) and hands it
//! to a browser, which places one call with it (`POST /v1/realtime/calls`). The ticket admits that
//! call once. Presented again it is refused, as a ticket nobody minted is: the one unverified
//! answer, with nothing about which of the two it was.
//!
//! Every call here is a real one ([`realtime_calls`]): the caller's own offer, the node's answer
//! applied, the media connected, and only then the node's dial of the provider.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::e2e_support;
use crate::realtime_calls;

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{Caller, Deployment, Key, Node, PROVIDER_SECRET, WAIT};
use realtime_calls::{
    call, calls_deployment, connect, mint_ticket_as, mint_ticket_for, Provider, CALLS, CHANNEL,
    MINT,
};

/// A realtime provider that answers the mint as a GA provider does and a placed call with a real
/// answer to the offer busbar dialled ([`realtime_calls::Provider`]).
fn provider() -> Provider {
    Provider::start()
}

/// A node whose realtime provider is `provider`.
fn boot(tag: &str, provider: &Provider) -> Node {
    calls_deployment(Deployment::new(tag), provider, "").boot()
}

/// Mint a ticket as a new key's holder.
fn mint_ticket(node: &Node) -> String {
    mint_ticket_as(node, "e2e-ticket").1
}

#[test]
fn a_minted_ticket_admits_one_call() {
    let provider = provider();
    let node = boot("ticket-once", &provider);
    let ticket = mint_ticket(&node);
    let mut caller = Caller::new(CHANNEL);

    let placed = call(&node, Some(&ticket), &caller);

    assert!(
        placed.admitted(),
        "a call presenting a ticket just minted: answered {} {}",
        placed.status,
        placed.text()
    );
    assert_eq!(
        placed.header("www-authenticate"),
        None,
        "an admitted caller is not challenged"
    );
    connect(&placed, &mut caller, &provider, 1);
}

#[test]
fn a_ticket_presented_a_second_time_is_refused() {
    let provider = provider();
    let node = boot("ticket-twice", &provider);
    let ticket = mint_ticket(&node);
    let mut caller = Caller::new(CHANNEL);
    let first = call(&node, Some(&ticket), &caller);
    assert!(
        first.admitted(),
        "the ticket's one call: answered {} {}",
        first.status,
        first.text()
    );
    connect(&first, &mut caller, &provider, 1);

    let second = call(&node, Some(&ticket), &Caller::new(CHANNEL));

    assert!(
        second.is_the_unverified_answer(),
        "the same ticket again: answered {} {}",
        second.status,
        second.text()
    );
    // A spent ticket and one nobody minted are told the same thing.
    let forged = call(
        &node,
        Some("ek_not_a_ticket_anyone_minted"),
        &Caller::new(CHANNEL),
    );
    assert_eq!(
        (second.status, &second.body, second.header_names()),
        (forged.status, &forged.body, forged.header_names()),
        "a spent ticket is told something a forged one is not"
    );
    assert_eq!(
        second.header("www-authenticate"),
        forged.header("www-authenticate")
    );
    // Neither refused call reached the provider: the ticket's one call is its only dial.
    assert_eq!(
        provider.posts(CALLS),
        1,
        "a refused call dialled the provider: {:?}",
        provider.post_heads(CALLS)
    );
}

/// D9105: the mint is the provider's own, made with the deployment's key; the call the ticket
/// places presents the provider's minted secret on the provider leg, sealed in core's ticket
/// record, and never the deployment's key, the ticket or the caller's key.
#[test]
fn a_placed_call_reaches_the_provider_with_its_minted_secret_and_never_the_ticket() {
    let provider = provider();
    let node = boot("ticket-far-end", &provider);
    let (key, ticket) = mint_ticket_as(&node, "e2e-far-end");
    let mut caller = Caller::new(CHANNEL);

    let placed = call(&node, Some(&ticket), &caller);

    assert!(
        placed.admitted(),
        "the call: answered {} {}",
        placed.status,
        placed.text()
    );
    connect(&placed, &mut caller, &provider, 1);
    assert_ne!(
        ticket, PROVIDER_SECRET,
        "the caller is handed core's ticket"
    );
    let minted = provider.post_heads(MINT);
    assert_eq!(
        minted.len(),
        1,
        "the provider is asked to mint once: {minted:?}"
    );
    assert_eq!(
        authorizations(&minted[0]),
        vec!["Bearer k"],
        "the provider's mint is asked with the deployment's key"
    );
    let heads = provider.post_heads(CALLS);
    assert_eq!(heads.len(), 1, "the provider is dialled once: {heads:?}");
    let head = &heads[0];
    assert_eq!(
        authorizations(head),
        vec![format!("Bearer {PROVIDER_SECRET}")],
        "the provider is given the secret it minted, never the deployment's key: {head}"
    );
    assert!(
        !head.contains(&ticket),
        "the ticket reached the provider: {head}"
    );
    assert!(
        !head.contains(&key),
        "the caller's key reached the provider: {head}"
    );
}

/// SDP-NO-TICKET-WALK (INTERFACE-MOVE row 25): a key holder's own call (no ticket, the member
/// chosen by `?model=`) answers its caller first, so its walk's member is admitted with the
/// request from what the plane states beside its accept (W_MEMBER): the call is answered as a
/// placed call (never the silent 502 of a walk admitted unpinned), connects, and reaches the
/// provider once.
#[test]
fn a_key_holders_own_call_names_its_model_and_reaches_the_provider() {
    let provider = provider();
    let node = boot("keyed-call", &provider);
    let key = node
        .mint(&json!({ "name": "e2e-keyed-call", "allowed_streams": ["test-model"] }))
        .token;
    let mut caller = Caller::new(CHANNEL);
    let authorization = e2e_support::bearer(&key);
    let offer = caller.offer();

    let placed = e2e_support::send(
        node.data,
        "POST",
        &format!("{CALLS}?model=test-model"),
        &[
            ("Content-Type", "application/sdp"),
            ("Authorization", authorization.as_str()),
        ],
        offer.as_bytes(),
    );

    assert!(
        (200..300).contains(&placed.status),
        "a key holder's own call: answered {} {}",
        placed.status,
        placed.text()
    );
    connect(&placed, &mut caller, &provider, 1);
    let heads = provider.post_heads(CALLS);
    assert_eq!(heads.len(), 1, "the provider is dialled once: {heads:?}");
    assert!(
        !heads[0].contains(&key),
        "the caller's key reached the provider: {}",
        heads[0]
    );
}

/// The `Authorization` values of a request head, in order.
fn authorizations(head: &str) -> Vec<String> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}

// ---- SESSION-BUDGET-CUT on a placed SDP call ---------------------------------------------------

/// How soon a placed call on a dried hard budget is cut and sealed. The held call otherwise lives
/// until its media gives out (the carrier's silence bound, 30 s, or its own bound, an hour).
const CUT_WITHIN: Duration = Duration::from_secs(10);

/// Place a call presenting `ticket` with `caller`'s offer and read its whole answer (status and
/// body, by its framing: chunked or its `content-length`), keeping the connection open: the
/// browser stays on the call.
fn place_held(node: &Node, ticket: &str, caller: &Caller) -> (u16, String, TcpStream) {
    let offer = caller.offer();
    let mut stream = TcpStream::connect(("127.0.0.1", node.data)).expect("connect to the node");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let head = format!(
        "POST {CALLS} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {ticket}\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n",
        node.data,
        offer.len()
    );
    stream.write_all(head.as_bytes()).expect("send the head");
    stream.write_all(offer.as_bytes()).expect("send the offer");
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = stream.read(&mut chunk).expect("the call's answer head");
        assert!(n > 0, "the node closed before answering the call");
        raw.extend_from_slice(&chunk[..n]);
    };
    // The body by its framing: on a kept connection the node answers a held call chunked;
    // otherwise by its `content-length` (none: empty).
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    let chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim() == "transfer-encoding" && value.contains("chunked")
        })
    });
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == "content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let whole = |raw: &[u8]| {
        if chunked {
            e2e_support::dechunk(&raw[head_end..]).is_ok()
        } else {
            raw.len() >= head_end + length
        }
    };
    while !whole(&raw) {
        let n = stream.read(&mut chunk).expect("the call's answer body");
        assert!(n > 0, "the node closed inside the call's answer");
        raw.extend_from_slice(&chunk[..n]);
    }
    let end = if chunked {
        raw.len()
    } else {
        head_end + length
    };
    let answer = e2e_support::Reply::parse(&raw[..end]);
    (answer.status, answer.text(), stream)
}

/// The answer status a placed call states (`POST /v1/realtime/calls`, `201 Created`); its key's
/// ticket mint is answered `200`. A record's `status` is the answer's HTTP status it sealed.
const PLACED: u64 = 201;

/// The key's records of its placed call: those whose sealed answer `status` is the call's
/// ([`PLACED`]), whatever else of the key sealed and whenever (its ticket mint is a `200`). The
/// call is one unit, so there is at most one. Its session fee is a fee unit: the record states it
/// in `usage.fee_count`, never as a usage class (#21; the record contract `e2e_live_dialects` and
/// `e2e_websocket_upgrade` hold for a live session).
fn call_records(node: &Node, key: &Key) -> Vec<Value> {
    node.records_of(key)
        .into_iter()
        .filter(|record| record["status"].as_u64() == Some(PLACED))
        .collect()
}

/// The key's sealed record of its placed call ([`call_records`]), once there is one.
fn call_record(node: &Node, key: &Key) -> Option<Value> {
    call_records(node, key).into_iter().next()
}

/// SESSION-BUDGET-CUT on the SDP door: a placed call is a session busbar holds (its media bridges,
/// the carrier's hold), so the checkpoint that dries a hard budget cuts it, as it cuts an upgraded
/// socket's. The call's own fee (`per_session`, core's fee unit, 1 minor unit under `fees` = 10,000 micros; its
/// duration class `session_ms` is priced 0) dries its key's one-cent budget: the held call is cut
/// at once and its unit sealed at the cut, billed the fee and nothing beyond, where an unbudgeted
/// call on the same node is held on.
#[test]
fn a_placed_call_on_a_dried_hard_budget_is_cut_and_sealed_at_the_cut() {
    let provider = provider();
    let rates = "  rate_card:\n    test-model:\n      units: { text_tokens_in: 0, text_tokens_out: 0, audio_tokens_in: 0, audio_tokens_out: 0, audio_seconds_in: 0, image_tokens_in: 0, video_tokens_in: 0, tool_calls: 0, unitemized_tokens: 0, session_ms: 0 }\n  fees: { per_request: 0, per_session: 1 }\n";
    let node = calls_deployment(Deployment::new("ticket-budget-cut"), &provider, rates)
        .section("groups:\n  capped:\n    limits:\n      - { budget: 1, per: total }\n")
        .boot();

    // The control: a call no budget bounds is held, unsealed, while its caller stays on it. This
    // is what proves the rig places a call busbar holds: its media connected and the provider
    // was dialled.
    let open = node.mint(&json!({ "name": "e2e-open", "allowed_streams": ["test-model"] }));
    let ticket = mint_ticket_for(&node, &open.token);
    let mut open_caller = Caller::new(CHANNEL);
    let (status, answer, _open_call) = place_held(&node, &ticket, &open_caller);
    assert_eq!(
        status,
        201,
        "the unbudgeted call is placed; log:\n{}",
        node.log()
    );
    open_caller.answer(&answer);
    assert!(
        open_caller.connect(WAIT),
        "the unbudgeted call's media never connected; log:\n{}",
        node.log()
    );
    assert!(
        e2e_support::wait_until(WAIT, || provider.posts(CALLS) >= 1),
        "the unbudgeted call never reached the provider; log:\n{}",
        node.log()
    );
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        call_record(&node, &open),
        None,
        "an unbudgeted placed call is held, not sealed; log:\n{}",
        node.log()
    );

    // The budgeted call: its fee dries the one-cent budget the moment it is placed. Its caller
    // takes the answer and tries to connect; the cut may come first, so the cut is what is read.
    let capped = node.mint(&json!({
        "name": "e2e-capped", "group": "capped", "allowed_streams": ["test-model"]
    }));
    let ticket = mint_ticket_for(&node, &capped.token);
    let mut capped_caller = Caller::new(CHANNEL);
    let (status, answer, _capped_call) = place_held(&node, &ticket, &capped_caller);
    assert_eq!(
        status,
        201,
        "the budgeted call is placed; log:\n{}",
        node.log()
    );
    let until = Instant::now() + CUT_WITHIN;
    capped_caller.answer(&answer);
    let _ = capped_caller.connect(CUT_WITHIN);
    let record = loop {
        if let Some(record) = call_record(&node, &capped) {
            break record;
        }
        assert!(
            Instant::now() < until,
            "the held call on a dried hard budget was never cut (it runs to its bound); log:\n{}",
            node.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    // The session fee the plane reported (`per_session` 1) is the record's one fee, never a usage
    // class too (#21).
    assert_eq!(
        record["usage"]["fee_count"].as_u64(),
        Some(1),
        "the cut call is billed its fee once: {record}"
    );
    assert!(
        !record["usage"]["classes"]
            .as_object()
            .is_some_and(|classes| classes.iter().any(|(class, _)| class == "per_session")),
        "a fee unit is never billed as a usage class too: {record}"
    );
    // Nothing is charged beyond the report that dried the budget.
    let until = Instant::now() + WAIT;
    loop {
        let page = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(page.status, 200, "{}", page.text());
        let usage = page.json();
        let spend = usage["total"]["spend_micros"]
            .as_u64()
            .or_else(|| usage["total"]["spend_micros"].as_str()?.parse().ok());
        if spend.is_some_and(|micros| micros > 0) {
            assert_eq!(spend, Some(10_000), "{usage}");
            break;
        }
        assert!(Instant::now() < until, "usage never filed: {usage}");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        call_records(&node, &capped).len(),
        1,
        "the cut call sealed once"
    );
}

// ---- MEDIA-OWNED: a held call is not its connection's other requests' -------------------------

/// Whether the node's log holds a `media_session_closed` row whose reason is `word`.
fn closed_as(log: &str, word: &str) -> bool {
    log.lines().any(|line| {
        line.contains("media_session_closed")
            && (line.contains(&format!("reason=\"{word}\""))
                || line.contains(&format!("reason={word}")))
    })
}

/// r1 (2A-sec REALTIME-CALLS-CORE): a call whose life is its media session's is not cut by what
/// befalls another request on its connection. A sibling request on the same kept connection whose
/// body never comes passes its deadline (the request deadline, 30 s): the connection is stopped
/// for it, and the held call goes on (its caller driven the whole time), never closed as a client
/// gone.
#[test]
fn a_sibling_requests_deadline_on_the_same_connection_never_cuts_a_held_call() {
    let provider = provider();
    let node = boot("ticket-sibling", &provider);
    let ticket = mint_ticket(&node);
    let mut caller = Caller::new(CHANNEL);
    let (status, answer, mut line) = place_held(&node, &ticket, &caller);
    assert_eq!(status, 201, "the call is placed; log:\n{}", node.log());
    caller.answer(&answer);
    assert!(
        caller.connect(WAIT),
        "the call's media never connected; log:\n{}",
        node.log()
    );
    assert!(
        e2e_support::wait_until(WAIT, || provider.posts(CALLS) >= 1),
        "the call never reached the provider; log:\n{}",
        node.log()
    );

    // The sibling: a head on the same connection whose body never comes.
    let sibling = format!(
        "POST {CALLS} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/sdp\r\n\
         Content-Length: 64\r\n\r\n",
        node.data
    );
    line.write_all(sibling.as_bytes())
        .expect("send the sibling's head");
    // Past the sibling's deadline, the caller driven all along.
    let _ = caller.run_until(Duration::from_secs(36), || false);

    let log = node.log();
    assert!(
        !closed_as(&log, "client_gone"),
        "a sibling request's deadline cut the held call; log:\n{log}"
    );
}

/// REALTIME-METADATA: a node serving the realtime plane answers the RFC 9728 protected-resource
/// document at the path its 401 challenge names: the plane's audience as `resource`, and the
/// `Authorization` header as the one bearer method.
#[test]
fn the_realtime_plane_serves_its_protected_resource_metadata() {
    let provider = provider();
    let deployment = calls_deployment(Deployment::new("realtime-prm"), &provider, "");
    let public_url = deployment.public_url();
    let node = deployment.boot();

    let answer = e2e_support::send(
        node.data,
        "GET",
        "/.well-known/oauth-protected-resource/v1/realtime",
        &[],
        b"",
    );
    assert_eq!(
        answer.status,
        200,
        "the document is served ({}); log:\n{}",
        answer.text(),
        node.log()
    );
    let document = answer.json();
    assert_eq!(
        document["resource"].as_str(),
        Some(format!("{public_url}/v1/realtime").as_str()),
        "the resource is the plane's audience: {document}"
    );
    assert_eq!(
        document["bearer_methods_supported"]
            .as_array()
            .map(|methods| methods
                .iter()
                .map(|m| m.as_str().unwrap_or(""))
                .collect::<Vec<_>>()),
        Some(vec!["header"]),
        "{document}"
    );
}
