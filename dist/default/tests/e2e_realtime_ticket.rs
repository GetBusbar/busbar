// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The realtime ticket: a key's holder mints one (`POST /v1/realtime/client_secrets`) and hands it
//! to a browser, which places one call with it (`POST /v1/realtime/calls`). The ticket admits that
//! call once. Presented again it is refused, as a ticket nobody minted is: the one unverified
//! answer, with nothing about which of the two it was.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{
    bearer, post_json, realtime, realtime_mint_answer, realtime_section, send, Deployment, Node,
    Reply, Scripted, PROVIDER_SECRET,
};

/// A browser's offer: one audio line and one data channel, as an OpenAI Realtime client sends.
const OFFER: &str = "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
a=group:BUNDLE 0 1\r\na=msid-semantic: WMS\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n\
a=ice-ufrag:e2eU\r\na=ice-pwd:e2ePasswordOfTwentyTwoCh\r\n\
a=fingerprint:sha-256 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB:4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF\r\n\
a=setup:actpass\r\na=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n\
a=ice-ufrag:e2eU\r\na=ice-pwd:e2ePasswordOfTwentyTwoCh\r\n\
a=fingerprint:sha-256 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB:4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF\r\n\
a=setup:actpass\r\na=mid:1\r\na=sctp-port:5000\r\n";

/// The provider is plaintext on loopback: only the plane's own audited acceptance admits that dial
/// (configuration.md, "The plaintext rule"; no loopback exemption). The mint dials it (D9105), so
/// every node here states it.
const LOOPBACK: &str =
    "  insecure_transport: { accept: plaintext, reason: \"loopback test provider\" }\n";

/// A realtime provider that answers the mint as a GA provider does ([`realtime_mint_answer`]) until
/// [`placing`] sets it to answer a placed call: what the plane makes of the provider's answer to a
/// placed call is the plane's own suite's subject, not admission's.
fn provider() -> Scripted {
    Scripted::start(200, &realtime_mint_answer())
}

/// The provider, its mint done, answers every placed call the same way.
fn placing(provider: &Scripted) {
    provider.set(201, &json!({}));
}

/// A node whose realtime provider is `provider`.
fn boot(tag: &str, provider: &Scripted) -> Node {
    realtime(Deployment::new(tag), &provider.url(""))
        .section(&realtime_section(LOOPBACK))
        .boot()
}

/// Mint a ticket as a new key's holder.
fn mint_ticket(node: &Node) -> String {
    mint_ticket_as(node, "e2e-ticket").1
}

/// Mint a ticket as a new key's holder: the key's token and the ticket.
fn mint_ticket_as(node: &Node, name: &str) -> (String, String) {
    // Key access is deny by default: the mint's ENTITLE asks `streams:test-model`, the grant the
    // key holds under `allowed_streams` (configuration.md).
    let key = node.mint(&json!({ "name": name, "allowed_streams": ["test-model"] }));
    let minted = post_json(
        node.data,
        "/v1/realtime/client_secrets",
        &key.token,
        br#"{"session":{"type":"realtime","model":"test-model"}}"#,
    );
    assert_eq!(minted.status, 200, "the mint: {}", minted.text());
    fn find(value: &Value) -> Option<String> {
        if let Some(text) = value.as_str() {
            text.starts_with("ek_").then(|| text.to_owned())
        } else if let Some(items) = value.as_array() {
            items.iter().find_map(find)
        } else {
            value
                .as_object()
                .and_then(|members| members.iter().find_map(|(_, member)| find(member)))
        }
    }
    let ticket = find(&minted.json())
        .unwrap_or_else(|| panic!("a mint states its ticket: {}", minted.text()));
    (key.token, ticket)
}

/// Place a call presenting `ticket` as the browser does.
fn call(node: &Node, ticket: &str) -> Reply {
    let authorization = bearer(ticket);
    send(
        node.data,
        "POST",
        "/v1/realtime/calls",
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/sdp"),
        ],
        OFFER.as_bytes(),
    )
}

#[test]
fn a_minted_ticket_admits_one_call() {
    let provider = provider();
    let node = boot("ticket-once", &provider);
    let ticket = mint_ticket(&node);
    placing(&provider);

    let placed = call(&node, &ticket);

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
}

#[test]
fn a_ticket_presented_a_second_time_is_refused() {
    let provider = provider();
    let node = boot("ticket-twice", &provider);
    let ticket = mint_ticket(&node);
    placing(&provider);
    let first = call(&node, &ticket);
    assert!(
        first.admitted(),
        "the ticket's one call: answered {} {}",
        first.status,
        first.text()
    );

    let second = call(&node, &ticket);

    assert!(
        second.is_the_unverified_answer(),
        "the same ticket again: answered {} {}",
        second.status,
        second.text()
    );
    // A spent ticket and one nobody minted are told the same thing.
    let forged = call(&node, "ek_not_a_ticket_anyone_minted");
    assert_eq!(
        (second.status, &second.body, second.header_names()),
        (forged.status, &forged.body, forged.header_names()),
        "a spent ticket is told something a forged one is not"
    );
    assert_eq!(
        second.header("www-authenticate"),
        forged.header("www-authenticate")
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
    placing(&provider);

    let placed = call(&node, &ticket);

    assert!(
        placed.admitted(),
        "the call: answered {} {}",
        placed.status,
        placed.text()
    );
    assert_ne!(
        ticket, PROVIDER_SECRET,
        "the caller is handed core's ticket"
    );
    let minted = provider.post_heads("/v1/realtime/client_secrets");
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
    let heads = provider.post_heads("/v1/realtime/calls");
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

/// The `Authorization` values of a request head, in order.
fn authorizations(head: &str) -> Vec<String> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}
