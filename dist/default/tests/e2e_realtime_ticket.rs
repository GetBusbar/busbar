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

mod common;
mod e2e_support;
mod realtime_calls;

use e2e_support::{Caller, Deployment, Node, PROVIDER_SECRET};
use realtime_calls::{
    call, calls_deployment, connect, mint_ticket_as, Provider, CALLS, CHANNEL, MINT,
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

/// The `Authorization` values of a request head, in order.
fn authorizations(head: &str) -> Vec<String> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
        .map(|(_, value)| value.trim().to_owned())
        .collect()
}
