// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY: Anthropic's token count (`POST /v1/messages/count_tokens`) is served through the real binary
//! and governed like Messages (owner ruling, 19 Nov): the key's pools are walked, the call is counted
//! as one request and audited, and nothing is priced (Anthropic bills no count). The model is priced on
//! the rate card, so a count billed by mistake shows as spend.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::time::Instant;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, chat_answer, post_json, send, Deployment, Scripted, WAIT};

/// The model the count names; the rate card prices it.
const MODEL: &str = "count-model";
/// What the scripted far end counts.
const INPUT_TOKENS: u64 = 12;

/// The model's per-token prices, in micro-units per token (`units.input`, `units.output`).
const INPUT_UTOK: u128 = 2000;
const OUTPUT_UTOK: u128 = 8000;

/// The `pools:` block: the model, plaintext to the loopback upstream accepted, and the card pricing
/// it per token, every declared class at the figure 1.5.5 billed it at (`common::llm_card`; a
/// present rate card is complete: BUSBAR-3118), no flat fee.
fn pools_block() -> String {
    format!(
        "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
         insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
         rate_card:\n{}  fees: {{ per_request: 0 }}\n",
        common::llm_card::lane(MODEL, INPUT_UTOK, OUTPUT_UTOK)
    )
}

/// A decimal integer written as a JSON number or as a string.
fn exact(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}

/// The key's usage row once it carries `requests` calls (filed on the flush interval).
fn filed(node: &e2e_support::Node, key: &str, requests: u128) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(reply.status, 200, "the usage read: {}", reply.text());
        let usage = reply.json();
        let row = usage["by_key"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == key))
            .cloned();
        if row.as_ref().and_then(|row| exact(&row["requests"])) == Some(requests) {
            return row.expect("the key's row");
        }
        assert!(
            Instant::now() < deadline,
            "the engine never filed {requests} request(s) for the key: {usage}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// The boot proof beside the count: a plain chat call on the same priced card is served and billed at
/// the card's exact price.
#[test]
fn e2e_count_tokens_beside_a_plain_chat_billed_at_the_exact_price() {
    let upstream = Scripted::start(200, &chat_answer(7, 3));
    let node = Deployment::new("count-tokens-chat")
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&pools_block())
        .boot();
    let key = node.mint(&json!({ "name": "count-tokens-chat", "allowed_pools": [MODEL] }));
    let chat =
        json!({ "model": MODEL, "messages": [{ "role": "user", "content": "ping" }] }).to_string();
    let reply = post_json(
        node.data,
        "/v1/chat/completions",
        &key.token,
        chat.as_bytes(),
    );
    assert_eq!(reply.status, 200, "the chat is served: {}", reply.text());
    assert_eq!(upstream.posts("chat/completions"), 1);
    let row = filed(&node, key.id.as_str(), 1);
    assert_eq!(
        exact(&row["spend_micros"]),
        Some(7 * INPUT_UTOK + 3 * OUTPUT_UTOK),
        "the chat is billed at the card's exact price: {row}"
    );
}

#[test]
fn e2e_count_tokens_is_served_counted_and_never_billed() {
    let upstream = Scripted::start(200, &json!({ "input_tokens": INPUT_TOKENS }));
    let node = Deployment::new("count-tokens")
        .keyless_provider("mock", "anthropic", &upstream.url(""))
        .section(&pools_block())
        .boot();
    let key = node.mint(&json!({ "name": "count-tokens", "allowed_pools": [MODEL] }));

    let body = json!({ "model": MODEL, "messages": [{ "role": "user", "content": "count me" }] })
        .to_string();
    let authorization = bearer(&key.token);
    let reply = send(
        node.data,
        "POST",
        "/v1/messages/count_tokens",
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
            ("anthropic-version", "2023-06-01"),
        ],
        body.as_bytes(),
    );
    assert_eq!(reply.status, 200, "the count is served: {}", reply.text());
    assert_eq!(
        exact(&reply.json()["input_tokens"]),
        Some(u128::from(INPUT_TOKENS)),
        "{}",
        reply.text()
    );
    assert_eq!(
        upstream.posts("count_tokens"),
        1,
        "the count reached the provider once"
    );

    // The count is one request of the key, filed on the flush interval, and priced at nothing.
    let row = filed(&node, key.id.as_str(), 1);
    assert_eq!(
        exact(&row["spend_micros"]),
        Some(0),
        "a count is never billed: {row}"
    );
}

/// MONEY-DECLARED-UNITS: the model a key spends its budget on, beside [`MODEL`], on its own far end.
const SPEND_MODEL: &str = "spend-model";
/// What the spend model's far end reports for one message: three input and two output tokens, at
/// [`INPUT_UTOK`] and [`OUTPUT_UTOK`] 6,000 + 16,000 micro-units, 2.2 minor units: past the budget.
const SPEND_INPUT: u64 = 3;
const SPEND_OUTPUT: u64 = 2;

/// One Anthropic call to `path` on the data port with `body`.
fn anthropic(
    node: &e2e_support::Node,
    path: &str,
    token: &str,
    body: &Value,
) -> e2e_support::Reply {
    let authorization = bearer(token);
    send(
        node.data,
        "POST",
        path,
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
            ("anthropic-version", "2023-06-01"),
        ],
        body.to_string().as_bytes(),
    )
}

/// A message (or a count of one) naming `model`.
fn message(model: &str) -> Value {
    json!({ "model": model, "max_tokens": 16, "messages": [{ "role": "user", "content": "hi" }] })
}

/// The key's own usage, as the operator reads it: its requests and its spend in minor units.
fn key_usage(node: &e2e_support::Node, id: &str) -> (Option<u128>, Option<u128>) {
    let reply = node.operator("GET", &format!("/api/v1/admin/keys/{id}/usage"), None);
    assert_eq!(reply.status, 200, "the key's usage read: {}", reply.text());
    let usage = reply.json();
    (exact(&usage["requests"]), exact(&usage["spend_cents"]))
}

/// The key's usage once it carries `requests` requests (usage lands after the answer).
fn key_usage_after(
    node: &e2e_support::Node,
    id: &str,
    requests: u128,
) -> (Option<u128>, Option<u128>) {
    let deadline = Instant::now() + WAIT;
    loop {
        let now = key_usage(node, id);
        if now.0.is_some_and(|filed| filed >= requests) {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "the key's {requests} request(s) never landed in its usage: {now:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The key's usage once it reads `want`, or what it reads when the wait ends: a fee charged at
/// admission and refunded when the unit ends is seen in flight, never once the unit has settled.
fn key_usage_settled(
    node: &e2e_support::Node,
    id: &str,
    want: (Option<u128>, Option<u128>),
) -> (Option<u128>, Option<u128>) {
    let deadline = Instant::now() + WAIT;
    loop {
        let now = key_usage(node, id);
        if now == want || Instant::now() >= deadline {
            return now;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Two models on two far ends, both priced on the card, a per-request fee, and the group `capped`
/// holding `cap`: the deployment the declared-units proofs boot.
fn capped(tag: &str, count: &Scripted, spend: &Scripted, cap: &str) -> e2e_support::Node {
    Deployment::new(tag)
        .keyless_provider("counter", "anthropic", &count.url(""))
        .keyless_provider("spender", "anthropic", &spend.url(""))
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: counter\n    {SPEND_MODEL}:\n      \
             provider: spender\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}{}  fees: {{ per_request: 1 }}\n",
            common::llm_card::lane(MODEL, INPUT_UTOK, OUTPUT_UTOK),
            common::llm_card::lane(SPEND_MODEL, INPUT_UTOK, OUTPUT_UTOK)
        ))
        .section(&format!("groups:\n  capped:\n    limits:\n      - {cap}\n"))
        .boot()
}

/// MONEY-DECLARED-UNITS (DESIGN-REFINE point 4): a route that declares no money unit is never
/// refused for money. Once a key's budget is spent, its token count is still served (counted as one
/// request, billed nothing, its fee included), while a message on the same model is refused with
/// the budget's code before any byte reaches the provider.
#[test]
fn e2e_count_tokens_on_a_spent_budget_is_served_and_never_billed_while_a_message_is_refused() {
    let count = Scripted::start(200, &json!({ "input_tokens": INPUT_TOKENS }));
    let spend = Scripted::start(
        200,
        &json!({
            "id": "msg_spend", "type": "message", "role": "assistant", "model": SPEND_MODEL,
            "content": [{ "type": "text", "text": "spent" }],
            "stop_reason": "end_turn", "stop_sequence": null,
            "usage": { "input_tokens": SPEND_INPUT, "output_tokens": SPEND_OUTPUT }
        }),
    );
    // A budget of two minor units: the one message (2.2 units and its fee of 1) spends it.
    let node = capped(
        "count-tokens-spent",
        &count,
        &spend,
        "{ budget: 2, per: day }",
    );
    let key = node.mint(&json!({
        "name": "count-tokens-spent",
        "allowed_pools": [MODEL, SPEND_MODEL],
        "group": "capped"
    }));

    let spent = anthropic(&node, "/v1/messages", &key.token, &message(SPEND_MODEL));
    assert_eq!(
        spent.status,
        200,
        "the message that spends the budget: {}",
        spent.text()
    );
    let (requests, before) = key_usage_after(&node, key.id.as_str(), 1);
    assert_eq!(requests, Some(1));
    assert!(
        before.is_some_and(|cents| cents >= 2),
        "the budget is spent: {before:?}"
    );

    let counted = anthropic(
        &node,
        "/v1/messages/count_tokens",
        &key.token,
        &message(MODEL),
    );
    assert_eq!(
        counted.status,
        200,
        "a count is never refused for money: {}",
        counted.text()
    );
    assert_eq!(
        exact(&counted.json()["input_tokens"]),
        Some(u128::from(INPUT_TOKENS)),
        "{}",
        counted.text()
    );
    assert_eq!(
        count.posts("count_tokens"),
        1,
        "the count reached the provider once"
    );
    assert_eq!(
        key_usage_settled(&node, key.id.as_str(), (Some(2), before)),
        (Some(2), before),
        "the count is one more request of the key and billed nothing, not even the fee"
    );

    let refused = anthropic(&node, "/v1/messages", &key.token, &message(MODEL));
    assert_ne!(
        refused.status, 200,
        "a message on a spent budget is refused"
    );
    assert!(
        refused.text().contains("budget"),
        "the refusal names the budget: {}",
        refused.text()
    );
    assert_eq!(
        count.posts("/v1/messages"),
        1,
        "the refused message never reached the provider (its one request is the count)"
    );
}

/// A route that declares no money unit is still a counted unit: the group's request rate refuses a
/// count past it, as it would any request (DESIGN-REFINE point 2: grant, limits and audit always).
#[test]
fn e2e_count_tokens_past_a_request_cap_is_refused_like_any_request() {
    let count = Scripted::start(200, &json!({ "input_tokens": INPUT_TOKENS }));
    let spend = Scripted::start(200, &json!({}));
    let node = capped(
        "count-tokens-rate",
        &count,
        &spend,
        "{ requests: 1, per: day }",
    );
    let key = node.mint(&json!({
        "name": "count-tokens-rate",
        "allowed_pools": [MODEL],
        "group": "capped"
    }));

    let first = anthropic(
        &node,
        "/v1/messages/count_tokens",
        &key.token,
        &message(MODEL),
    );
    assert_eq!(first.status, 200, "the key's one request: {}", first.text());
    let second = anthropic(
        &node,
        "/v1/messages/count_tokens",
        &key.token,
        &message(MODEL),
    );
    assert_eq!(
        second.status,
        429,
        "past the request cap: {}",
        second.text()
    );
    assert_eq!(
        count.posts("count_tokens"),
        1,
        "the refused count never reached the provider"
    );
}
