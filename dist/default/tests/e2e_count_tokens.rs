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

mod common;
mod e2e_support;

use std::time::Instant;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, send, Deployment, Scripted, WAIT};

/// The model the count names; the rate card prices it.
const MODEL: &str = "count-model";
/// What the scripted far end counts.
const INPUT_TOKENS: u64 = 12;

/// The open classes the llm plane declares beside its token classes, each priced explicitly 0 (a
/// present rate card is complete: BUSBAR-3118).
const OPEN_CLASSES: &[&str] = &[
    "search_units",
    "classifications",
    "web_fetch_requests",
    "unitemized_tokens",
    "images",
    "audio_ms",
    "guardrail_automated_reasoning_policies",
    "guardrail_automated_reasoning_policy_units",
    "guardrail_content_policy_image_units",
    "guardrail_content_policy_units",
    "guardrail_contextual_grounding_policy_units",
    "guardrail_sensitive_information_policy_free_units",
    "guardrail_sensitive_information_policy_units",
    "guardrail_topic_policy_units",
    "guardrail_word_policy_units",
    "cache_write_30m",
    "cache_write_12h",
    "code_execution_requests",
    "image_tool_uncached_text_input_tokens",
    "image_tool_cached_text_input_tokens",
    "image_tool_text_input_cache_unknown_tokens",
    "image_tool_uncached_image_input_tokens",
    "image_tool_cached_image_input_tokens",
    "image_tool_image_input_cache_unknown_tokens",
    "image_tool_uncached_input_tokens",
    "image_tool_cached_input_tokens",
    "image_tool_input_cache_unknown_tokens",
    "image_tool_text_output_tokens",
    "image_tool_image_output_tokens",
    "image_tool_output_tokens",
    "image_generation_completed_calls",
    "code_interpreter_completed_calls",
    "hosted_shell_completed_calls",
    "characters",
    "interactions_flex_input_tokens",
    "interactions_flex_output_tokens",
    "interactions_flex_cache_read_tokens",
    "interactions_priority_input_tokens",
    "interactions_priority_output_tokens",
    "interactions_priority_cache_read_tokens",
];

/// The model's per-token prices, in micro-units (`input_utok`, `output_utok`).
const INPUT_UTOK: u128 = 2000;
const OUTPUT_UTOK: u128 = 8000;

/// The `rate_card:`: the model priced per token, every open class explicit 0, no flat fee.
fn rate_card() -> String {
    let units: Vec<String> = OPEN_CLASSES
        .iter()
        .map(|class| format!("{class}: 0"))
        .collect();
    format!(
        "rate_card:\n  {MODEL}: {{ input_utok: {INPUT_UTOK}, output_utok: {OUTPUT_UTOK}, units: {{ {} }} }}\nper_request_fee: 0\n",
        units.join(", ")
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
        .section(&format!("models:\n  {MODEL}:\n    provider: mock\n"))
        .section(
            "llm:\n  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n",
        )
        .section(&rate_card())
        .boot();
    let key = node.mint(&json!({ "name": "count-tokens-chat" }));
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
        .section(&format!("models:\n  {MODEL}:\n    provider: mock\n"))
        .section(
            "llm:\n  insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n",
        )
        .section(&rate_card())
        .boot();
    let key = node.mint(&json!({ "name": "count-tokens" }));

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
    let deadline = Instant::now() + WAIT;
    let usage = loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(reply.status, 200, "the usage read: {}", reply.text());
        let usage = reply.json();
        let filed = usage["by_key"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["id"] == key.id.as_str()))
            .and_then(|row| exact(&row["requests"]));
        if filed == Some(1) {
            break usage;
        }
        assert!(
            Instant::now() < deadline,
            "the engine never counted the request for the key: {usage}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let key_row = usage["by_key"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == key.id.as_str()))
        .expect("the key's row");
    assert_eq!(
        exact(&key_row["spend_micros"]),
        Some(0),
        "a count is never billed: {usage}"
    );
    assert_eq!(
        exact(&usage["total"]["spend_micros"]),
        Some(0),
        "nothing is billed: {usage}"
    );
}
