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

/// One `rate_card:` entry: the model priced per token, every open class explicit 0.
fn rate_card() -> String {
    format!(
        "rate_card:\n  {MODEL}: {{ input_utok: 2000, output_utok: 8000, units: {{ \
         search_units: 0, classifications: 0, web_fetch_requests: 0, unitemized_tokens: 0, \
         images: 0, audio_ms: 0, guardrail_automated_reasoning_policies: 0, \
         guardrail_automated_reasoning_policy_units: 0, guardrail_content_policy_image_units: 0, \
         guardrail_content_policy_units: 0, guardrail_contextual_grounding_policy_units: 0, \
         guardrail_sensitive_information_policy_free_units: 0, \
         guardrail_sensitive_information_policy_units: 0, guardrail_topic_policy_units: 0, \
         guardrail_word_policy_units: 0 }} }}\nper_request_fee: 0\n"
    )
}

/// A decimal integer written as a JSON number or as a string.
fn exact(value: &Value) -> Option<u128> {
    value
        .as_u64()
        .map(u128::from)
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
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
