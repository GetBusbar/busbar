// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY + SECURITY: a model's lifetime request cap (`models.<m>.max_requests`) is enforced. Once
//! the cap is spent the model is budget-exhausted in every pool it is a member of (the budget is
//! lane-global, docs/circuit-breaker.md), so a pool over it alone is exhausted and its default
//! `on_exhausted: reject` answers `503` with `Retry-After` (docs/failover.md "Pool exhaustion"),
//! and the provider is never dialled again for it. A model with no cap keeps serving.
//!
//! Every fact here crossed a socket: the real binary on a written deployment, a scripted provider
//! on loopback.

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

use busbar_contract::json::json;
use e2e_support::{chat_answer, post_json, Deployment, Key, Node, Reply, Scripted};

/// The model under a lifetime cap of [`CAP`] requests.
const CAPPED: &str = "capped-model";
/// The model with no cap, on the same provider: the node keeps serving it.
const OPEN: &str = "open-model";
/// The configured `max_requests` of [`CAPPED`].
const CAP: usize = 1;
/// Two pools over [`CAPPED`] alone: its one budget spans both.
const FIRST: &str = "first";
const SECOND: &str = "second";
/// The pool over [`OPEN`] alone.
const SPARE: &str = "spare";
/// The rate card's per-token price, in micro-units, for input and output alike.
const UTOK: u64 = 4000;

/// One `pools.rate_card:` entry: the model priced per token (an unwritten write tier at the input
/// rate, as 1.5.5 billed it), every open class explicit 0.
fn rate_entry(model: &str) -> String {
    format!(
        "    {model}: {{ units: {{ input: {UTOK}, output: {UTOK}, cache_read: 0, \
         cache_write: {UTOK}, search_units: 0, classifications: 0, web_fetch_requests: 0, \
         unitemized_tokens: 0, \
         images: 0, audio_ms: 0, guardrail_automated_reasoning_policies: 0, \
         guardrail_automated_reasoning_policy_units: 0, guardrail_content_policy_image_units: 0, \
         guardrail_content_policy_units: 0, guardrail_contextual_grounding_policy_units: 0, \
         guardrail_sensitive_information_policy_free_units: 0, \
         guardrail_sensitive_information_policy_units: 0, guardrail_topic_policy_units: 0, \
         guardrail_word_policy_units: 0 }} }}\n"
    )
}

/// One keyless OpenAI provider at `upstream`; [`CAPPED`] with `max_requests: CAP` in [`FIRST`]
/// and [`SECOND`]; [`OPEN`] with no cap in [`SPARE`].
fn deployment(upstream: &Scripted) -> Node {
    Deployment::new("max-requests")
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {CAPPED}:\n      provider: mock\n      max_requests: {CAP}\n    \
             {OPEN}:\n      provider: mock\n  \
             {FIRST}:\n    members:\n      - {{ model: {CAPPED} }}\n  \
             {SECOND}:\n    members:\n      - {{ model: {CAPPED} }}\n  \
             {SPARE}:\n    members:\n      - {{ model: {OPEN} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}{}  fees: {{ per_request: 0 }}\n",
            rate_entry(CAPPED),
            rate_entry(OPEN)
        ))
        .boot()
}

/// One OpenAI chat request naming `pool`.
fn chat(node: &Node, key: &Key, pool: &str) -> Reply {
    let body = json!({ "model": pool, "messages": [{ "role": "user", "content": "hi" }] })
        .to_string()
        .into_bytes();
    post_json(node.data, "/v1/chat/completions", &key.token, &body)
}

/// The exhausted pool's refusal: `503` with a whole-second `Retry-After` of at least one.
fn assert_exhausted(refused: &Reply, pool: &str) {
    assert_eq!(
        refused.status,
        503,
        "pool `{pool}` holds only a model whose max_requests is spent: {}",
        refused.text()
    );
    let header = refused.header("retry-after").unwrap_or_else(|| {
        panic!(
            "an exhausted pool's 503 states Retry-After: {:?}",
            refused.headers
        )
    });
    let seconds: u64 = header
        .parse()
        .unwrap_or_else(|_| panic!("Retry-After is whole seconds: {header:?}"));
    assert!(
        seconds >= 1,
        "Retry-After is at least one second: {seconds}"
    );
}

#[test]
fn max_requests_caps_the_model_across_every_pool_and_refuses_503_without_dialling() {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let node = deployment(&upstream);
    let key = node.mint(&json!({
        "name": "max-requests",
        "allowed_pools": [FIRST, SECOND, SPARE],
    }));

    for n in 1..=CAP {
        let served = chat(&node, &key, FIRST);
        assert_eq!(
            served.status,
            200,
            "request {n} is within the cap of {CAP}: {}",
            served.text()
        );
    }
    assert_eq!(
        upstream.posts("chat/completions"),
        CAP,
        "every request within the cap reached the provider"
    );

    // The cap is the model's, not the pool's: the other pool over it is exhausted too.
    assert_exhausted(&chat(&node, &key, SECOND), SECOND);
    assert_exhausted(&chat(&node, &key, FIRST), FIRST);
    assert_eq!(
        upstream.posts("chat/completions"),
        CAP,
        "a request past the model's max_requests reached the provider"
    );

    // The refusal is the cap's, not a broken node: the uncapped model on the same provider serves.
    let open = chat(&node, &key, SPARE);
    assert_eq!(
        open.status,
        200,
        "the uncapped model still serves: {}",
        open.text()
    );
    assert_eq!(upstream.posts("chat/completions"), CAP + 1);
}
