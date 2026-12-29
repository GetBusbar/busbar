// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Context-length failover, as docs/failover.md ("Context-length failover") publishes it:
//!
//! > When a request is too large for a member (the provider returns a context-length error), Busbar
//! > does not penalize the lane: it was healthy; the request simply did not fit. Instead, it excludes
//! > from this request's candidate set any member whose declared `context_max` is <= the failed
//! > lane's, then retries to a larger (or unknown-context) member.
//!
//! The far end's refusal is the OpenAI context-length error the llm plane classifies as one: HTTP 400
//! with `error.code: context_length_exceeded` (busbar-plane-llm `exchange/reply/failure.rs` `normalize`:
//! the built-in context-length code on a request-size status). The plane then raises the need
//! `context_max=<window + 1>` for the rest of the walk (`plane.rs` `size_need`), and core's capacity rule
//! skips every member that does not meet it.
//!
//! Every fact here crossed a socket: the real binary on a written deployment, scripted providers on
//! loopback, one per member, each counting what reached it.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::e2e_support;

use busbar_plugin_sdk::json::{json, Value};
use e2e_support::{post_json, Deployment, Key, Node, Reply, Scripted};

/// The members' declared windows.
const SMALL_WINDOW: u64 = 8000;
const LARGE_WINDOW: u64 = 128_000;

/// The OpenAI far end's context-length refusal: what a provider answers a request too large for it.
fn context_length_error() -> Value {
    json!({ "error": {
        "message": "This model's maximum context length is 8000 tokens. However, your messages resulted in 9000 tokens.",
        "type": "invalid_request_error",
        "param": "messages",
        "code": "context_length_exceeded",
    }})
}

/// An OpenAI chat completion whose text names the member that served it.
fn served_by(member: &str) -> Value {
    json!({
        "id": format!("chatcmpl-{member}"), "object": "chat.completion", "created": 1,
        "model": member,
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": format!("served by {member}") },
                      "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5 }
    })
}

/// A breaker that trips on ONE recorded failure and stays open for a minute: if the context-length
/// refusal were charged to the lane, the next request would skip that lane without dialling it.
const TRIP_ON_ONE: &str = "    breaker: { base_cooldown_secs: 60, max_cooldown_secs: 60, \
                           trip: { mode: consecutive, consecutive_n: 1 } }\n";

/// One keyless OpenAI provider per `(provider, far end)`, a model of the same name on each, and
/// the pool `pool` over `members` (flow-YAML member objects, one per line).
fn deployment(tag: &str, far_ends: &[(&str, &Scripted)], pool: &str, members: &[String]) -> Node {
    let mut deployment = Deployment::new(tag);
    let mut models = String::new();
    for (name, far) in far_ends {
        deployment = deployment.keyless_provider(name, "openai", &far.url(""));
        models.push_str(&format!("    {name}:\n      provider: {name}\n"));
    }
    let members: String = members
        .iter()
        .map(|member| format!("      - {member}\n"))
        .collect();
    deployment
        .section(&format!(
            "pools:\n  models:\n{models}  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             {pool}:\n{TRIP_ON_ONE}    members:\n{members}"
        ))
        .boot()
}

/// One OpenAI chat request naming `pool`.
fn chat(node: &Node, key: &Key, pool: &str) -> Reply {
    let body =
        json!({ "model": pool, "messages": [{ "role": "user", "content": "a long document" }] })
            .to_string()
            .into_bytes();
    post_json(node.data, "/v1/chat/completions", &key.token, &body)
}

/// The small member refuses the request as too large; the same-size member is never dialled (its
/// `context_max` is <= the failed lane's), the larger one serves. The small lane is not penalized: with
/// a breaker that trips on one failure, the next identical request still dials the small member first.
#[test]
fn a_context_length_refusal_skips_no_larger_members_and_retries_to_a_larger_one_unpenalized() {
    let small = Scripted::start(400, &context_length_error());
    // Answers success: had it been dialled, it would have served the request.
    let same = Scripted::start(200, &served_by("same"));
    let large = Scripted::start(200, &served_by("large"));
    let node = deployment(
        "ctx-larger",
        &[("small", &small), ("same", &same), ("large", &large)],
        "long-context",
        &[
            // The heaviest weight: the smooth weighted rotation dials it first on every request here.
            format!("{{ model: small, context_max: {SMALL_WINDOW}, weight: 100 }}"),
            format!("{{ model: same, context_max: {SMALL_WINDOW} }}"),
            format!("{{ model: large, context_max: {LARGE_WINDOW} }}"),
        ],
    );
    let key = node.mint(&json!({ "name": "ctx-larger", "allowed_pools": ["long-context"] }));

    for n in 1..=2_usize {
        let reply = chat(&node, &key, "long-context");
        assert_eq!(
            reply.status,
            200,
            "request {n}: the larger member serves the request the small one could not fit: {}\n{}",
            reply.text(),
            node.log()
        );
        assert!(
            reply.text().contains("served by large"),
            "request {n}: the caller receives the larger member's answer: {}",
            reply.text()
        );
        assert_eq!(
            small.posts("chat/completions"),
            n,
            "request {n}: the small member is dialled first on every request: a context-length \
             refusal does not penalize its lane (its breaker trips on one recorded failure)"
        );
        assert_eq!(
            same.posts("chat/completions"),
            0,
            "request {n}: a member whose context_max is <= the failed lane's is excluded, never dialled"
        );
        assert_eq!(
            large.posts("chat/completions"),
            n,
            "request {n}: the request is retried to the larger member once"
        );
    }
}

/// docs/failover.md "Context-length failover" (MAIN ruling, 8 Dec: the doc states the actual behaviour):
/// core reads no size from the refusal; the plane's capacity need makes the walk skip members that
/// cannot meet it. A member that declares no `context_max` states no capacity, so it cannot meet the
/// need the small member's refusal raises: it is skipped, never dialled, and the request is not
/// served by it.
#[test]
fn a_context_length_refusal_skips_a_member_that_states_no_context_max() {
    const DOC: &str = include_str!("../../../docs/failover.md");
    let prose = DOC.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        prose.contains("Core reads no size from the refusal")
            && prose.contains("makes the walk skip members that cannot meet it"),
        "docs/failover.md states that core reads no size and the plane's need skips members"
    );
    let small = Scripted::start(400, &context_length_error());
    let unknown = Scripted::start(200, &served_by("unknown"));
    let node = deployment(
        "ctx-unstated",
        &[("small", &small), ("unknown", &unknown)],
        "open-window",
        &[
            format!("{{ model: small, context_max: {SMALL_WINDOW}, weight: 100 }}"),
            "{ model: unknown }".to_owned(),
        ],
    );
    let key = node.mint(&json!({ "name": "ctx-unstated", "allowed_pools": ["open-window"] }));

    let reply = chat(&node, &key, "open-window");
    assert_ne!(
        reply.status,
        200,
        "a member with no context_max does not serve after a context-length refusal: {}\n{}",
        reply.text(),
        node.log()
    );
    assert_eq!(
        small.posts("chat/completions"),
        1,
        "the small member was dialled once"
    );
    assert_eq!(
        unknown.posts("chat/completions"),
        0,
        "the member that states no context_max is skipped, never dialled"
    );
}
