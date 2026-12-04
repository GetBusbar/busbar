// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY + SECURITY: a config apply never refills a model's lifetime request cap
//! (`models.<m>.max_requests`). 1.5.5 carried `min(old remaining, new cap)` across a reload; so
//! does this engine. A spent cap stays spent when an apply raises the cap, and a lowered cap
//! bounds what was left.
//!
//! Every fact here crossed a socket: the real binary on a written deployment, a scripted provider
//! on loopback, `POST /config/reload` after `config.yaml` is rewritten.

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

use busbar_plugin_sdk::json::json;
use e2e_support::{chat_answer, post_json, Deployment, Key, Node, Reply, Scripted};

const CAPPED: &str = "capped-model";
const POOL: &str = "capped-pool";
const UTOK: u64 = 4000;

fn deployment(upstream: &Scripted, cap: usize) -> Node {
    Deployment::new("max-requests-carry")
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {CAPPED}:\n      provider: mock\n      max_requests: {cap}\n  \
             {POOL}:\n    members:\n      - {{ model: {CAPPED} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane(CAPPED, UTOK, UTOK)
        ))
        .boot()
}

fn chat(node: &Node, key: &Key) -> Reply {
    let body = json!({ "model": POOL, "messages": [{ "role": "user", "content": "hi" }] })
        .to_string()
        .into_bytes();
    post_json(node.data, "/v1/chat/completions", &key.token, &body)
}

/// The operator rewrites the cap in `config.yaml` and reloads it.
fn recap(node: &Node, from: i64, to: i64) {
    let path = node.config_path();
    let config = std::fs::read_to_string(&path).expect("the node's config.yaml");
    let old = format!("max_requests: {from}");
    assert_eq!(config.matches(&old).count(), 1, "config.yaml: {config}");
    std::fs::write(&path, config.replace(&old, &format!("max_requests: {to}")))
        .expect("write config.yaml");
    let reply = node.operator("POST", "/api/v1/admin/config/reload", None);
    assert!(
        (200..300).contains(&reply.status),
        "the reload was not applied: {} {}\n{}",
        reply.status,
        reply.text(),
        node.log()
    );
}

fn setup(cap: usize) -> (Scripted, Node, Key) {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let node = deployment(&upstream, cap);
    let key = node.mint(&json!({ "name": "carry", "allowed_pools": [POOL] }));
    (upstream, node, key)
}

#[test]
fn an_apply_raising_the_cap_does_not_refill_a_spent_budget() {
    let (upstream, node, key) = setup(1);
    assert_eq!(chat(&node, &key).status, 200, "within the cap");
    assert_eq!(chat(&node, &key).status, 503, "the cap is spent");
    recap(&node, 1, 5);
    let after = chat(&node, &key);
    assert_eq!(
        after.status,
        503,
        "an apply refilled a spent max_requests: {}",
        after.text()
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "the cap was exceeded"
    );
}

#[test]
fn an_apply_lowering_the_cap_bounds_what_was_left() {
    let (upstream, node, key) = setup(4);
    assert_eq!(chat(&node, &key).status, 200, "request 1 of 4");
    // 3 remain; the new cap of 2 bounds them: min(3, 2) = 2.
    recap(&node, 4, 2);
    assert_eq!(chat(&node, &key).status, 200, "first of the carried two");
    assert_eq!(chat(&node, &key).status, 200, "second of the carried two");
    let past = chat(&node, &key);
    assert_eq!(past.status, 503, "past the carried cap: {}", past.text());
    assert_eq!(upstream.posts("chat/completions"), 3);
}

#[test]
fn removing_a_spent_cap_and_reinstalling_it_starts_a_fresh_ledger() {
    let (upstream, node, key) = setup(1);
    assert_eq!(chat(&node, &key).status, 200);
    assert_eq!(chat(&node, &key).status, 503);
    recap(&node, 1, -1);
    assert_eq!(
        chat(&node, &key).status,
        200,
        "the live route is now uncapped"
    );
    recap(&node, -1, 2);
    assert_eq!(chat(&node, &key).status, 200);
    assert_eq!(chat(&node, &key).status, 200);
    assert_eq!(chat(&node, &key).status, 503);
    assert_eq!(upstream.posts("chat/completions"), 4);
}
