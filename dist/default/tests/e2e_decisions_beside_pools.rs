// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A deployment configuring both `pools:` and `decisions:` boots, and `GET /v1/models` is still the
//! LLM plane's OpenAI list (card DEC-MODELS-SHAPE). Core mounts one handler per path and verb, so
//! the decisions plane must not declare `/v1/models`; its jev-shaped listing
//! (`{"models":[{name,description,release_date}]}`) is served at `/busbar/decisions/v1/models`.
//! Every fact asserted crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(all(linked_section_pools, linked_section_decisions))]

use crate::common;
use crate::e2e_support;

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _};
use e2e_support::{bearer, chat_answer, send, Deployment, Node, Reply, Scripted};

const POOL: &str = "beside-pool";
const POOL_MODEL: &str = "beside-model";
const DECISION_MODEL: &str = "jev-1";

fn both(tag: &str, llm: &Scripted, jev: &Scripted) -> Node {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &llm.url(""))
        .decisions_provider("typesafe", "jev", &jev.url("/"))
        .section(&format!(
            "pools:\n  models:\n    {POOL_MODEL}:\n      provider: mock\n  \
             {POOL}:\n    members:\n      - {{ model: {POOL_MODEL} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane(POOL_MODEL, 1, 1)
        ))
        .section(&format!(
            "decisions:\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test upstream\" }}\n  \
             catalog:\n    {DECISION_MODEL}:\n      \
             description: \"Beside-pools fixture (not a provider model)\"\n      \
             release_date: \"2026-11-09\"\n  \
             models:\n    {DECISION_MODEL}:\n      provider: typesafe\n  \
             rate_card:\n    {DECISION_MODEL}: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}\n"
        ))
        .boot()
}

fn get(node: &Node, path: &str, token: &str) -> Reply {
    let authorization = bearer(token);
    send(
        node.data,
        "GET",
        path,
        &[("Authorization", authorization.as_str())],
        &[],
    )
}

fn booted(tag: &str) -> (Node, String) {
    let llm = Scripted::start(200, &chat_answer(1, 1));
    let jev = Scripted::start(200, &json!({"request_id": "never", "answers": {}}));
    let node = both(tag, &llm, &jev);
    let key = node.mint(&json!({
        "name": "beside",
        "allowed_pools": ["*"],
        "allowed_decisions": ["*"]
    }));
    (node, key.token)
}

#[test]
fn pools_and_decisions_boot_together_and_v1_models_is_the_openai_list() {
    let (node, token) = booted("beside-openai");
    let reply = get(&node, "/v1/models", &token);
    assert_eq!(reply.status, 200, "{}", reply.text());
    let body = reply.json();
    assert_eq!(body["object"].as_str(), Some("list"), "{body}");
    assert!(body["models"].is_null(), "no jev `models` member: {body}");
    let ids: Vec<&str> = body["data"]
        .as_array()
        .unwrap_or_else(|| panic!("an OpenAI listing has `data`: {body}"))
        .iter()
        .filter_map(|entry| entry["id"].as_str())
        .collect();
    assert!(ids.contains(&POOL), "the pool is listed: {ids:?}");
}

#[test]
fn the_jev_listing_is_served_beside_it_under_the_decisions_prefix() {
    let (node, token) = booted("beside-jev");
    let reply = get(&node, "/busbar/decisions/v1/models", &token);
    assert_eq!(reply.status, 200, "{}", reply.text());
    let body = reply.json();
    let models = body["models"]
        .as_array()
        .unwrap_or_else(|| panic!("a jev listing has `models`: {body}"));
    let listed = models
        .iter()
        .find(|model| model["name"].as_str() == Some(DECISION_MODEL))
        .unwrap_or_else(|| panic!("{DECISION_MODEL} is listed: {body}"));
    assert_eq!(
        listed["description"].as_str(),
        Some("Beside-pools fixture (not a provider model)")
    );
    assert_eq!(listed["release_date"].as_str(), Some("2026-11-09"));
    assert!(body["data"].is_null(), "no OpenAI `data` member: {body}");
}
