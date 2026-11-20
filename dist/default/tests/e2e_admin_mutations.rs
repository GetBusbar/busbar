// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's admin changes the Console makes against a live LLM deployment, through the real
//! binary: a group created and deleted re-prepares the selected policy for the new cost model (the
//! serving App is never published with a policy compiled for another cost model), and a reload of
//! the unchanged configuration (root `public_url` set) is accepted. Every refusal stays: these
//! changes are valid, so the engine must apply them and keep serving priced calls.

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
use e2e_support::{chat_answer, post_json, Deployment, Node, Scripted};

/// The model the calls name, the only lane the rate card prices.
const MODEL: &str = "admin-mutation-model";

/// The LLM deployment the Console's live engine runs: one keyless loopback provider, the model,
/// and a rate card pricing it per token (every open class explicit 0, no flat fee).
fn llm_node(tag: &str, upstream: &Scripted) -> Node {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: mock\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n    {MODEL}: {{ units: {{ input: 2000, output: 8000, cache_read: 0, \
             cache_write: 2000, search_units: 0, classifications: 0, web_fetch_requests: 0, \
             unitemized_tokens: 0, \
             images: 0, audio_ms: 0, guardrail_automated_reasoning_policies: 0, \
             guardrail_automated_reasoning_policy_units: 0, guardrail_content_policy_image_units: 0, \
             guardrail_content_policy_units: 0, guardrail_contextual_grounding_policy_units: 0, \
             guardrail_sensitive_information_policy_free_units: 0, \
             guardrail_sensitive_information_policy_units: 0, guardrail_topic_policy_units: 0, \
             guardrail_word_policy_units: 0 }} }}\n  fees: {{ per_request: 0 }}\n"
        ))
        .boot()
}

/// One priced chat call with this key: served.
fn served(node: &Node, token: &str, when: &str) {
    let chat =
        json!({ "model": MODEL, "messages": [{ "role": "user", "content": "ping" }] }).to_string();
    let reply = post_json(node.data, "/v1/chat/completions", token, chat.as_bytes());
    assert_eq!(
        reply.status,
        200,
        "a priced call {when} is served: {}",
        reply.text()
    );
}

/// MONEY: groups are created and deleted on a deployment that serves an LLM plane, and a key bound
/// to the new group is served under it.
#[test]
fn an_operator_creates_and_deletes_groups_on_an_llm_deployment() {
    let upstream = Scripted::start(200, &chat_answer(7, 3));
    let node = llm_node("group-mutation", &upstream);

    let created = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-a", "config": {} })),
    );
    assert!(
        created.status < 300,
        "the operator creates a group: {} {}",
        created.status,
        created.text()
    );
    let key = node.mint(&json!({ "name": "group-mutation", "group": "team-a" }));
    served(&node, &key.token, "under the created group");

    let other = node.operator(
        "POST",
        "/api/v1/admin/groups",
        Some(&json!({ "name": "team-b", "config": {} })),
    );
    assert!(
        other.status < 300,
        "the operator creates a second group: {} {}",
        other.status,
        other.text()
    );
    let deleted = node.operator("DELETE", "/api/v1/admin/groups/team-b", None);
    assert!(
        deleted.status < 300,
        "the operator deletes the unbound group: {} {}",
        deleted.status,
        deleted.text()
    );
    let gone = node.operator("GET", "/api/v1/admin/groups/team-b", None);
    assert_eq!(
        gone.status,
        404,
        "the deleted group is gone: {}",
        gone.text()
    );
    served(&node, &key.token, "after the group deletion");
    assert_eq!(
        upstream.posts("chat/completions"),
        2,
        "every served call reached the provider once"
    );
}

/// A reload of the unchanged configuration (root `public_url` set, as every deployment here sets
/// it) is accepted, twice, and the deployment keeps serving.
#[test]
fn an_operator_reloads_an_unchanged_config_with_public_url_set() {
    let upstream = Scripted::start(200, &chat_answer(7, 3));
    let node = llm_node("reload-unchanged", &upstream);
    let key = node.mint(&json!({ "name": "reload-unchanged" }));
    for reload in 0..2 {
        let reply = node.operator("POST", "/api/v1/admin/config/reload", None);
        assert!(
            reply.status < 300,
            "reload {reload} of the unchanged configuration is accepted: {} {}",
            reply.status,
            reply.text()
        );
        served(&node, &key.token, &format!("after reload {reload}"));
    }
}
