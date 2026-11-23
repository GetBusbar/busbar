// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A gate that refuses is the caller's answer, and it answers before money: no unit is opened, no
//! limit is spent, no provider is asked and nothing is minted. On a chat request through a pool and
//! on the realtime client-secret mint, which mints at the provider (D9105) and so opens a unit.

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
    abstain, chat_answer, llm, post_json, realtime, realtime_mint_answer, realtime_section, reject,
    unprompted_gate_hook, Deployment, Scripted, CHAT, WEBREQUEST_HOOK_IMAGE,
};

const REFUSAL: &str = "refused by the e2e gate";

/// Every string in `value` that starts with `prefix`.
fn strings_starting(value: &Value, prefix: &str, found: &mut Vec<String>) {
    if let Some(text) = value.as_str() {
        if text.starts_with(prefix) {
            found.push(text.to_owned());
        }
    } else if let Some(items) = value.as_array() {
        items
            .iter()
            .for_each(|item| strings_starting(item, prefix, found));
    } else if let Some(members) = value.as_object() {
        members
            .iter()
            .for_each(|(_, member)| strings_starting(member, prefix, found));
    }
}

#[test]
fn a_refusing_gate_answers_a_billed_route_before_any_money_moves() {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let gate = Scripted::start(200, &reject(451, REFUSAL));
    // The key may make one request, ever: a refused request that spent it would leave none.
    let node = llm("gate-billed", &upstream, Some(&gate))
        .section("groups:\n  once:\n    limits:\n      - { requests: 1, per: total }\n")
        .boot();
    // Granted the pool it calls: a key naming no pool reaches none (1.6 one-grant rule).
    let key = node.mint(&json!({
        "name": "e2e-gate-billed",
        "group": "once",
        "allowed_pools": ["e2e"]
    }));

    let refused = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);

    assert_eq!(refused.status, 451, "the gate's status: {}", refused.text());
    assert!(
        refused.text().contains(REFUSAL),
        "the gate's message: {}",
        refused.text()
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        0,
        "a refused request reached the provider"
    );

    // The gate now has no opinion. The key's one request is still its to make.
    gate.set(200, &abstain());
    let served = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);
    assert_eq!(
        served.status,
        200,
        "the refused request spent the key's one request: {}",
        served.text()
    );
    // Two lines under the key: the gate's refusal (`unbilled_hook_refusal_is_audited`'s line: it
    // names the hook, states the status the caller was answered, used nothing and bills nothing)
    // and the one served request. The refused request opened no unit.
    let records = node.settled(&key, 2);
    assert_eq!(records.len(), 2, "{records:?}");
    let (refused, served): (Vec<&Value>, Vec<&Value>) = records
        .iter()
        .partition(|record| record["outcome"] == "refused");
    assert_eq!(
        served.len(),
        1,
        "the refused request opened no unit; only the served one did: {records:?}"
    );
    assert_eq!(served[0]["status"], 200, "{records:?}");
    assert_eq!(refused.len(), 1, "{records:?}");
    let refusal = refused[0];
    assert_eq!(refusal["reason"]["code"], "hook_veto", "{refusal}");
    assert_eq!(refusal["reason"]["hook"], "gate", "{refusal}");
    assert_eq!(refusal["status"], 451, "{refusal}");
    assert_eq!(
        refusal["usage"]["classes"],
        json!({}),
        "a refusal before money used nothing: {refusal}"
    );
    assert_eq!(refusal["usage"]["fee_count"], 0, "{refusal}");
    assert!(
        refusal.get("billing").is_none(),
        "nothing billed: {refusal}"
    );
    // And the limit is real: with its one request made, the key is refused by its group.
    let over = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);
    assert_eq!(
        over.status,
        429,
        "the key's second request: {}",
        over.text()
    );
}

#[test]
fn a_refusing_gate_answers_a_mint_before_any_provider_is_dialled() {
    // The mint dials its provider once its gate allows it (D9105): the provider answers a GA mint.
    let provider = Scripted::start(200, &realtime_mint_answer());
    let gate = Scripted::start(200, &reject(451, REFUSAL));
    let node = realtime(Deployment::new("gate-mint"), &provider.url(""))
        .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
        .section(&unprompted_gate_hook(&gate))
        .section(&realtime_section(
            "  hooks: [gate]\n  insecure_transport: { accept: plaintext, reason: \"loopback test provider\" }\n",
        ))
        .boot();
    // Granted the stream it mints for (1.6 one-grant rule): only the gate may hold the mint back.
    let key = node.mint(&json!({
        "name": "e2e-gate-mint",
        "allowed_streams": ["test-model"]
    }));
    let mint = br#"{"session":{"type":"realtime","model":"test-model"}}"#;

    let refused = post_json(node.data, "/v1/realtime/client_secrets", &key.token, mint);

    assert_eq!(refused.status, 451, "the gate's status: {}", refused.text());
    assert!(
        refused.text().contains(REFUSAL),
        "the gate's message: {}",
        refused.text()
    );
    assert!(
        !refused.text().contains("ek_"),
        "a refused mint handed out a ticket: {}",
        refused.text()
    );
    assert!(
        gate.posts("/decide") >= 1,
        "the gate was asked about the mint"
    );
    assert_eq!(
        provider.posts("/v1/realtime/client_secrets"),
        0,
        "a refused mint reached the provider"
    );

    // The same request once the gate has no opinion is served: the route was held by its gate.
    gate.set(200, &abstain());
    let served = post_json(node.data, "/v1/realtime/client_secrets", &key.token, mint);
    assert_eq!(served.status, 200, "the mint: {}", served.text());
    let mut tickets = Vec::new();
    strings_starting(&served.json(), "ek_", &mut tickets);
    assert_eq!(
        tickets.len(),
        1,
        "a served mint states one ticket: {}",
        served.text()
    );
    assert_eq!(
        provider.posts("/v1/realtime/client_secrets"),
        1,
        "the served mint is minted at the provider once"
    );
    // Two lines under the key: the gate's refusal (`unbilled_hook_refusal_is_audited`'s line: it
    // names the hook, used nothing and bills nothing) and the served mint's unit. The refused
    // request opened no unit.
    let records = node.settled(&key, 2);
    assert_eq!(records.len(), 2, "{records:?}");
    let (refused, served): (Vec<&Value>, Vec<&Value>) = records
        .iter()
        .partition(|record| record["outcome"] == "refused");
    assert_eq!(
        served.len(),
        1,
        "the refused mint opened no unit; only the served one did: {records:?}"
    );
    assert_eq!(served[0]["status"], 200, "{records:?}");
    assert_eq!(refused.len(), 1, "{records:?}");
    let refusal = refused[0];
    assert_eq!(refusal["reason"]["code"], "hook_veto", "{refusal}");
    assert_eq!(refusal["reason"]["hook"], "gate", "{refusal}");
    assert_eq!(refusal["status"], 451, "{refusal}");
    assert_eq!(
        refusal["usage"]["classes"],
        json!({}),
        "a refusal before money used nothing: {refusal}"
    );
    assert!(
        refusal.get("billing").is_none(),
        "nothing billed: {refusal}"
    );
}

/// A gate's refusal of a mint, answered before money (no unit is opened for it, and the provider
/// is never dialled: it is a closed port here), is written to the durable audit record, not only
/// logged: one line under the caller's key, refused for the hook's veto, naming the hook
/// that refused and the status the caller was answered, with no usage and nothing billed.
#[test]
fn unbilled_hook_refusal_is_audited() {
    let gate = Scripted::start(200, &reject(451, REFUSAL));
    let node = realtime(
        Deployment::new("gate-unbilled-audit"),
        &format!("http://127.0.0.1:{}", e2e_support::closed_port()),
    )
    .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
    .section(&unprompted_gate_hook(&gate))
    .section(&realtime_section("  hooks: [gate]\n"))
    .boot();
    let key = node.mint(&json!({ "name": "e2e-gate-unbilled-audit" }));
    let mint = br#"{"session":{"type":"realtime","model":"test-model"}}"#;

    let refused = post_json(node.data, "/v1/realtime/client_secrets", &key.token, mint);
    assert_eq!(refused.status, 451, "the gate's status: {}", refused.text());

    let record = node.settled_where(&key, |record| record["outcome"] == "refused");
    assert_eq!(record["reason"]["code"], "hook_veto", "{record}");
    assert_eq!(
        record["reason"]["hook"], "gate",
        "the record names the hook: {record}"
    );
    assert_eq!(
        record["status"], 451,
        "the status the caller was answered: {record}"
    );
    assert_eq!(record["op_class"], "data", "{record}");
    assert_eq!(
        record["usage"]["classes"],
        json!({}),
        "a refusal before money used nothing: {record}"
    );
    assert_eq!(record["usage"]["fee_count"], 0, "{record}");
    assert!(record.get("billing").is_none(), "nothing billed: {record}");
    assert_eq!(
        node.records_of(&key).len(),
        1,
        "one refusal, one line: {:?}",
        node.records_of(&key)
    );
}
