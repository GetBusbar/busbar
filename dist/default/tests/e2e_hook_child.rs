// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The linked `complexity` hook as its guide configures it: it asks a classifier through the one child request its
//! `child_dispatch` grant names, and the caller's request goes to a model of the tier the classifier chose. The
//! classifier call is the caller's: it counts against the caller's limits and is billed to the caller's key, which
//! needs no grant of the decisions plane. Every fact asserted crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(all(linked_section_pools, linked_section_decisions))]

use crate::common;
use crate::e2e_support;

use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{chat_answer, post_json, Deployment, Key, Node, Scripted, CHAT, WAIT};

/// The decision units the scripted classifier reports for each call.
const UNITS: u64 = 7;

struct Rig {
    small: Scripted,
    large: Scripted,
    classifier: Scripted,
    node: Node,
}

/// A System One answer choosing the tier `label`.
fn choosing(label: &str) -> Value {
    json!({
        "request_id": "req_tier",
        "usage": {"units": UNITS},
        "answers": {"complexity": {"type": "choice", "choice": label, "confidence": 0.9}}
    })
}

fn rig(tag: &str, groups: &str) -> Rig {
    let small = Scripted::start(200, &chat_answer(1, 1));
    let large = Scripted::start(200, &chat_answer(1, 1));
    let classifier = Scripted::start(200, &choosing("hard"));
    let node = Deployment::new(tag)
        .keyless_provider("cheap", "openai", &small.url(""))
        .keyless_provider("strong", "openai", &large.url(""))
        .decisions_provider("typesafe", "jev", &classifier.url("/"))
        .section(groups)
        .section(
            r#"hooks:
  complexity:
    kind: gate
    module: complexity
    prompt: ro
    user: no
    signals: [request_text_complete]
    timeout_ms: 5000
    on_error: weighted
    child_dispatch:
      revision: 1
      plane: decisions
      operation: POST
      target: /busbar/decisions/v1/classify
      target_binding: classifier
      max_input_bytes: 16384
      max_output_bytes: 65536
      max_children: 1
      timeout_ms: 4000
      max_budget_micros: 1000000
    settings:
      classifier_model: classifier
      mode: prefer
      tiers:
        - { label: easy, description: Short requests, candidates: [small] }
        - { label: hard, description: Requests of several steps, candidates: [large] }
"#,
        )
        .section(&format!(
            "pools:\n  models:\n    small: {{ provider: cheap }}\n    large: {{ provider: strong }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             e2e:\n    hooks: [complexity]\n    members:\n      - {{ model: small }}\n      - {{ model: large }}\n  \
             rate_card:\n{}{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane("small", 1, 1),
            common::llm_card::lane("large", 1, 1)
        ))
        .section(
            "decisions:\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted classifier\" }\n  \
             catalog:\n    classifier:\n      \
             description: \"Hook child fixture (not a provider model)\"\n      \
             release_date: \"2026-11-09\"\n  \
             models:\n    classifier: { provider: typesafe }\n  \
             rate_card:\n    classifier: { units: { decision: 1, request: 0, input_tokens: 0, output_tokens: 0 } }\n",
        )
        .boot();
    Rig {
        small,
        large,
        classifier,
        node,
    }
}

impl Rig {
    /// How many requests each far end was sent: the small model, the large one, the classifier.
    fn asked(&self) -> (usize, usize, usize) {
        (
            self.small.posts("chat/completions"),
            self.large.posts("chat/completions"),
            self.classifier.posts("/v1/systemone"),
        )
    }
}

/// The decision units metered to `key` once there are `units` of them (usage lands after the answer).
fn metered(node: &Node, key: &Key, units: u64) {
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(reply.status, 200, "the usage read: {}", reply.text());
        let usage = reply.json();
        let counted = usage["by_key"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row["id"].as_str() == Some(key.id.as_str()))
            })
            .and_then(|row| row["classes"]["decision"]["count"].as_f64());
        if counted == Some(units as f64) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the key was never metered {units} decision units: {usage}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn the_complexity_hook_classifies_through_its_child_and_the_caller_is_billed() {
    let rig = rig("hook-child", "");
    let key = rig
        .node
        .mint(&json!({"name": "hook-child", "allowed_pools": ["e2e"]}));
    for call in 1..=4 {
        let reply = post_json(rig.node.data, "/v1/chat/completions", &key.token, CHAT);
        assert_eq!(reply.status, 200, "call {call}: {}", reply.text());
    }
    assert_eq!(
        rig.asked(),
        (0, 4, 4),
        "each request is classified once and goes to the chosen tier; log:\n{}",
        rig.node.log()
    );
    rig.classifier.set(200, &choosing("easy"));
    let reply = post_json(rig.node.data, "/v1/chat/completions", &key.token, CHAT);
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(rig.asked(), (1, 4, 5), "the other tier, once chosen");
    metered(&rig.node, &key, 5 * UNITS);
}

#[test]
fn the_classifier_call_counts_against_the_callers_limits() {
    let rig = rig(
        "hook-child-limit",
        "groups:\n  two:\n    limits:\n      - { requests: 2, per: total }\n",
    );
    let key = rig.node.mint(&json!({
        "name": "hook-child-limit", "group": "two", "allowed_pools": ["e2e"]
    }));
    let served = post_json(rig.node.data, "/v1/chat/completions", &key.token, CHAT);
    assert_eq!(served.status, 200, "{}", served.text());
    assert_eq!(rig.asked(), (0, 1, 1));
    let over = post_json(rig.node.data, "/v1/chat/completions", &key.token, CHAT);
    assert_eq!(
        over.status,
        429,
        "the request and its classification were the key's two: {}",
        over.text()
    );
    assert_eq!(
        rig.asked(),
        (0, 1, 1),
        "a key at its limit has no classifier called for it either"
    );
}
