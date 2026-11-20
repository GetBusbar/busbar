// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A node that defines one hook boots and serves through it. The gate is configured by its
//! module word (`webrequest`), a former name of the admitted image, so the serving open must find
//! the image's descriptor by the identity the word resolves to, not by the word itself.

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
use e2e_support::{abstain, chat_answer, llm, post_json, Scripted, CHAT};

#[test]
fn a_node_with_one_hook_boots_and_serves_a_request_through_it() {
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let gate = Scripted::start(200, &abstain());
    let node = llm("hook-serves", &upstream, Some(&gate)).boot();
    // Granted the pool it calls: a key naming no pool reaches none (1.6 one-grant rule).
    let key = node.mint(&json!({ "name": "e2e-hook-serves", "allowed_pools": ["e2e"] }));

    let served = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);

    assert_eq!(served.status, 200, "the served request: {}", served.text());
    assert!(
        gate.posts("/decide") >= 1,
        "the request was served without asking its hook"
    );
    assert_eq!(
        upstream.posts("chat/completions"),
        1,
        "the request served through the hook reached the provider once"
    );
}
