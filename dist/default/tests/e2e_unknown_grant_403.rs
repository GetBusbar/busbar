// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SECURITY (unknown-resource grant precedence): a scoped key POSTing `/v1/chat/completions` with
//! a nonexistent model outside its grant is refused 403 before 404 `not_found` or 400 `no_rate`,
//! and never sees the probed resource name echoed in the error body or dials any upstream.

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
use e2e_support::{chat_answer, llm, post_json, Deployment, Scripted};

const GRANTED_POOL: &str = "granted-pool";
const GRANTED_MODEL: &str = "granted-model";

fn chat(model: &str) -> Vec<u8> {
    json!({ "model": model, "messages": [{ "role": "user", "content": "hi" }] })
        .to_string()
        .into_bytes()
}

#[test]
fn scoped_key_on_priced_route_gets_403_for_unknown_unpriced_model_without_name_leak() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = Deployment::new("unknown-grant-priced")
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(&format!(
            "pools:\n  models:\n    {GRANTED_MODEL}:\n      provider: mock\n  \
             {GRANTED_POOL}:\n    members:\n      - {{ model: {GRANTED_MODEL} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}  fees: {{ per_request: 0 }}\n",
            common::llm_card::lane(GRANTED_MODEL, 1, 1)
        ))
        .boot();
    let open = node.mint(&json!({ "name": "ug-open", "allowed_pools": ["*"] }));
    let scoped = node.mint(&json!({ "name": "ug-scoped", "allowed_pools": [GRANTED_POOL] }));

    let probe = "unknown-unpriced-probe";
    let reply = post_json(
        node.data,
        "/v1/chat/completions",
        &scoped.token,
        &chat(probe),
    );
    assert_eq!(
        reply.status,
        403,
        "scoped key POSTing unknown unpriced model must get 403, not 400/404: {}",
        reply.text()
    );
    let body = reply.text();
    for forbidden in [probe, GRANTED_POOL, GRANTED_MODEL, "no configured rate"] {
        assert!(
            !body.contains(forbidden),
            "403 body must not leak `{forbidden}`: {body}"
        );
    }
    assert_eq!(
        upstream.posts("chat/completions"),
        0,
        "refused call must never dial upstream"
    );

    // Control: on the same priced route, an open key hits 400 no_rate for the same unpriced name.
    let open_reply = post_json(node.data, "/v1/chat/completions", &open.token, &chat(probe));
    assert_eq!(
        open_reply.status,
        400,
        "open key on priced route gets 400 no_rate: {}",
        open_reply.text()
    );
    assert!(
        open_reply.text().contains("no configured rate"),
        "open key 400 must be no_rate: {}",
        open_reply.text()
    );

    // Control: the scoped key can still call its granted pool.
    let ok = post_json(
        node.data,
        "/v1/chat/completions",
        &scoped.token,
        &chat(GRANTED_POOL),
    );
    assert_eq!(ok.status, 200, "granted pool succeeds: {}", ok.text());
    assert_eq!(upstream.posts("chat/completions"), 1);
}

#[test]
fn scoped_key_on_unpriced_route_gets_403_for_unknown_model_without_name_leak() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = llm("unknown-grant-unpriced", &upstream, None).boot();
    let open = node.mint(&json!({ "name": "ug-unpriced-open", "allowed_pools": ["*"] }));
    let scoped = node.mint(&json!({ "name": "ug-unpriced-scoped", "allowed_pools": ["e2e"] }));

    let probe = "nonexistent-secret-probe";
    let reply = post_json(
        node.data,
        "/v1/chat/completions",
        &scoped.token,
        &chat(probe),
    );
    assert_eq!(
        reply.status,
        403,
        "scoped key POSTing unknown model on unpriced route must get 403, not 404: {}",
        reply.text()
    );
    let body = reply.text();
    for forbidden in [probe, "e2e", "test-model"] {
        assert!(
            !body.contains(forbidden),
            "403 body must not leak `{forbidden}`: {body}"
        );
    }
    assert_eq!(
        upstream.posts("chat/completions"),
        0,
        "refused call must never dial upstream"
    );

    // Control: an open key on the same unpriced route gets 404.
    let open_reply = post_json(node.data, "/v1/chat/completions", &open.token, &chat(probe));
    assert_eq!(
        open_reply.status,
        404,
        "open key on unpriced route gets 404: {}",
        open_reply.text()
    );
    assert_eq!(upstream.posts("chat/completions"), 0);
}
