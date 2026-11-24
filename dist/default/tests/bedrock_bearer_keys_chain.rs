// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AUTH-KEYS-AWS-CHAIN, on the real binary: under `auth.chain: [keys, aws]` (`aws`: the linked
//! `sigv4` verifier) the Bedrock routes, which run `auth.chain` like every route (1.6.0: their credential
//! header, `authorization`, where SigV4 arrives, chooses no verifier), are judged by every chain member:
//! the `sigv4` instance AND the built-in `keys`, which reads a Busbar key from `authorization` as a
//! Bearer. A Bearer key is admitted on `/model/{model}/converse` and `/converse-stream` and reaches
//! the upstream, as in 1.5.5.
//!
//! SECURITY, unchanged: a forged core token, a foreign bearer and a request presenting nothing are
//! refused on both routes and reach nothing; and a chain that does not name `keys` (`[aws]`) never
//! admits a Bearer key on them.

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
use e2e_support::{bearer, chat_answer, send, Deployment, Node, Scripted};

const BODY: &str = r#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#;
const CONVERSE: &str = "/model/test-model/converse";
const CONVERSE_STREAM: &str = "/model/test-model/converse-stream";

fn node(tag: &str, upstream: &Scripted, chain: &str) -> Node {
    Deployment::new(tag)
        .keyless_provider("mock", "openai", &upstream.url(""))
        .section(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
             e2e:\n    members:\n      - { model: test-model }\n",
        )
        .identity("aws", "{ module: sigv4, issued_kinds: [sigv4] }")
        .chain(chain)
        .boot()
}

fn post(node: &Node, path: &str, authorization: Option<&str>) -> e2e_support::Reply {
    let mut headers = vec![("Content-Type", "application/json")];
    if let Some(value) = authorization {
        headers.push(("Authorization", value));
    }
    send(node.data, "POST", path, &headers, BODY.as_bytes())
}

#[test]
fn a_bearer_key_is_admitted_on_the_bedrock_routes_under_keys_then_aws() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = node("bedrock-bearer-keys", &upstream, "[keys, aws]");
    let token = node
        .mint(&json!({ "name": "bedrock-bearer", "allowed_pools": ["*"] }))
        .token;
    let authorization = bearer(&token);

    let mut reached = 0;
    for path in [CONVERSE, CONVERSE_STREAM] {
        let reply = post(&node, path, Some(&authorization));
        reached += 1;
        assert!(
            reply.admitted() && upstream.posts("") == reached,
            "a Bearer key on {path} under [keys, aws] must be admitted and reach the upstream, \
             got {} ({} upstream requests): {}\nlog:\n{}",
            reply.status,
            upstream.posts(""),
            reply.text(),
            node.log()
        );
    }

    // SECURITY: no member accepts these; each is refused and reaches nothing.
    let forged = {
        let last = if token.ends_with('A') { 'B' } else { 'A' };
        bearer(&format!("{}{last}", &token[..token.len() - 1]))
    };
    let foreign = bearer("not-a-key-busbar-issued");
    for (what, authorization) in [
        ("a forged core token", Some(forged.as_str())),
        ("a foreign bearer", Some(foreign.as_str())),
        ("no credential at all", None),
    ] {
        for path in [CONVERSE, CONVERSE_STREAM] {
            let reply = post(&node, path, authorization);
            assert!(
                matches!(reply.status, 401 | 403),
                "{what} on {path} must be refused (401/403), got {}: {}",
                reply.status,
                reply.text()
            );
        }
    }
    assert_eq!(
        upstream.posts(""),
        reached,
        "a refused request must never reach the upstream"
    );
}

/// SECURITY: a chain that does not name `keys` never judges a core token, on any route: under
/// `[aws]` the same Bearer key is refused on the Bedrock routes and reaches nothing.
#[test]
fn a_chain_without_keys_still_refuses_a_bearer_key_on_the_bedrock_routes() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let node = node("bedrock-bearer-no-keys", &upstream, "[aws]");
    let token = node
        .mint(&json!({ "name": "bedrock-bearer", "allowed_pools": ["*"] }))
        .token;
    let authorization = bearer(&token);
    for path in [CONVERSE, CONVERSE_STREAM] {
        let reply = post(&node, path, Some(&authorization));
        assert!(
            matches!(reply.status, 401 | 403),
            "a Bearer key on {path} under [aws] must be refused (401/403), got {}: {}",
            reply.status,
            reply.text()
        );
    }
    assert_eq!(upstream.posts(""), 0, "nothing reaches the upstream");
}
