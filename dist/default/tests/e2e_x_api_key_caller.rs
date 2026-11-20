// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SECURITY + CONFORMANCE (LLM-XAPIKEY): the Anthropic SDK sends `x-api-key` (and, with an auth
//! token, `Authorization: Bearer`). Through the real binary on a keys chain with no auth instance,
//! a request whose head carries client credential fields the chain did not read (`x-api-key`,
//! `Cookie`) beside the key it did is served on `POST /v1/messages`, `GET /v1/models` and
//! `GET /v1/models/{id}`: the plane is lent none of them, and the session expects exactly that lent
//! head (before LLM-XAPIKEY it expected the unread fields too and answered 502). The upstream is
//! dialled with the provider's credential and never sees any caller credential; a request with no
//! credential is answered the one unverified answer; a key not granted the model is refused 403
//! before any far end is dialled.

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

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use busbar_contract::json::json as mint_spec;
use e2e_support::{send, Deployment, Key, Node, Reply};
use serde_json::json;

/// The model the granted pool routes, and the model only the other pool routes.
const MODEL: &str = "xkey-model";
const OTHER_MODEL: &str = "xkey-other-model";
const GRANTED_POOL: &str = "xkey-granted";
const OTHER_POOL: &str = "xkey-other";

/// The provider's own credential (an Anthropic API key, so it rides `x-api-key` upstream).
const PROVIDER_KEY: &str = "sk-ant-api03-xkey-provider-7d41c0e9";

/// The Anthropic API version the SDK states on every request.
const ANTHROPIC_VERSION: &str = "2023-06-01";

/// What the far end was sent: each request's head and body, in arrival order.
type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// An Anthropic Messages far end on loopback: it answers every request with one served message
/// and keeps what it was sent.
fn anthropic_far_end() -> (u16, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the far end");
    let port = listener.local_addr().expect("its address").port();
    let received: Received = Arc::default();
    let kept = Arc::clone(&received);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || {
                let mut conn = conn;
                let Some(request) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                kept.lock().expect("the requests").push(request);
                let answer = json!({
                    "id": "msg_xkey",
                    "type": "message",
                    "role": "assistant",
                    "model": MODEL,
                    "content": [{"type": "text", "text": "served"}],
                    "stop_reason": "end_turn",
                    "stop_sequence": null,
                    "usage": {"input_tokens": 3, "output_tokens": 1}
                });
                common::upstream::respond(&mut conn, 200, &answer);
            });
        }
    });
    (port, received)
}

/// One `pools.rate_card:` entry: the model priced per token (an unwritten write tier at the input
/// rate, as 1.5.5 billed it), every open class explicit 0, so a call is never refused for want of
/// a price (a refusal here must be the credential's or the scope's).
fn rate_entry(model: &str) -> String {
    format!(
        "    {model}: {{ units: {{ input: 1, output: 1, cache_read: 0, cache_write: 1, \
         search_units: 0, classifications: 0, web_fetch_requests: 0, unitemized_tokens: 0, \
         images: 0, audio_ms: 0, guardrail_automated_reasoning_policies: 0, \
         guardrail_automated_reasoning_policy_units: 0, guardrail_content_policy_image_units: 0, \
         guardrail_content_policy_units: 0, guardrail_contextual_grounding_policy_units: 0, \
         guardrail_sensitive_information_policy_free_units: 0, \
         guardrail_sensitive_information_policy_units: 0, guardrail_topic_policy_units: 0, \
         guardrail_word_policy_units: 0 }} }}\n"
    )
}

/// A keys-chain node over one keyed Anthropic provider at `far_end`, two pools each routing its
/// own model, a key granted every pool (`["*"]`: a mint stating no grant reaches nothing) and a key
/// scoped to the granted pool, both minted through the admin API. A caller names a pool.
fn node(tag: &str, far_end: u16) -> (Node, Key, Key) {
    let node = Deployment::new(tag)
        .provider("anth", "anthropic", &format!("http://127.0.0.1:{far_end}"))
        .env("MOCK_KEY", PROVIDER_KEY)
        .section(&format!(
            "pools:\n  models:\n    {MODEL}:\n      provider: anth\n    {OTHER_MODEL}:\n      \
             provider: anth\n  \
             {GRANTED_POOL}:\n    members:\n      - {{ model: {MODEL} }}\n  \
             {OTHER_POOL}:\n    members:\n      - {{ model: {OTHER_MODEL} }}\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback scripted upstream\" }}\n  \
             rate_card:\n{}{}  fees: {{ per_request: 0 }}\n",
            rate_entry(MODEL),
            rate_entry(OTHER_MODEL)
        ))
        .boot();
    // The mint spec is built as the JSON object the support module's `mint` takes.
    let open = node.mint(&mint_spec!({ "name": "xkey-open", "allowed_pools": ["*"] }));
    let scoped = node.mint(&mint_spec!({ "name": "xkey-scoped", "allowed_pools": [GRANTED_POOL] }));
    (node, open, scoped)
}

/// One request as the Anthropic SDK sends it when both its `api_key` and its `auth_token` are set:
/// the key in `Authorization: Bearer` (the field the chain reads) and in `x-api-key` (a client
/// credential field the chain does not read), beside a browser `Cookie`. No key: no credential
/// field at all.
fn sdk(node: &Node, method: &str, path: &str, key: Option<&str>, body: &[u8]) -> Reply {
    let bearer = key.map(e2e_support::bearer);
    let mut headers = vec![
        ("anthropic-version", ANTHROPIC_VERSION),
        ("Content-Type", "application/json"),
    ];
    if let (Some(key), Some(bearer)) = (key, bearer.as_deref()) {
        headers.push(("Authorization", bearer));
        headers.push(("x-api-key", key));
        headers.push(("Cookie", "session=xkey-caller-cookie"));
    }
    send(node.data, method, path, &headers, body)
}

fn message(model: &str) -> Vec<u8> {
    json!({
        "model": model,
        "max_tokens": 8,
        "messages": [{ "role": "user", "content": "ping" }]
    })
    .to_string()
    .into_bytes()
}

/// The `/v1/messages` POSTs the far end received.
fn message_posts(received: &Received) -> Vec<(String, Vec<u8>)> {
    received
        .lock()
        .expect("the requests")
        .iter()
        .filter(|(head, _)| {
            let line = head.lines().next().unwrap_or("");
            line.starts_with("POST ") && line.contains("/v1/messages")
        })
        .cloned()
        .collect()
}

/// The proofs, named under the target so a run filtered by `e2e_x_api_key_caller` selects them.
mod e2e_x_api_key_caller {
    use super::*;

    #[test]
    fn a_key_beside_unread_sdk_credential_fields_is_served_on_messages_and_the_catalog() {
        let (far_end, received) = anthropic_far_end();
        let (node, open, _) = node("xkey-served", far_end);

        let served = sdk(
            &node,
            "POST",
            "/v1/messages",
            Some(&open.token),
            &message(GRANTED_POOL),
        );
        assert_eq!(
            served.status,
            200,
            "POST /v1/messages beside x-api-key and Cookie is served: {}",
            served.text()
        );
        assert_eq!(served.json()["content"][0]["text"], "served");

        let models = sdk(&node, "GET", "/v1/models", Some(&open.token), &[]);
        assert_eq!(
            models.status,
            200,
            "GET /v1/models beside x-api-key and Cookie lists the catalog: {}",
            models.text()
        );
        assert!(
            models.text().contains(GRANTED_POOL),
            "the listing names the model: {}",
            models.text()
        );

        let one = sdk(
            &node,
            "GET",
            &format!("/v1/models/{GRANTED_POOL}"),
            Some(&open.token),
            &[],
        );
        assert_eq!(
            one.status,
            200,
            "GET /v1/models/{GRANTED_POOL} beside x-api-key and Cookie finds it: {}",
            one.text()
        );

        let posts = message_posts(&received);
        assert_eq!(
            posts.len(),
            1,
            "the one served message reached the far end once"
        );
        assert!(
            posts[0].0.lines().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.trim().eq_ignore_ascii_case("x-api-key") && value.trim() == PROVIDER_KEY
                })
            }),
            "the far end is dialled with the provider's credential"
        );
        for (head, body) in received.lock().expect("the requests").iter() {
            let body = String::from_utf8_lossy(body);
            for secret in [open.token.as_str(), "xkey-caller-cookie"] {
                assert!(
                    !head.contains(secret) && !body.contains(secret),
                    "no caller credential ever reaches a far end"
                );
            }
        }
    }

    #[test]
    fn no_credential_is_the_unverified_answer_and_an_ungranted_model_is_refused_403() {
        let (far_end, received) = anthropic_far_end();
        let (node, _, scoped) = node("xkey-refused", far_end);

        for (method, path, body) in [
            ("POST", "/v1/messages", message(GRANTED_POOL)),
            ("GET", "/v1/models", Vec::new()),
            ("GET", "/v1/models/xkey-granted", Vec::new()),
        ] {
            let none = sdk(&node, method, path, None, &body);
            assert!(
                none.is_the_unverified_answer(),
                "{method} {path} with no credential: {} {}",
                none.status,
                none.text()
            );
            let forged = sdk(
                &node,
                method,
                path,
                Some("bbk_not-a-key-anyone-issued"),
                &body,
            );
            assert!(
                forged.is_the_unverified_answer(),
                "{method} {path} with a key nobody issued: {} {}",
                forged.status,
                forged.text()
            );
        }

        let refused = sdk(
            &node,
            "POST",
            "/v1/messages",
            Some(&scoped.token),
            &message(OTHER_POOL),
        );
        assert_eq!(
            refused.status,
            403,
            "a key not granted the model is refused: {}",
            refused.text()
        );
        assert!(
            message_posts(&received).is_empty(),
            "no refused request reached the far end"
        );

        let granted = sdk(
            &node,
            "POST",
            "/v1/messages",
            Some(&scoped.token),
            &message(GRANTED_POOL),
        );
        assert_eq!(
            granted.status,
            200,
            "the same scoped key is served on its granted model: {}",
            granted.text()
        );
    }
}
