// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLG-WEB-oauth ("tokens are refreshed before they expire"), end to end on the real binary and the
//! linked busbar-auth-oauth image: a provider bound `auth: oauth-client-credentials` to a loopback
//! token endpoint that mints 20-second tokens. The first call mints `tok-1`. A call 11 s later, inside
//! the refresh-ahead window (half a short lifetime) but before `tok-1` expires, causes a fresh mint.
//! A call 21 s after the first mint, when `tok-1` has expired, presents the fresh token, and no call
//! is ever presented an expired one.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::e2e_support;

use std::time::{Duration, Instant};

use busbar_plugin_sdk::json::json;
use e2e_support::{chat_answer, post_json, Deployment, Scripted, CHAT, WAIT};

/// The first token's lifetime the endpoint states, in seconds.
const LIFETIME_S: u64 = 20;

/// The token endpoint's answer: `access`, living `expires_in` seconds.
fn token(access: &str, expires_in: u64) -> busbar_plugin_sdk::json::Value {
    json!({ "access_token": access, "token_type": "Bearer", "expires_in": expires_in })
}

/// The bearer token each chat call presented upstream, in arrival order.
fn presented(upstream: &Scripted) -> Vec<String> {
    upstream
        .post_heads("chat/completions")
        .iter()
        .map(|head| {
            head.lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("authorization")
                        .then(|| value.trim().trim_start_matches("Bearer ").to_owned())
                })
                .unwrap_or_default()
        })
        .collect()
}

#[test]
fn an_oauth_token_is_refreshed_ahead_of_expiry_and_an_expired_one_is_never_presented() {
    let endpoint = Scripted::start(200, &token("tok-1", LIFETIME_S));
    let upstream = Scripted::start(200, &chat_answer(3, 2));
    let node = Deployment::new("oauth-refresh-ahead")
        .provider("mock", "openai", &upstream.url(""))
        .provider_key("mock", "auth: oauth-client-credentials")
        .provider_key("mock", &format!("token_url: \"{}\"", endpoint.url("/token")))
        .provider_key("mock", "scope: api")
        .provider_key(
            "mock",
            "insecure_transport: { accept: plaintext, reason: \"loopback token endpoint and upstream\" }",
        )
        .env("MOCK_KEY", "client-id:client-secret")
        // The token endpoint is a provider-egress fetch to a loopback address: private reach.
        .section("outbound:\n  block_private_addresses: false\n")
        .section(
            "pools:\n  models:\n    test-model:\n      provider: mock\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n  \
             e2e:\n    members:\n      - { model: test-model }\n",
        )
        .boot();
    let key = node.mint(&json!({ "name": "oauth-refresh-ahead", "allowed_pools": ["*"] }));
    let call = |what: &str| {
        let reply = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);
        assert_eq!(reply.status, 200, "{what} is served: {}", reply.text());
    };

    call("the first call");
    let minted = Instant::now();
    assert_eq!(
        endpoint.posts("/token"),
        1,
        "the first call minted one token"
    );
    assert_eq!(presented(&upstream), ["tok-1"], "and presented it");

    // Inside the refresh-ahead window, before tok-1 expires: a fresh mint follows.
    // tok-2 lives 60 s: its own refresh point is far past the third call.
    endpoint.set(200, &token("tok-2", 60));
    std::thread::sleep(Duration::from_secs(LIFETIME_S / 2 + 1).saturating_sub(minted.elapsed()));
    assert!(
        minted.elapsed() < Duration::from_secs(LIFETIME_S - 2),
        "the second call is made well before tok-1 expires"
    );
    call("a call inside the refresh-ahead window");
    let deadline = Instant::now() + WAIT;
    while endpoint.posts("/token") < 2 {
        assert!(
            Instant::now() < deadline,
            "a call inside the refresh-ahead window caused no fresh mint ({} mints)",
            endpoint.posts("/token")
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // Past tok-1's expiry: the call presents the fresh token, minted ahead.
    std::thread::sleep(Duration::from_secs(LIFETIME_S + 1).saturating_sub(minted.elapsed()));
    call("a call after tok-1 expired");
    let tokens = presented(&upstream);
    assert_eq!(
        tokens.len(),
        3,
        "three calls reached the upstream: {tokens:?}"
    );
    assert_eq!(
        tokens[2], "tok-2",
        "after tok-1's expiry the call presents the token minted ahead, never the expired one: {tokens:?}"
    );
    assert!(
        tokens[1] == "tok-1" || tokens[1] == "tok-2",
        "the call inside the window presents a live token: {tokens:?}"
    );
    assert_eq!(
        endpoint.posts("/token"),
        2,
        "the token minted ahead is reused: no mint at expiry"
    );
}
