// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The realtime client secret (`POST /v1/realtime/client_secrets`) is minted only for a key granted
//! the session's model. The streaming plane asks core whether the caller holds `streams:<model>`
//! (its `allowed_streams` grant) before it asks for the ticket; core answers from the caller's own
//! grants, as request admission judges them:
//!
//! 1. a key granted the session's model, or every stream (`["*"]`), is answered 200 and a client
//!    secret;
//! 2. a key granted only another model is answered 403 `not_granted`, and no secret;
//! 3. a request with no credential is answered the one unverified 401;
//! 4. a minted secret admits one call: presented again it is refused, as a secret nobody minted is.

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
    bearer, post_json, realtime_mint_answer, send, streams_section, Deployment, Node, Reply,
    Scripted, PROVIDER_SECRET, REALTIME_PROTOCOL,
};

const MINT: &str = "/v1/realtime/client_secrets";
const BODY: &[u8] = br#"{"session":{"type":"realtime","model":"test-model"}}"#;

/// A browser's offer: one audio line and one data channel, as an OpenAI Realtime client sends.
const OFFER: &str = "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
a=group:BUNDLE 0 1\r\na=msid-semantic: WMS\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n\
a=ice-ufrag:e2eU\r\na=ice-pwd:e2ePasswordOfTwentyTwoCh\r\n\
a=fingerprint:sha-256 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB:4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF\r\n\
a=setup:actpass\r\na=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n\
a=ice-ufrag:e2eU\r\na=ice-pwd:e2ePasswordOfTwentyTwoCh\r\n\
a=fingerprint:sha-256 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB:4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF\r\n\
a=setup:actpass\r\na=mid:1\r\na=sctp-port:5000\r\n";

/// A node whose streaming sessions dial `test-model`; `other-model` is a second model on the same
/// realtime provider, so a key can be granted a real model that is not the session's. The provider
/// is a loopback plaintext upstream that takes no credential, as the conformance judge's is; a
/// granted mint dials it (D9105), so each test scripts it to answer a GA mint
/// ([`realtime_mint_answer`]).
fn boot(tag: &str, provider: &Scripted) -> Node {
    const LOOPBACK: &str =
        "insecure_transport: { accept: plaintext, reason: \"loopback scripted upstream\" }\n";
    Deployment::new(tag)
        .keyless_non_llm_provider("rt", REALTIME_PROTOCOL, &provider.url(""))
        .section(&streams_section(
            &["test-model", "other-model"],
            &format!("  {LOOPBACK}"),
        ))
        .boot()
}

/// A key granted exactly `model` under the streaming plane's one grant, `allowed_streams` (its
/// root term): the grant the mint's ENTITLE asks as `streams:<model>`.
fn key_for(node: &Node, name: &str, model: &str) -> String {
    node.mint(&json!({ "name": name, "allowed_streams": [model] }))
        .token
}

/// The client secret a mint answered with: the `ek_` text it states.
fn secret_of(minted: &Reply) -> Option<String> {
    fn find(value: &Value) -> Option<String> {
        if let Some(text) = value.as_str() {
            text.starts_with("ek_").then(|| text.to_owned())
        } else if let Some(items) = value.as_array() {
            items.iter().find_map(find)
        } else {
            value
                .as_object()
                .and_then(|members| members.iter().find_map(|(_, member)| find(member)))
        }
    }
    find(&minted.json())
}

/// Place a call presenting `secret` as the browser does.
fn call(node: &Node, secret: &str) -> Reply {
    let authorization = bearer(secret);
    send(
        node.data,
        "POST",
        "/v1/realtime/calls",
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/sdp"),
        ],
        OFFER.as_bytes(),
    )
}

#[test]
fn a_key_granted_the_sessions_model_is_minted_a_client_secret() {
    let provider = Scripted::start(200, &realtime_mint_answer());
    let node = boot("secret-granted", &provider);
    let key = key_for(&node, "granted", "test-model");

    let minted = post_json(node.data, MINT, &key, BODY);

    assert_eq!(minted.status, 200, "the mint: {}", minted.text());
    // A verified caller's mint dials the provider exactly once (D9105).
    assert_eq!(
        provider.posts(MINT),
        1,
        "a verified mint is one provider mint"
    );
    let secret = secret_of(&minted)
        .unwrap_or_else(|| panic!("a mint states its client secret: {}", minted.text()));
    assert!(
        !minted.text().contains(&key),
        "the caller's key is never echoed in the mint"
    );
    assert_ne!(secret, key, "the client secret is not the caller's key");
    // D9105: the provider's own secret lives only in core's sealed ticket record.
    assert_ne!(
        secret, PROVIDER_SECRET,
        "the client secret is core's ticket"
    );
    assert!(
        !minted.text().contains(PROVIDER_SECRET),
        "the provider's secret is never handed to the caller: {}",
        minted.text()
    );
}

/// `allowed_streams: ["*"]` grants every stream (the one spelling of "every item of a kind"):
/// request admission admits it to `test-model`, so the mint's ENTITLE answers it the same.
#[test]
fn a_key_granted_every_stream_is_minted_a_client_secret() {
    let provider = Scripted::start(200, &realtime_mint_answer());
    let node = boot("secret-every", &provider);
    let key = key_for(&node, "every", "*");

    let minted = post_json(node.data, MINT, &key, BODY);

    assert_eq!(minted.status, 200, "the mint: {}", minted.text());
    assert!(
        secret_of(&minted).is_some(),
        "a mint states its client secret: {}",
        minted.text()
    );
}

#[test]
fn a_key_granted_another_model_is_refused_not_granted() {
    let provider = Scripted::start(200, &realtime_mint_answer());
    let node = boot("secret-other", &provider);
    let key = key_for(&node, "other", "other-model");

    let refused = post_json(node.data, MINT, &key, BODY);

    assert_eq!(refused.status, 403, "the mint: {}", refused.text());
    assert_eq!(
        refused.json()["error"]["code"].as_str(),
        Some("not_granted"),
        "the refusal names the grant: {}",
        refused.text()
    );
    assert_eq!(
        secret_of(&refused),
        None,
        "a refused mint states no secret: {}",
        refused.text()
    );
}

#[test]
fn a_mint_with_no_credential_is_the_unverified_answer() {
    let provider = Scripted::start(200, &realtime_mint_answer());
    let node = boot("secret-anon", &provider);

    let refused = send(
        node.data,
        "POST",
        MINT,
        &[("Content-Type", "application/json")],
        BODY,
    );

    assert!(
        refused.is_the_unverified_answer(),
        "a mint with no credential: answered {} {}",
        refused.status,
        refused.text()
    );
}

#[test]
fn a_spent_client_secret_is_refused() {
    let provider = Scripted::start(200, &realtime_mint_answer());
    let node = boot("secret-spent", &provider);
    let key = key_for(&node, "spender", "test-model");
    let minted = post_json(node.data, MINT, &key, BODY);
    assert_eq!(minted.status, 200, "the mint: {}", minted.text());
    let secret = secret_of(&minted)
        .unwrap_or_else(|| panic!("a mint states its client secret: {}", minted.text()));
    // The mint done, the provider answers the placed call.
    provider.set(201, &json!({}));

    let first = call(&node, &secret);
    assert!(
        first.admitted(),
        "the secret's one call: answered {} {}",
        first.status,
        first.text()
    );

    let second = call(&node, &secret);

    assert!(
        second.is_the_unverified_answer(),
        "the same secret again: answered {} {}",
        second.status,
        second.text()
    );
    // A spent secret and one nobody minted are told the same thing.
    let forged = call(&node, "ek_not_a_secret_anyone_minted");
    assert_eq!(
        (second.status, &second.body, second.header_names()),
        (forged.status, &forged.body, forged.header_names()),
        "a spent secret is told something a forged one is not"
    );
}

/// D-ANON-MINT-NO-DIAL on the mint's DATA route: a caller refused at the mint never makes the
/// provider mint anything: one with no credential (refused at admission), and a key not granted
/// the session's model (refused by the mint's ENTITLE, before its FORWARD). The issue itself comes
/// only after the provider answered, so what keeps a refused caller from a dial is the refusal
/// before the FORWARD; core's issue gate is the backstop after it.
#[test]
fn a_refused_mint_never_dials_the_provider() {
    let provider = Scripted::start(200, &realtime_mint_answer());
    let node = boot("secret-no-dial", &provider);

    let anonymous = send(
        node.data,
        "POST",
        MINT,
        &[("Content-Type", "application/json")],
        BODY,
    );
    assert!(
        anonymous.is_the_unverified_answer(),
        "a mint with no credential: answered {} {}",
        anonymous.status,
        anonymous.text()
    );
    let key = key_for(&node, "no-dial", "other-model");
    let refused = post_json(node.data, MINT, &key, BODY);
    assert_eq!(refused.status, 403, "the mint: {}", refused.text());

    assert_eq!(
        provider.posts(MINT),
        0,
        "a refused mint dialled the provider"
    );
}
