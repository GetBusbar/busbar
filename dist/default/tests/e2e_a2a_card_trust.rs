// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A card trust through the real binary (`docs/a2a.md` "What Busbar verifies", PRODUCT.md "card
//! signature checked against an out-of-band key; pin; re-verify; drift quarantine"):
//!
//! - a card signed by a key other than the operator's out-of-band root is refused: `connect` reports
//!   it in the `error` state with a `failure`, and its fingerprint cannot be approved;
//! - a pinned card is re-verified on the call (`reverify_ttl: 0s`, strict-live): an approved card
//!   is re-fetched before the hop, and once it is no longer signed by the root the call is refused
//!   and never reaches the agent;
//! - an authentic card that drifts from its approved fingerprint is quarantined, and a quarantined
//!   agent serves nothing.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;
use crate::e2e_support;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{post_json, Deployment, Node};

/// The registered agent.
const AGENT: &str = "billing";
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the pin key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32]).expect("an Ed25519 seed")
}

/// The operator's out-of-band root for `k`: its SubjectPublicKeyInfo, base64.
fn root_of(k: &SigningKey) -> String {
    STANDARD.encode([&SPKI_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

/// The agent's card at `version`, signed by `signer` (A2A v1.0 AgentCardSignature: a detached JWS,
/// `EdDSA`, over the card's canonical JSON without its `signatures` member).
fn signed_card(version: &str, signer: &SigningKey) -> Value {
    let mut card = json!({
        "name": "billing agent",
        "description": "settles invoices",
        "version": version,
        "protocolVersion": "1.0",
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [],
        "supportedInterfaces": [
            { "url": "http://agent.invalid/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }
        ],
    });
    // A built object keeps its members in key order (the JSON facade's `sort_keys`): the compact
    // text is the card's canonical (RFC 8785) form, every member here being ASCII text, an array
    // or an object.
    let payload = card.to_string();
    let protected =
        URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "billing-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

/// The fronted agent: its card at the well-known path, a JSON-RPC answer to every POST, and how
/// many of each it was asked for.
struct Agent {
    port: u16,
    card: Arc<Mutex<Value>>,
    card_fetches: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
}

impl Agent {
    fn start(card: Value) -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let card = Arc::new(Mutex::new(card));
        let card_fetches = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let (served, fetches, posts) = (
            Arc::clone(&card),
            Arc::clone(&card_fetches),
            Arc::clone(&calls),
        );
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (served, fetches, posts) = (
                    Arc::clone(&served),
                    Arc::clone(&fetches),
                    Arc::clone(&posts),
                );
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
                        fetches.fetch_add(1, Ordering::SeqCst);
                        let card = served.lock().expect("the card").clone();
                        common::upstream::respond(&mut conn, 200, &card);
                    } else if line.starts_with("POST ") {
                        posts.fetch_add(1, Ordering::SeqCst);
                        let id = busbar_contract::json::parse_value(&body)
                            .map(|request| request["id"].clone())
                            .unwrap_or_default();
                        let answer = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "message": {
                                "messageId": "agent-reply-1",
                                "role": "ROLE_AGENT",
                                "parts": [{ "text": "settled" }],
                            }},
                        });
                        common::upstream::respond(&mut conn, 200, &answer);
                    } else {
                        common::upstream::respond(&mut conn, 404, &json!({}));
                    }
                });
            }
        });
        Agent {
            port,
            card,
            card_fetches,
            calls,
        }
    }

    fn serve(&self, card: Value) {
        *self.card.lock().expect("the card") = card;
    }

    fn card_fetches(&self) -> usize {
        self.card_fetches.load(Ordering::SeqCst)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

/// A node registering [`AGENT`] at `agent`, pinned to `root` by `jws_issuer_key`, strict-live
/// (`reverify_ttl: 0s`), over plaintext loopback, in the documented format-2 form
/// (`docs/configuration.md` "trust": the pin word in the plane section, the root under
/// `trust.agents`).
fn boot(tag: &str, agent: &Agent, root: &str) -> Node {
    Deployment::new(tag)
        .section(&format!(
            "agents:\n  format: 2\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
             allow_private: true\n      reverify_ttl: 0s\n      pin: jws_issuer_key\n\
             trust:\n  agents:\n    {AGENT}:\n      \
             root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n",
            port = agent.port,
        ))
        .boot()
}

/// `connect`: the whole report (fingerprint, state, failure).
fn connect(node: &Node) -> Value {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        None,
    );
    assert_eq!(reply.status, 200, "connect reports: {}", reply.text());
    reply.json()
}

fn state(report: &Value) -> &str {
    report["state"]
        .as_str()
        .unwrap_or_else(|| panic!("the report states its `state`: {report}"))
}

fn fingerprint(report: &Value) -> String {
    report["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("the report states its `fingerprint`: {report}"))
        .to_owned()
}

fn approve(node: &Node, fingerprint: &str) -> (u16, String) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    (reply.status, reply.text())
}

/// Connect and approve the card the agent serves now: the agent is then approved.
fn connect_and_approve(node: &Node) {
    let report = connect(node);
    assert_eq!(
        state(&report),
        "pending",
        "a card signed by the root is pending until approved: {report}"
    );
    let (status, body) = approve(node, &fingerprint(&report));
    assert_eq!(status, 200, "the root-signed card is approved: {body}");
    assert_eq!(
        state(&connect(node)),
        "approved",
        "the approved card reads approved"
    );
}

/// A caller key for the A2A audience, granted [`AGENT`].
fn caller(node: &Node) -> String {
    node.mint(&json!({
        "name": "e2e-a2a-trust",
        "audience": format!("http://127.0.0.1:{}/a2a", node.data),
        "allowed_agents": [AGENT],
    }))
    .token
}

/// One `SendMessage` to [`AGENT`]: the HTTP status and body.
fn call(node: &Node, token: &str) -> (u16, String) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": { "message": {
            "messageId": "caller-1",
            "role": "ROLE_USER",
            "parts": [{ "text": "settle invoice 7" }],
        }},
    });
    let reply = post_json(
        node.data,
        &format!("/a2a/agents/{AGENT}"),
        token,
        body.to_string().as_bytes(),
    );
    (reply.status, reply.text())
}

#[test]
fn e2e_a2a_card_trust_signed_by_another_key_is_refused_and_cannot_be_approved() {
    let (root, other) = (key(1), key(2));
    let agent = Agent::start(signed_card("1", &other));
    let node = boot("a2a-trust-other-key", &agent, &root_of(&root));

    let report = connect(&node);
    assert_eq!(
        state(&report),
        "error",
        "a card not signed by the out-of-band root is a failed sighting: {report}"
    );
    assert!(
        report["failure"].as_str().is_some_and(|f| !f.is_empty()),
        "the refusal states its reason in `failure`: {report}"
    );

    // Whatever fingerprint it reported, an unauthenticated card is never approved.
    if let Some(seen) = report["fingerprint"].as_str() {
        let (status, body) = approve(&node, seen);
        assert_ne!(status, 200, "an unauthenticated card is approved: {body}");
    }
    assert_eq!(
        state(&connect(&node)),
        "error",
        "the refused approval changed nothing"
    );

    // And it serves nothing: the call never reaches the agent.
    let token = caller(&node);
    let (status, body) = call(&node, &token);
    assert!(
        !(200..300).contains(&status) || body.contains("\"error\""),
        "an agent whose card is not authentic is refused: {status} {body}"
    );
    assert_eq!(agent.calls(), 0, "the refused call reached the agent");
}

#[test]
fn e2e_a2a_card_trust_pinned_card_is_re_verified_on_the_call() {
    let (root, other) = (key(1), key(2));
    let agent = Agent::start(signed_card("1", &root));
    let node = boot("a2a-trust-reverify", &agent, &root_of(&root));
    connect_and_approve(&node);
    let token = caller(&node);

    // Approved and strict-live: the card is fetched and verified again before the hop.
    let fetched = agent.card_fetches();
    let (status, body) = call(&node, &token);
    assert_eq!(status, 200, "the approved agent is called: {body}");
    assert!(
        body.contains("settled"),
        "the agent's answer is relayed: {body}"
    );
    assert_eq!(agent.calls(), 1, "the call reached the agent once");
    assert!(
        agent.card_fetches() > fetched,
        "a strict-live card is re-verified on the call (fetches {fetched} -> {})",
        agent.card_fetches()
    );

    // The same card, now signed by another key: the re-verification on the next call refuses it.
    agent.serve(signed_card("1", &other));
    let (status, body) = call(&node, &token);
    assert!(
        !(200..300).contains(&status) || body.contains("\"error\""),
        "a card no longer signed by the root is refused on the call: {status} {body}"
    );
    assert_eq!(agent.calls(), 1, "the refused call reached the agent");
}

#[test]
fn e2e_a2a_card_trust_drifted_card_is_quarantined_and_serves_nothing() {
    let root = key(1);
    let agent = Agent::start(signed_card("1", &root));
    let node = boot("a2a-trust-drift", &agent, &root_of(&root));
    connect_and_approve(&node);
    let approved = fingerprint(&connect(&node));

    // Authentic (signed by the root) but no longer the card the operator approved.
    agent.serve(signed_card("2", &root));
    let report = connect(&node);
    assert_ne!(
        fingerprint(&report),
        approved,
        "a drifted card has another fingerprint"
    );
    assert_eq!(
        state(&report),
        "quarantined",
        "a card that drifted from its approval is quarantined: {report}"
    );

    let token = caller(&node);
    let (status, body) = call(&node, &token);
    assert!(
        !(200..300).contains(&status) || body.contains("\"error\""),
        "a quarantined agent is refused: {status} {body}"
    );
    assert_eq!(agent.calls(), 0, "the quarantined agent was called");

    // Drift is not adopted by itself: the old fingerprint is stale and the agent stays quarantined.
    let (status, body) = approve(&node, &approved);
    assert_ne!(status, 200, "the stale fingerprint is approved: {body}");
    assert_eq!(state(&connect(&node)), "quarantined");
}
