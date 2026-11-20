// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A plane served end to end on the real binary (`docs/a2a.md`, `docs/admin-api.md`): an agent
//! is registered in config, `connect` reports the card's fingerprint and approves nothing, a call
//! before approval is refused and never reaches the agent, `approve` is refused without the
//! operator's credential and for a fingerprint other than the one connect reported, and once the
//! operator approves that fingerprint a JSON-RPC `SendMessage` through the data listener reaches
//! the agent and its answer is relayed.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use e2e_support::{post_json, send, Deployment, Node};
use serde_json::{json, Value};

/// The registered agent.
const AGENT: &str = "ledger";
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the pin key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn root_key() -> SigningKey {
    SigningKey::from_seed(&[7; 32]).expect("an Ed25519 seed")
}

/// The operator's out-of-band root for `k`: its SubjectPublicKeyInfo, base64.
fn root_of(k: &SigningKey) -> String {
    STANDARD.encode([&SPKI_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

/// The agent's card signed by `signer` (A2A v1.0 AgentCardSignature: a detached JWS, `EdDSA`, over
/// the card's canonical JSON without its `signatures` member).
fn signed_card(signer: &SigningKey) -> Value {
    let mut card = json!({
        "name": "ledger agent",
        "description": "posts ledger entries",
        "version": "1",
        "protocolVersion": "1.0",
        "capabilities": {},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [],
        "supportedInterfaces": [
            { "url": "http://agent.invalid/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }
        ],
    });
    // serde_json's map is ordered by key: the compact text is the card's canonical (RFC 8785) form,
    // every member here being ASCII text, an array or an object.
    let payload = card.to_string();
    let protected =
        URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "ledger-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

/// The fronted agent: its card at the well-known path and a JSON-RPC answer to every POST.
struct Agent {
    port: u16,
    calls: Arc<AtomicUsize>,
}

impl Agent {
    fn start(card: Value) -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let calls = Arc::new(AtomicUsize::new(0));
        let posts = Arc::clone(&calls);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (card, posts) = (card.clone(), Arc::clone(&posts));
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
                        common::upstream::respond(&mut conn, 200, &card);
                    } else if line.starts_with("POST ") {
                        posts.fetch_add(1, Ordering::SeqCst);
                        let id = serde_json::from_slice::<Value>(&body)
                            .map(|request| request["id"].clone())
                            .unwrap_or(Value::Null);
                        let answer = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "message": {
                                "messageId": "agent-reply-1",
                                "role": "ROLE_AGENT",
                                "parts": [{ "text": "entry posted" }],
                            }},
                        });
                        common::upstream::respond(&mut conn, 200, &answer);
                    } else {
                        common::upstream::respond(&mut conn, 404, &json!({}));
                    }
                });
            }
        });
        Agent { port, calls }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

/// A node registering [`AGENT`] at `agent`, pinned to `root`, over plaintext loopback.
fn boot(tag: &str, agent: &Agent, root: &str) -> Node {
    Deployment::new(tag)
        .section(&format!(
            "a2a:\n  format: 2\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
             allow_private: true\n      \
             pin: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n",
            port = agent.port,
        ))
        .boot()
}

/// `connect`: the whole report (fingerprint, state).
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

fn approve(node: &Node, fingerprint: &str) -> (u16, String) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    (reply.status, reply.text())
}

/// One JSON-RPC `SendMessage` to [`AGENT`] through the data listener: the HTTP status and body.
fn call(node: &Node, token: &str) -> (u16, String) {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": { "message": {
            "messageId": "caller-1",
            "role": "ROLE_USER",
            "parts": [{ "text": "post entry 42" }],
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
fn e2e_a2a_served_register_connect_approve_call() {
    let root = root_key();
    let agent = Agent::start(signed_card(&root));
    let node = boot("a2a-served", &agent, &root_of(&root));
    let token = node
        .mint(&json!({
            "name": "e2e-a2a-served",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            "allowed_scopes": [{ "kind": "agent", "value": AGENT }],
        }))
        .token;

    // Connect reports the card's fingerprint and approves nothing.
    let report = connect(&node);
    assert_eq!(
        state(&report),
        "pending",
        "a connected card is pending until the operator approves it: {report}"
    );
    let fingerprint = report["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {report}"))
        .to_owned();
    assert_eq!(
        state(&connect(&node)),
        "pending",
        "connecting again approves nothing"
    );

    // Not approved: the call is refused and never reaches the agent.
    let (status, body) = call(&node, &token);
    assert!(
        !(200..300).contains(&status) || body.contains("\"error\""),
        "an unapproved agent is refused: {status} {body}"
    );
    assert_eq!(agent.calls(), 0, "the unapproved agent was called");

    // Approve is the operator's: no credential is 401, and the refusal approves nothing.
    let unauthenticated = send(
        node.admin,
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        &[("Content-Type", "application/json")],
        json!({ "fingerprint": fingerprint }).to_string().as_bytes(),
    );
    assert_eq!(
        unauthenticated.status,
        401,
        "approve without the operator's credential: {}",
        unauthenticated.text()
    );

    // A fingerprint other than the one connect reported is never approved.
    let (status, body) = approve(&node, &format!("sha256:{}", "0".repeat(64)));
    assert_ne!(status, 200, "an unseen fingerprint is approved: {body}");
    assert_eq!(
        state(&connect(&node)),
        "pending",
        "the refused approvals changed nothing"
    );
    assert_eq!(agent.calls(), 0, "a refused approval let a call through");

    // The operator approves the fingerprint connect reported.
    let (status, body) = approve(&node, &fingerprint);
    assert_eq!(status, 200, "the reported fingerprint is approved: {body}");
    assert_eq!(
        state(&connect(&node)),
        "approved",
        "the approved card reads approved"
    );

    // Now the call is served end to end over JSON-RPC and the agent's answer is relayed.
    let (status, body) = call(&node, &token);
    assert_eq!(status, 200, "the approved agent is called: {body}");
    assert!(
        body.contains("entry posted"),
        "the agent's answer is relayed: {body}"
    );
    assert_eq!(agent.calls(), 1, "the call reached the agent once");
}
