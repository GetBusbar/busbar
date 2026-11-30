// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2T-RELOAD: after a configuration reload the operator's trust decisions still take effect AT ONCE on the
//! generation that serves. A revoke made after `POST /api/v1/admin/config/reload` refuses the very next call to
//! the agent and `GET /api/v1/admin/trust` shows the key refused; approving the card again after the reload serves
//! the next call. One trust book, one decision path (DECISIONS-LOG TRUST-BOOT): the admin verbs never decide in a
//! book the serving generation does not read.
//!
//! The agent is pinned by `jws_issuer_key` in the documented format-2 form (the pin word in the plane section, the
//! root under `trust.agents`), strict-live (`reverify_ttl: 0s`), so every call asks the trust book whether the
//! card serves before anything is dialled. Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;
use crate::e2e_support;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{post_json, Deployment, Node};

/// The registered agent.
const AGENT: &str = "billing";
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the root key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The operator's out-of-band root for `k`: its SubjectPublicKeyInfo, base64.
fn root_of(k: &SigningKey) -> String {
    STANDARD.encode([&SPKI_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

/// The agent's card, signed by `signer` (A2A v1.0 AgentCardSignature: a detached JWS, `EdDSA`, over the card's
/// canonical JSON without its `signatures` member).
fn signed_card(signer: &SigningKey) -> Value {
    let mut card = json!({
        "name": "billing agent",
        "description": "settles invoices",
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
    // A built object keeps its members in key order: the compact text is the card's canonical (RFC 8785) form,
    // every member here being ASCII text, an array or an object.
    let payload = card.to_string();
    let protected =
        URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "billing-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

/// The fronted agent: its card at the well-known path, a JSON-RPC answer to every POST, and how many calls
/// reached it.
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
        Agent { port, calls }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

/// A node registering [`AGENT`] at `agent`, pinned to `root` by `jws_issuer_key`, strict-live, over plaintext
/// loopback, in the documented format-2 form.
fn boot(agent: &Agent, root: &str) -> Node {
    Deployment::new("trust-after-reload")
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

/// `connect`: the card's fingerprint and the trust book's word for it.
fn connect(node: &Node) -> (String, String) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        None,
    );
    assert_eq!(reply.status, 200, "connect reports: {}", reply.text());
    let report = reply.json();
    let field = |name: &str| {
        report[name]
            .as_str()
            .unwrap_or_else(|| panic!("the report states `{name}`: {report}"))
            .to_owned()
    };
    (field("fingerprint"), field("state"))
}

/// Approve `fingerprint`: the trust key the approval names.
fn approve(node: &Node, fingerprint: &str) -> String {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    assert_eq!(reply.status, 200, "the card is approved: {}", reply.text());
    let body = reply.json();
    assert_eq!(body["state"], "approved", "{body}");
    body["key"]
        .as_str()
        .unwrap_or_else(|| panic!("the approval names its trust key: {body}"))
        .to_owned()
}

/// The `GET /trust` row of `key`.
fn trust_row(node: &Node, key: &str) -> Value {
    let reply = node.operator("GET", "/api/v1/admin/trust", None);
    assert_eq!(reply.status, 200, "GET /trust: {}", reply.text());
    let listed = reply.json();
    listed["items"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["key"].as_str() == Some(key)))
        .cloned()
        .unwrap_or_else(|| panic!("GET /trust lists `{key}`: {listed}"))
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

/// The call was served: answered 200 with the agent's reply, and it reached the agent once more.
fn served(node: &Node, agent: &Agent, token: &str, when: &str) {
    let before = agent.calls();
    let (status, body) = call(node, token);
    assert_eq!(status, 200, "{when}: the approved agent is called: {body}");
    assert!(
        body.contains("settled"),
        "{when}: the agent's answer is relayed: {body}"
    );
    assert_eq!(
        agent.calls(),
        before + 1,
        "{when}: the call reached the agent"
    );
}

#[test]
fn e2e_trust_after_reload_a_revoke_stops_the_serving_generation_at_once() {
    let root = SigningKey::from_seed(&[1; 32]).expect("an Ed25519 seed");
    let agent = Agent::start(signed_card(&root));
    let node = boot(&agent, &root_of(&root));

    // Connect and approve: the agent serves.
    let (fingerprint, state) = connect(&node);
    assert_eq!(
        state, "pending",
        "a root-signed card is pending until approved"
    );
    let key = approve(&node, &fingerprint);
    let token = node
        .mint(&json!({
            "name": "e2e-trust-after-reload",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            "allowed_agents": [AGENT],
        }))
        .token;
    served(&node, &agent, &token, "before the reload");

    // A reload of the same configuration: a new generation serves, the kept approval with it.
    let reloaded = node.operator("POST", "/api/v1/admin/config/reload", None);
    assert!(
        reloaded.status < 300,
        "the reload is accepted: {} {}",
        reloaded.status,
        reloaded.text()
    );
    served(&node, &agent, &token, "after the reload");

    // The operator revokes after the reload: the very next call is refused and never reaches the agent.
    let revoked = node.operator(
        "POST",
        "/api/v1/admin/trust/revoke",
        Some(&json!({ "key": key, "expected_digest": format!("sha256:{fingerprint}") })),
    );
    assert_eq!(revoked.status, 200, "revoked: {}", revoked.text());
    let before = agent.calls();
    let (status, body) = call(&node, &token);
    assert!(
        !(200..300).contains(&status) || body.contains("\"error\""),
        "a revoke made after a reload refuses the very next call: {status} {body}"
    );
    assert_eq!(
        agent.calls(),
        before,
        "the call refused after the revoke reached the agent"
    );
    let row = trust_row(&node, &key);
    assert_eq!(
        row["state"], "new",
        "GET /trust shows the revoked key refused: {row}"
    );
    assert_eq!(
        connect(&node).1,
        "pending",
        "the serving generation reads the revoke"
    );

    // Approving again after the reload serves the next call.
    let (again, _) = connect(&node);
    assert_eq!(again, fingerprint, "the agent serves the same card");
    assert_eq!(
        approve(&node, &again),
        key,
        "the same trust key is approved"
    );
    served(
        &node,
        &agent,
        &token,
        "after the approval made after the reload",
    );
}
