// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A gate on the A2A plane through the real binary (`docs/hooks.md` "The other two planes", issue
//! #460): a gate attached as `agents.hooks:` is asked about every call to an approved agent. One that
//! refuses is the caller's answer and the agent is never called; the same call once the gate has no
//! opinion is served and the agent's answer is relayed.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;
#[path = "e2e_support/signed_card.rs"]
mod signed_card;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{
    abstain, gate_hook, post_json, reject, Deployment, Node, Scripted, WEBREQUEST_HOOK_IMAGE,
};

/// The registered agent.
const AGENT: &str = "ledger";

const REFUSAL: &str = "refused by the e2e agent gate";

/// The agent's card (A2A v1.0 AgentCard), signed by the registration’s out-of-band root.
fn card() -> Value {
    signed_card::sign_card(
        json!({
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
        }),
        &signed_card::key(1),
    )
}

/// The fronted agent: its card at the well-known path and a JSON-RPC answer to every POST, which it
/// counts.
struct Agent {
    port: u16,
    calls: Arc<AtomicUsize>,
}

impl Agent {
    fn start() -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let calls = Arc::new(AtomicUsize::new(0));
        let posts = Arc::clone(&calls);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let posts = Arc::clone(&posts);
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
                        common::upstream::respond(&mut conn, 200, &card());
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

/// A node registering [`AGENT`] at `agent`, with the gate decided at `gate` attached to every agent.
fn boot(tag: &str, agent: &Agent, gate: &Scripted) -> Node {
    Deployment::new(tag)
        .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
        .section(&gate_hook(gate))
        .section(&format!(
            "agents:\n  format: 2\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             hooks: [gate]\n  agents:\n    {AGENT}:\n      \
             url: \"http://127.0.0.1:{port}/a2a\"\n      allow_private: true\n      \
             pin: jws_issuer_key\n",
            port = agent.port,
        ))
        .section(&signed_card::trust_section(AGENT, &signed_card::root_of(&signed_card::key(1))))
        .boot()
}

/// `connect` then `approve` the fingerprint it reported, as the operator does.
fn approve(node: &Node) {
    let report = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        None,
    );
    assert_eq!(report.status, 200, "connect reports: {}", report.text());
    let report = report.json();
    let fingerprint = report["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {report}"))
        .to_owned();
    let approved = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    assert_eq!(
        approved.status,
        200,
        "the reported fingerprint is approved: {}",
        approved.text()
    );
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
fn e2e_a2a_gate_rejects_then_passes() {
    let agent = Agent::start();
    let gate = Scripted::start(200, &reject(451, REFUSAL));
    let node = boot("a2a-gate", &agent, &gate);
    approve(&node);
    let token = node
        .mint(&json!({
            "name": "e2e-a2a-gate",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            "allowed_agents": [AGENT],
        }))
        .token;

    // The gate refuses: the refusal is the caller's answer and the agent is never called.
    let (status, body) = call(&node, &token);
    assert!(
        !(200..300).contains(&status) || body.contains("\"error\""),
        "the gate's refusal is the caller's answer: {status} {body}"
    );
    assert!(
        !body.contains("entry posted"),
        "a refused call was answered by the agent: {body}"
    );
    assert!(
        gate.posts("/decide") >= 1,
        "the gate was asked about the call"
    );
    assert_eq!(agent.calls(), 0, "a refused call reached the agent");

    // The gate has no opinion: the same call is served end to end.
    gate.set(200, &abstain());
    let (status, body) = call(&node, &token);
    assert_eq!(status, 200, "the call the gate passed is served: {body}");
    assert!(
        body.contains("entry posted"),
        "the agent's answer is relayed: {body}"
    );
    assert_eq!(agent.calls(), 1, "the passed call reached the agent once");
}
