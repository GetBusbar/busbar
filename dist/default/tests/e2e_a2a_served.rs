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

use crate::common;
use crate::e2e_support;
use e2e_support::xdialect::signed_card;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{post_json, send, Deployment, Node};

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

const AGENT: &str = "ledger";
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

/// A node registering [`AGENT`] at `agent`, pinned to its signing root, at a loopback address.
fn boot(tag: &str, agent: &Agent) -> Node {
    Deployment::new(tag)
        .section(&format!(
            "agents:\n  format: 2\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      \
             url: \"http://127.0.0.1:{port}/a2a\"\n      allow_private: true\n      \
             pin: jws_issuer_key\n",
            port = agent.port,
        ))
        .section(&signed_card::trust_section(AGENT, &signed_card::root_of(&signed_card::key(1))))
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
    let agent = Agent::start(card());
    let node = boot("a2a-served", &agent);
    // Keys are deny by default (TABLE-GS6): the caller is granted this agent, so a refusal below
    // turns only on the operator's approval.
    let token = node
        .mint(&json!({
            "name": "e2e-a2a-served",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            "allowed_agents": [AGENT],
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

/// The A2A plane's audience (`docs/a2a.md` "The audience"): the RFC 8707 resource indicator is
/// `<public_url>/a2a`, derived and not configured. The RFC 9728 metadata document names it,
/// unauthenticated; a key bound to exactly it is admitted; a plain key (no audience), a key bound to
/// another resource and no credential at all are each the one 401, and none reaches the agent.
#[test]
fn e2e_a2a_served_audience_is_public_url_a2a() {
    let agent = Agent::start(card());
    let node = boot("a2a-audience", &agent);
    let resource = format!("http://127.0.0.1:{}/a2a", node.data);

    let metadata = send(
        node.data,
        "GET",
        "/.well-known/oauth-protected-resource/a2a",
        &[],
        b"",
    );
    assert_eq!(
        metadata.status,
        200,
        "RFC 9728 metadata is served to a caller with no credential: {}",
        metadata.text()
    );
    assert_eq!(
        metadata.json()["resource"].as_str(),
        Some(resource.as_str()),
        "the metadata names the plane's resource: {}",
        metadata.text()
    );

    // Every key is granted every agent (keys are deny by default), so a refusal below can turn
    // only on the key's audience.
    let mint = |name: &str, audience: Option<&str>| {
        let mut spec = json!({ "name": name, "allowed_agents": ["*"] });
        if let Some(audience) = audience {
            spec["audience"] = json!(audience);
        }
        node.mint(&spec).token
    };
    let bound = mint("e2e-a2a-bound", Some(resource.as_str()));
    let plain = mint("e2e-a2a-plain", None);
    let staging = format!("http://127.0.0.1:{}/a2a-staging", node.data);
    let foreign = mint("e2e-a2a-foreign", Some(staging.as_str()));

    let (status, body) = call(&node, &bound);
    assert_ne!(
        status, 401,
        "a key bound to <public_url>/a2a is admitted: {status} {body}"
    );
    for (what, token) in [
        ("a plain key, bound to no audience", &plain),
        ("a key bound to another resource", &foreign),
    ] {
        let (status, body) = call(&node, token);
        assert_eq!(status, 401, "{what} is refused: {status} {body}");
    }
    let anonymous = send(
        node.data,
        "POST",
        &format!("/a2a/agents/{AGENT}"),
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{}}"#,
    );
    assert_eq!(
        anonymous.status,
        401,
        "no credential is refused: {}",
        anonymous.text()
    );
    assert_eq!(agent.calls(), 0, "a refused caller reached the agent");
}

/// PROM-4a67cbd6b6db1db3 (product facts, A2A agent delegation: "Trust and task lifecycle depend on
/// configured agents, grants and storage"), the grants clause: with the agent configured, its card
/// approved and the store present, a caller whose key grants no agent, or grants another agent
/// only, is refused and never reaches the agent; the key granted this agent is served.
#[test]
fn e2e_a2a_served_a_caller_without_a_grant_on_the_agent_is_refused() {
    let agent = Agent::start(card());
    let node = boot("a2a-no-grant", &agent);
    let audience = format!("http://127.0.0.1:{}/a2a", node.data);
    let mint = |name: &str, agents: Option<Value>| {
        let mut spec = json!({ "name": name, "audience": audience });
        if let Some(agents) = agents {
            spec["allowed_agents"] = agents;
        }
        node.mint(&spec).token
    };
    let granted = mint("e2e-a2a-granted", Some(json!([AGENT])));
    let ungranted = mint("e2e-a2a-ungranted", None);
    let elsewhere = mint("e2e-a2a-elsewhere", Some(json!(["another-agent"])));

    let fingerprint = connect(&node)["fingerprint"]
        .as_str()
        .expect("connect reports the card's fingerprint")
        .to_owned();
    let (status, body) = approve(&node, &fingerprint);
    assert_eq!(status, 200, "the reported fingerprint is approved: {body}");

    for (who, token) in [
        ("a key that grants no agent", &ungranted),
        ("a key that grants another agent only", &elsewhere),
    ] {
        let (status, body) = call(&node, token);
        assert!(
            !(200..300).contains(&status) || body.contains("\"error\""),
            "{who} is refused: {status} {body}"
        );
        assert_eq!(agent.calls(), 0, "{who} reached the agent: {status} {body}");
    }

    let (status, body) = call(&node, &granted);
    assert_eq!(status, 200, "the key granted the agent is served: {body}");
    assert_eq!(agent.calls(), 1, "only the granted call reached the agent");
}
