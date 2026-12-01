// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One agent's endpoint through the real binary (`docs/a2a.md` "The three bindings, and what is mounted"):
//! `POST /a2a/agents/{agent_id}`, and its `/` spelling, is the JSON-RPC binding addressed to that agent, and
//! `GET /a2a/agents/{agent_id}` and `/a2a/agents/{agent_id}/.well-known/agent-card.json` are its card. Neither
//! is ever an HTTP+JSON row of the mount (`no such method`), and the JSON-RPC endpoint answers in JSON-RPC.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;
use crate::e2e_support;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{post_json, send, Deployment, Node};

/// The registered agent.
const AGENT: &str = "ledger";

/// A fronted agent that counts every request it is sent and answers each `404`: nothing here may reach it, since
/// its registration is unpinned and so never approved.
struct Agent {
    port: u16,
    hits: Arc<AtomicUsize>,
}

impl Agent {
    fn start() -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&hits);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || {
                    let mut conn = conn;
                    if common::upstream::read_request(&mut conn).is_some() {
                        seen.fetch_add(1, Ordering::SeqCst);
                        common::upstream::respond(&mut conn, 404, &json!({}));
                    }
                });
            }
        });
        Agent { port, hits }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// A node registering [`AGENT`] at `agent`, unpinned, at a loopback address.
fn boot(tag: &str, agent: &Agent) -> Node {
    Deployment::new(tag)
        .section(&format!(
            "agents:\n  format: 2\n  agents:\n    {AGENT}:\n      \
             url: \"http://127.0.0.1:{port}/a2a\"\n      allow_private: true\n      \
             pin: unpinned\n",
            port = agent.port,
        ))
        .boot()
}

/// The refusal's text, from either binding's error body.
fn message(body: &Value) -> String {
    body["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The card route is keyed (D311, inbound_table N06b `walk:agent`; plane-a2a e36698d ARCH-X03/C15 serves a
/// fronted agent's card rewritten to busbar, judged under `agent` exactly as a call to it is): an unverified
/// caller gets the one unverified answer, and a verified caller is refused for the unapproved agent. Neither
/// is ever answered as an HTTP+JSON row of the mount, and neither reaches the agent.
#[test]
fn e2e_a2a_agent_route_get_is_the_agents_card() {
    let agent = Agent::start();
    let node = boot("a2a-agent-card", &agent);
    let token = node
        .mint(&json!({
            "name": "e2e-a2a-agent-card",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            "allowed_agents": [AGENT],
        }))
        .token;
    let authorization = format!("Bearer {token}");
    for path in [
        format!("/a2a/agents/{AGENT}"),
        format!("/a2a/agents/{AGENT}/"),
        format!("/a2a/agents/{AGENT}/.well-known/agent-card.json"),
    ] {
        let reply = send(node.data, "GET", &path, &[], &[]);
        let text = reply.text();
        assert!(
            reply.is_the_unverified_answer(),
            "{path}: the card route is keyed; an unverified caller is told only that: {} {text}",
            reply.status
        );

        let reply = send(
            node.data,
            "GET",
            &path,
            &[("Authorization", authorization.as_str())],
            &[],
        );
        let text = reply.text();
        assert!(
            !reply.is_the_unverified_answer(),
            "{path}: the key was verified: {text}"
        );
        assert!(
            !text.contains("no such method"),
            "{path}: answered as an HTTP+JSON row: {} {text}",
            reply.status
        );
        assert!(
            (400..500).contains(&reply.status),
            "{path}: no card is served for an agent never approved: {} {text}",
            reply.status
        );
    }
    assert_eq!(agent.hits(), 0, "a card request reached the agent");
}

#[test]
fn e2e_a2a_agent_route_post_is_the_agents_json_rpc_endpoint() {
    let agent = Agent::start();
    let node = boot("a2a-agent-rpc", &agent);
    // The documented caller: a key bound to the plane's audience, granted this agent.
    let token = node
        .mint(&json!({
            "name": "e2e-a2a-agent-route",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            "allowed_agents": [AGENT],
        }))
        .token;
    let call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": { "message": {
            "messageId": "caller-1",
            "role": "ROLE_USER",
            "parts": [{ "text": "post entry 42" }],
        }},
    })
    .to_string();
    for path in [
        format!("/a2a/agents/{AGENT}"),
        format!("/a2a/agents/{AGENT}/"),
    ] {
        let reply = post_json(node.data, &path, &token, call.as_bytes());
        let text = reply.text();
        assert!(
            !text.contains("no such method") && !text.contains("METHOD_NOT_FOUND"),
            "{path}: answered as an HTTP+JSON row: {} {text}",
            reply.status
        );
        // The agent was never approved, so the call is refused, and the refusal is JSON-RPC's own: the request
        // was read as a JSON-RPC request for this agent.
        let body = reply.json();
        assert_eq!(body["jsonrpc"].as_str(), Some("2.0"), "{path}: {text}");
        assert_eq!(body["id"].as_i64(), Some(1), "{path}: {text}");
        assert!(
            message(&body).contains(AGENT),
            "{path}: the refusal names the agent the path addresses: {text}"
        );
    }
    assert_eq!(agent.hits(), 0, "the unapproved agent was called");
}
