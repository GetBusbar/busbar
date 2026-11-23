// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A operator `connect` on the real binary (`docs/a2a.md`, Admin operations): connect reaches
//! the network, fetches the registered agent's card, records it and answers `200` with the card's
//! fingerprint and the state `pending` (it approves nothing); a card that cannot be fetched is still
//! a `200`, with the reason in `failure` and the state `error`. The fetch is the operator's own
//! egress to the one agent the route names: it runs with no caller key and bills nothing.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{Deployment, Node};

const AGENT: &str = "ledger";

/// The agent's card (A2A v1.0 AgentCard), served unsigned: the registration is `pin: unpinned`.
fn card() -> Value {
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
    })
}

/// A loopback agent: its card at the well-known path when `serves_card`, else `404` there. Every
/// request it reads is counted.
struct Agent {
    port: u16,
    requests: Arc<AtomicUsize>,
}

impl Agent {
    fn start(serves_card: bool) -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, _body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    seen.fetch_add(1, Ordering::SeqCst);
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    if serves_card && line.starts_with("GET ") && line.contains("/.well-known/") {
                        common::upstream::respond(&mut conn, 200, &card());
                    } else {
                        common::upstream::respond(&mut conn, 404, &json!({}));
                    }
                });
            }
        });
        Agent { port, requests }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// A node registering [`AGENT`] at `agent`, unpinned, at a loopback address.
fn boot(tag: &str, agent: &Agent) -> Node {
    Deployment::new(tag)
        .section(&format!(
            "agents:\n  format: 2\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      \
             url: \"http://127.0.0.1:{port}/a2a\"\n      allow_private: true\n      \
             pin: unpinned\n",
            port = agent.port,
        ))
        .boot()
}

fn connect(node: &Node) -> (u16, String) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        None,
    );
    (reply.status, reply.text())
}

#[test]
fn e2e_a2a_connect_reports_the_fetched_card_pending() {
    let agent = Agent::start(true);
    let node = boot("a2a-connect", &agent);
    let (status, body) = connect(&node);
    assert_eq!(status, 200, "connect answers its report: {body}");
    let report: Value = busbar_contract::json::parse_value(body.as_bytes())
        .unwrap_or_else(|_| panic!("the report is JSON: {body}"));
    assert_eq!(
        report["state"].as_str(),
        Some("pending"),
        "a connected card is pending until the operator approves it: {report}"
    );
    let fingerprint = report["fingerprint"].as_str().unwrap_or_default();
    assert!(
        !fingerprint.is_empty(),
        "connect reports the card's fingerprint: {report}"
    );
    assert!(
        agent.requests() >= 1,
        "connect fetched the card from the agent"
    );
}

#[test]
fn e2e_a2a_connect_reports_a_card_it_could_not_fetch_as_a_failure() {
    let agent = Agent::start(false);
    let node = boot("a2a-connect-failed", &agent);
    let (status, body) = connect(&node);
    assert_eq!(
        status, 502,
        "a card that could not be fetched is a plane failure: {body}"
    );
    let report: Value = busbar_contract::json::parse_value(body.as_bytes())
        .unwrap_or_else(|_| panic!("the failure is JSON: {body}"));
    assert_eq!(
        report["error"]["code"].as_str(),
        Some("agent_unreachable"),
        "an unfetched card is an unreachable agent: {report}"
    );
    assert_eq!(
        report["agent"].as_str(),
        Some(AGENT),
        "the failure names the agent: {report}"
    );
    assert!(
        report["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("404")),
        "the failure names the 404 the agent answered: {report}"
    );
    assert!(
        agent.requests() >= 1,
        "connect contacted the agent it names"
    );
}
