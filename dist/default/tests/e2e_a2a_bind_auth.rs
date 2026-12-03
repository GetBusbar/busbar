// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BIND-EQUIV-004 (A2A SPEC 5.1, MUST): "When an agent supports multiple protocols, all supported
//! protocols MUST ... Support the same authentication schemes declared in the AgentCard". The
//! observable consequence: a credential refused on one binding is refused on every other, and a
//! credential admitted on one is admitted on every other.
//!
//! One node serves the A2A plane on both bindings of its data listener: JSON-RPC
//! (`/a2a/agents/<agent>`) and gRPC (`/lf.a2a.v1.A2AService/<method>`). The same four callers ask
//! both: no credential, a key bound to no audience, a key bound to another resource, and a key
//! bound to the plane's audience (`<public_url>/a2a`). The first three are refused by core before
//! the plane runs, with core's one unverified answer (HTTP 401), and that answer is the same status
//! and body on both bindings. The fourth is admitted on both. (gRPC UNAUTHENTICATED or
//! PERMISSION_DENIED in trailers is only for refusals the plane renders after verification; either
//! still counts as a refusal here.)

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::e2e_support;

use busbar_plugin_sdk::json::json;
use e2e_support::{bearer, closed_port, grpc_call, post_json, send, Deployment, Node};

/// The registered agent's name.
const AGENT: &str = "bind-auth-agent";

/// One gRPC message of length zero: the compression flag, then a four-byte length.
const EMPTY_MESSAGE: [u8; 5] = [0, 0, 0, 0, 0];

fn boot() -> Node {
    Deployment::new("a2a-bind-auth")
        .section(&format!(
            "agents:\n  format: 2\n  agents:\n    {AGENT}:\n      \
             url: \"http://127.0.0.1:{}/a2a\"\n      pin: unpinned\n",
            closed_port()
        ))
        .boot()
}

/// What one binding answered a caller.
struct Seen {
    /// Whether the binding refused the caller.
    refused: bool,
    /// The HTTP status of the answer.
    status: u16,
    /// The answer's body bytes.
    body: Vec<u8>,
    /// The whole answer, for a failure's message.
    shown: String,
}

/// The JSON-RPC binding's answer to the caller (`token` None: no credential).
fn json_rpc(node: &Node, token: Option<&str>) -> Seen {
    let path = format!("/a2a/agents/{AGENT}");
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"bind-auth-1"}}"#;
    let reply = match token {
        Some(token) => post_json(node.data, &path, token, body),
        None => send(
            node.data,
            "POST",
            &path,
            &[("Content-Type", "application/json")],
            body,
        ),
    };
    Seen {
        refused: matches!(reply.status, 401 | 403),
        status: reply.status,
        shown: format!("JSON-RPC {} {}", reply.status, reply.text()),
        body: reply.body,
    }
}

/// The gRPC binding's answer to the caller (`token` None: no credential).
fn grpc(node: &Node, token: Option<&str>) -> Seen {
    let headers: Vec<(String, String)> = token
        .map(|token| vec![("authorization".to_owned(), bearer(token))])
        .unwrap_or_default();
    let answer = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(grpc_call(
            node.data,
            "/lf.a2a.v1.A2AService/GetTask",
            &headers,
            &[EMPTY_MESSAGE.to_vec()],
        ))
        .unwrap_or_else(|why| panic!("the gRPC call failed: {why}"));
    // Core refuses an unverified caller before the plane runs: plain HTTP 401, no grpc-status. A
    // refusal the plane renders after verification is HTTP 200 with UNAUTHENTICATED (16) or
    // PERMISSION_DENIED (7).
    let refused = matches!(answer.http_status, 401 | 403)
        || (answer.http_status == 200 && matches!(answer.grpc_status.as_deref(), Some("16" | "7")));
    Seen {
        refused,
        status: answer.http_status,
        shown: format!("gRPC {answer:?}"),
        body: answer.body,
    }
}

#[test]
fn e2e_a2a_bind_auth_same_callers_on_every_binding() {
    let node = boot();
    let audience = format!("http://127.0.0.1:{}/a2a", node.data);
    let elsewhere = format!("http://127.0.0.1:{}/a2a-staging", node.data);
    // Every key is granted every agent, so a refusal below can turn only on the credential.
    let mint = |name: &str, audience: Option<&str>| {
        let mut spec = json!({ "name": name, "allowed_agents": ["*"] });
        if let Some(audience) = audience {
            spec["audience"] = json!(audience);
        }
        node.mint(&spec).token
    };
    let bound = mint("e2e-bind-auth-bound", Some(audience.as_str()));
    let plain = mint("e2e-bind-auth-plain", None);
    let foreign = mint("e2e-bind-auth-foreign", Some(elsewhere.as_str()));

    for (what, token, refused) in [
        ("no credential", None, true),
        ("a key bound to no audience", Some(plain.as_str()), true),
        (
            "a key bound to another resource",
            Some(foreign.as_str()),
            true,
        ),
        (
            "a key bound to <public_url>/a2a",
            Some(bound.as_str()),
            false,
        ),
    ] {
        let json_rpc = json_rpc(&node, token);
        let grpc = grpc(&node, token);
        let seen = format!("{}\n{}", json_rpc.shown, grpc.shown);
        assert_eq!(
            json_rpc.refused, grpc.refused,
            "{what}: the bindings disagree on the same credential\n{seen}"
        );
        assert_eq!(
            json_rpc.refused, refused,
            "{what}: refused must be {refused} on every binding\n{seen}"
        );
        if refused {
            // Both are core's one unverified answer: the same status and the same body.
            assert_eq!(
                (json_rpc.status, &json_rpc.body),
                (grpc.status, &grpc.body),
                "{what}: the bindings refuse with different answers\n{seen}"
            );
        }
    }
}
