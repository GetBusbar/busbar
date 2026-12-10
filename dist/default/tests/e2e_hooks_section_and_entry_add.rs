// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The additive hook attach on the MCP and A2A planes, as docs/hooks.md ("The other two planes: MCP
//! tool calls and A2A submissions") publishes it: "The same `hooks:` definitions attach to a registered
//! MCP server and to a registered A2A agent, by the same bare-name lists, with the same additive
//! combine":
//!
//! ```yaml
//! tools:
//!   hooks: [pii-screen]     # RESERVED all-MCP attach: fires for EVERY server
//!   servers:
//!     filesystem:
//!       hooks: [fs-policy]  # this server only; ADDS to the section list
//! agents:
//!   hooks: [pii-screen]     # RESERVED all-agent attach
//!   agents:
//!     planner:
//!       hooks: [plan-policy]
//! ```
//!
//! Each hook here is a webrequest gate that has no opinion (it abstains), decided by one scripted far
//! end at its own path, so every decision it is asked for is counted. A call through the registration
//! carrying its own list asks the section's gate and its own; a call through the registration with no
//! list of its own asks the section's gate alone. Both calls are served.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(all(linked_section_tools, linked_section_agents))]

use crate::common;
use crate::e2e_support;
use e2e_support::xdialect::signed_card;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::json::{self, json, JsonContainerTrait as _, JsonValueTrait, Value};
use e2e_support::{
    abstain, bearer, post_json, send, Deployment, Node, Reply, Scripted, WEBREQUEST_HOOK_IMAGE,
};

/// The section-level hook (fires for every registration) and the one registration's own hook.
const SECTION_HOOK: &str = "pii-screen";
const OWN_HOOK: &str = "entry-policy";
/// The paths of the one scripted far end each hook's decisions are asked at.
const SECTION_PATH: &str = "/decide/section";
const OWN_PATH: &str = "/decide/own";

/// The `hooks:` definitions: two abstaining webrequest gates, each asked at its own path of `gate`.
/// A gate that cannot be asked refuses (`on_error: reject`), so an unasked gate never passes.
fn hook_definitions(gate: &Scripted) -> String {
    let one = |name: &str, path: &str| {
        format!(
            "  {name}:\n    module: webrequest\n    kind: gate\n    timeout_ms: 2000\n    \
             on_error: reject\n    expose_message: true\n    settings: {{ url: \"{}\" }}\n    \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test gate\" }}\n",
            gate.url(path)
        )
    };
    format!(
        "hooks:\n{}{}",
        one(SECTION_HOOK, SECTION_PATH),
        one(OWN_HOOK, OWN_PATH)
    )
}

/// How many decisions each hook was asked for: (section hook, own hook).
fn asked(gate: &Scripted) -> (usize, usize) {
    (gate.posts(SECTION_PATH), gate.posts(OWN_PATH))
}

// ---------------------------------------------------------------------------------------------
// MCP: `tools.hooks:` and `tools.servers.<server>.hooks:`.
// ---------------------------------------------------------------------------------------------

const PROTOCOL: &str = "2026-07-28";
/// The server carrying its own `hooks:`, and the one carrying none.
const HOOKED_SERVER: &str = "filesystem";
const PLAIN_SERVER: &str = "search";
const TOOL: &str = "ping";
const DESCRIPTION: &str = "Returns the label it was given.";

fn canonical(value: &Value) -> String {
    if let Some(map) = value.as_object() {
        let mut members: Vec<(&str, &Value)> = map.iter().collect();
        members.sort_by(|a, b| a.0.cmp(b.0));
        let body: Vec<String> = members
            .into_iter()
            .map(|(k, v)| format!("{}:{}", Value::from(k), canonical(v)))
            .collect();
        format!("{{{}}}", body.join(","))
    } else if let Some(items) = value.as_array() {
        let body: Vec<String> = items.iter().map(canonical).collect();
        format!("[{}]", body.join(","))
    } else {
        value.to_string()
    }
}

fn ping_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "label": { "type": "string" } },
        "additionalProperties": false,
    })
}

/// The approval digest of `ping` (as `e2e_mcp_tool_drift`, pinned there to the cross-language fixture).
fn ping_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [TOOL, DESCRIPTION, &canonical(&ping_schema())] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

/// A real MCP server on a loopback TLS socket serving `ping`, counting the `tools/call`s it answers.
struct McpServer {
    port: u16,
    calls: Arc<AtomicUsize>,
    pin: String,
    ca_pem: String,
}

impl McpServer {
    fn start() -> McpServer {
        use busbar_contract::crypto::testing::cert::PublicKeyData as _;

        let ca_key = busbar_contract::crypto::testing::cert::KeyPair::generate().expect("a CA key");
        let mut ca_params =
            busbar_contract::crypto::testing::cert::CertificateParams::new(Vec::new())
                .expect("CA parameters");
        ca_params.is_ca = busbar_contract::crypto::testing::cert::IsCa::Ca(
            busbar_contract::crypto::testing::cert::BasicConstraints::Unconstrained,
        );
        let ca = ca_params.self_signed(&ca_key).expect("the CA certificate");
        let issuer = busbar_contract::crypto::testing::cert::Issuer::new(ca_params, ca_key);
        let key =
            busbar_contract::crypto::testing::cert::KeyPair::generate().expect("an upstream key");
        let leaf =
            busbar_contract::crypto::testing::cert::CertificateParams::new(
                vec!["127.0.0.1".into()],
            )
            .expect("the upstream SAN")
            .signed_by(&key, &issuer)
            .expect("the upstream certificate");
        let pin = {
            let mut h = busbar_contract::crypto::Sha256::new();
            h.update(&key.subject_public_key_info());
            hex::encode(h.finish())
        };
        let tls = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der())
                    .expect("upstream key DER"),
            )
        })
        .expect("upstream TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the upstream");
        let port = listener.local_addr().expect("its address").port();
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let counted = Arc::clone(&counted);
                let tls = Arc::clone(&tls);
                std::thread::spawn(move || {
                    conn.set_read_timeout(Some(Duration::from_secs(20)))
                        .expect("a read timeout");
                    conn.set_write_timeout(Some(Duration::from_secs(20)))
                        .expect("a write timeout");
                    let session = rustls::ServerConnection::new(tls).expect("a TLS session");
                    serve_mcp(rustls::StreamOwned::new(session, conn), &counted);
                });
            }
        });
        McpServer {
            port,
            calls,
            pin,
            ca_pem: ca.pem(),
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/mcp", self.port)
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn read_tls_request(conn: &mut impl Read) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        conn.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    let len = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    })?;
    let mut body = vec![0; len];
    conn.read_exact(&mut body).ok()?;
    Some((head, body))
}

fn serve_mcp(
    mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    calls: &AtomicUsize,
) {
    let Some((head, body)) = read_tls_request(&mut conn) else {
        return;
    };
    let answer = if head.starts_with("POST ") {
        let req: Value = json::parse_value(&body).unwrap_or_default();
        let id = req.get("id").cloned().unwrap_or_default();
        match req.get("method").and_then(Value::as_str) {
            Some("tools/list") => json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [{
                "name": TOOL, "description": DESCRIPTION, "inputSchema": ping_schema(),
            }] } }),
            Some("tools/call") => {
                calls.fetch_add(1, Ordering::SeqCst);
                let label = json::pointer(&req, "/params/arguments/label")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                json!({ "jsonrpc": "2.0", "id": id, "result": {
                    "content": [{ "type": "text", "text": format!("ping: {label}") }],
                    "isError": false,
                } })
            }
            other => json!({ "jsonrpc": "2.0", "id": id, "error": {
                "code": -32601, "message": format!("unknown method {other:?}"),
            } }),
        }
    } else {
        json!({ "error": "only POST is served" })
    };
    common::upstream::respond(&mut conn, 200, &answer);
    let _ = conn.flush();
}

/// One `tools.servers` entry for `server` at `upstream`, `ping` approved, with `hooks` (a whole
/// `hooks:` line, or nothing).
fn mcp_server_entry(server: &str, upstream: &McpServer, hooks: &str) -> String {
    format!(
        "    {server}:\n      url: \"{url}\"\n      tls:\n        trust: {ca_pem}\n        \
         pin_spki: [\"{pin}\"]\n      core_upstream: true\n      allow_private: true\n      \
         verify_ttl: \"0s\"\n      pin:\n        mechanism: cert_spki\n      tools_allow:\n        \
         {TOOL}:\n          description: \"{DESCRIPTION}\"\n{hooks}",
        url = upstream.url(),
        pin = upstream.pin,
        ca_pem = json::to_string(&upstream.ca_pem).expect("a YAML-compatible PEM string"),
    )
}

/// `POST /tools/<server>/connect`, and the state it recorded is `approved`.
fn connect_tool_server(node: &Node, server: &str) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/tools/{server}/connect"),
        None,
    );
    assert_eq!(
        reply.status,
        200,
        "the operator's connect of `{server}` answers: {}\n{}",
        reply.text(),
        node.log()
    );
    let view = reply.json();
    assert_eq!(
        view["state"],
        "approved",
        "the connect of `{server}` did not land approved: {view}\n{}",
        node.log()
    );
}

/// One `tools/call` of `<server>_ping` at the MCP door.
fn call_tool(node: &Node, token: &str, server: &str) -> Reply {
    let authorization = bearer(token);
    let name = format!("{server}_{TOOL}");
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": { "label": server },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": PROTOCOL,
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        },
    })
    .to_string();
    send(
        node.data,
        "POST",
        "/mcp",
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("mcp-method", "tools/call"),
            ("mcp-protocol-version", PROTOCOL),
            ("Mcp-Name", name.as_str()),
        ],
        body.as_bytes(),
    )
}

/// docs/hooks.md: `tools.hooks:` fires for EVERY server, and a server's own `hooks:` ADDS to the
/// section list. A call through `filesystem` (own `hooks: [entry-policy]`) asks the section's gate and
/// its own; a call through `search` (no own list) asks the section's gate alone.
#[test]
fn mcp_section_hooks_fire_for_every_server_and_a_servers_own_hooks_add_to_them() {
    let gate = Scripted::start(200, &abstain());
    let hooked = McpServer::start();
    let plain = McpServer::start();
    let node = Deployment::new("hooks-additive-mcp")
        .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
        .section(&hook_definitions(&gate))
        .section(&format!(
            "tools:\n  format: 2\n  canonical_uri: \"http://127.0.0.1:{{data_port}}/mcp\"\n  \
             resource:\n    authorization_servers: [\"http://127.0.0.1:{{admin_port}}\"]\n  \
             hooks: [{SECTION_HOOK}]\n  servers:\n{}{}",
            mcp_server_entry(
                HOOKED_SERVER,
                &hooked,
                &format!("      hooks: [{OWN_HOOK}]\n")
            ),
            mcp_server_entry(PLAIN_SERVER, &plain, ""),
        ))
        .section(&format!(
            "trust:\n  tools:\n    {HOOKED_SERVER}:\n      items:\n        {TOOL}: \"{digest}\"\n    \
             {PLAIN_SERVER}:\n      items:\n        {TOOL}: \"{digest}\"\n",
            digest = ping_digest()
        ))
        .boot();
    connect_tool_server(&node, HOOKED_SERVER);
    connect_tool_server(&node, PLAIN_SERVER);
    let token = node
        .mint(&json!({
            "name": "hooks-additive-mcp",
            "allowed_tools": [
                HOOKED_SERVER, format!("{HOOKED_SERVER}_{TOOL}"),
                PLAIN_SERVER, format!("{PLAIN_SERVER}_{TOOL}"),
            ],
            "audience": format!("http://127.0.0.1:{}/mcp", node.data),
        }))
        .token;
    assert_eq!(asked(&gate), (0, 0), "no gate is asked before a call");

    // The server with its own list: the section's gate AND its own are asked.
    let reply = call_tool(&node, &token, HOOKED_SERVER);
    assert_eq!(
        reply.status,
        200,
        "the call through `{HOOKED_SERVER}` is served: {}\n{}",
        reply.text(),
        node.log()
    );
    assert!(
        reply.text().contains(&format!("ping: {HOOKED_SERVER}")),
        "the server's answer is relayed: {}",
        reply.text()
    );
    assert_eq!(hooked.calls(), 1, "the call reached `{HOOKED_SERVER}` once");
    assert_eq!(
        asked(&gate),
        (1, 1),
        "a call through `{HOOKED_SERVER}` asks the section hook `{SECTION_HOOK}` and, added to it, \
         the server's own `{OWN_HOOK}`, each once: (section, own)"
    );

    // The server with no list of its own: the section's gate alone.
    let reply = call_tool(&node, &token, PLAIN_SERVER);
    assert_eq!(
        reply.status,
        200,
        "the call through `{PLAIN_SERVER}` is served: {}\n{}",
        reply.text(),
        node.log()
    );
    assert!(
        reply.text().contains(&format!("ping: {PLAIN_SERVER}")),
        "the server's answer is relayed: {}",
        reply.text()
    );
    assert_eq!(plain.calls(), 1, "the call reached `{PLAIN_SERVER}` once");
    assert_eq!(
        asked(&gate),
        (2, 1),
        "a call through `{PLAIN_SERVER}` asks the section hook `{SECTION_HOOK}` (it fires for every \
         server) and not `{HOOKED_SERVER}`'s own `{OWN_HOOK}`: (section, own)"
    );
}

// ---------------------------------------------------------------------------------------------
// A2A: `agents.hooks:` and `agents.agents.<agent>.hooks:`.
// ---------------------------------------------------------------------------------------------

/// The agent carrying its own `hooks:`, and the one carrying none.
const HOOKED_AGENT: &str = "planner";
const PLAIN_AGENT: &str = "ledger";

/// An agent's card (A2A v1.0 AgentCard), signed by the registrations' out-of-band root.
fn card() -> Value {
    signed_card::sign_card(
        json!({
            "name": "e2e agent",
            "description": "answers every message",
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

/// A fronted agent: its card at the well-known path and a JSON-RPC answer naming `name` to every
/// POST, which it counts.
struct Agent {
    port: u16,
    calls: Arc<AtomicUsize>,
}

impl Agent {
    fn start(name: &'static str) -> Agent {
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
                        let id = json::parse_value(&body)
                            .map(|request: Value| request["id"].clone())
                            .unwrap_or_default();
                        let answer = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "message": {
                                "messageId": "agent-reply-1",
                                "role": "ROLE_AGENT",
                                "parts": [{ "text": format!("answered by {name}") }],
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

/// `connect` then `approve` the fingerprint it reported, as the operator does.
fn approve_agent(node: &Node, agent: &str) {
    let report = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{agent}/connect"),
        None,
    );
    assert_eq!(
        report.status,
        200,
        "connect of `{agent}` reports: {}",
        report.text()
    );
    let report = report.json();
    let fingerprint = report["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {report}"))
        .to_owned();
    let approved = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{agent}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    assert_eq!(
        approved.status,
        200,
        "the reported fingerprint of `{agent}` is approved: {}",
        approved.text()
    );
}

/// One JSON-RPC `SendMessage` to `agent` through the data listener.
fn call_agent(node: &Node, token: &str, agent: &str) -> Reply {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": { "message": {
            "messageId": "caller-1",
            "role": "ROLE_USER",
            "parts": [{ "text": "plan the day" }],
        }},
    });
    post_json(
        node.data,
        &format!("/a2a/agents/{agent}"),
        token,
        body.to_string().as_bytes(),
    )
}

/// docs/hooks.md: the same additive combine on A2A. `agents.hooks:` fires for every agent, and an
/// agent's own `hooks:` adds to it. A call to `planner` (own `hooks: [entry-policy]`) asks the section's
/// gate and its own; a call to `ledger` (no own list) asks the section's gate alone.
#[test]
fn a2a_section_hooks_fire_for_every_agent_and_an_agents_own_hooks_add_to_them() {
    let gate = Scripted::start(200, &abstain());
    let hooked = Agent::start(HOOKED_AGENT);
    let plain = Agent::start(PLAIN_AGENT);
    let agent_entry = |name: &str, agent: &Agent, hooks: &str| {
        format!(
            "    {name}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      allow_private: true\n      \
             pin: jws_issuer_key\n{hooks}",
            port = agent.port,
        )
    };
    let root = signed_card::root_of(&signed_card::key(1));
    let node = Deployment::new("hooks-additive-a2a")
        .staged_image("hook", WEBREQUEST_HOOK_IMAGE)
        .section(&hook_definitions(&gate))
        .section(&format!(
            "agents:\n  format: 2\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             hooks: [{SECTION_HOOK}]\n  agents:\n{}{}",
            agent_entry(
                HOOKED_AGENT,
                &hooked,
                &format!("      hooks: [{OWN_HOOK}]\n")
            ),
            agent_entry(PLAIN_AGENT, &plain, ""),
        ))
        .section(&format!(
            "trust:\n  agents:\n    {HOOKED_AGENT}:\n      \
             root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n    {PLAIN_AGENT}:\n      \
             root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n"
        ))
        .boot();
    approve_agent(&node, HOOKED_AGENT);
    approve_agent(&node, PLAIN_AGENT);
    let token = node
        .mint(&json!({
            "name": "hooks-additive-a2a",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            "allowed_agents": [HOOKED_AGENT, PLAIN_AGENT],
        }))
        .token;
    assert_eq!(asked(&gate), (0, 0), "no gate is asked before a call");

    // The agent with its own list: the section's gate AND its own are asked.
    let reply = call_agent(&node, &token, HOOKED_AGENT);
    assert_eq!(
        reply.status,
        200,
        "the call to `{HOOKED_AGENT}` is served: {}\n{}",
        reply.text(),
        node.log()
    );
    assert!(
        reply
            .text()
            .contains(&format!("answered by {HOOKED_AGENT}")),
        "the agent's answer is relayed: {}",
        reply.text()
    );
    assert_eq!(hooked.calls(), 1, "the call reached `{HOOKED_AGENT}` once");
    assert_eq!(
        asked(&gate),
        (1, 1),
        "a call to `{HOOKED_AGENT}` asks the section hook `{SECTION_HOOK}` and, added to it, the \
         agent's own `{OWN_HOOK}`, each once: (section, own)"
    );

    // The agent with no list of its own: the section's gate alone.
    let reply = call_agent(&node, &token, PLAIN_AGENT);
    assert_eq!(
        reply.status,
        200,
        "the call to `{PLAIN_AGENT}` is served: {}\n{}",
        reply.text(),
        node.log()
    );
    assert!(
        reply.text().contains(&format!("answered by {PLAIN_AGENT}")),
        "the agent's answer is relayed: {}",
        reply.text()
    );
    assert_eq!(plain.calls(), 1, "the call reached `{PLAIN_AGENT}` once");
    assert_eq!(
        asked(&gate),
        (2, 1),
        "a call to `{PLAIN_AGENT}` asks the section hook `{SECTION_HOOK}` (it fires for every agent) \
         and not `{HOOKED_AGENT}`'s own `{OWN_HOOK}`: (section, own)"
    );
}
