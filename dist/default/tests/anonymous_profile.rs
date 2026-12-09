// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The documented anonymous profile, through the real binary: `auth.chain: [anonymous]` with a
//! scoped `role_bindings.anonymous`. Auth is core's and plane-agnostic (owner directive
//! ANON-PLANES): the node boots with every default plane loaded, and a caller presenting no
//! credential is served, on EVERY plane, exactly what its binding names and refused what it does
//! not, through the same core path; never the admin API. A plane that keeps state per caller (MCP
//! sessions, A2A tasks) keys the anonymous caller's state by the server-issued handle: a session is
//! reached only by presenting its id, and a foreign or guessed id is not found. A binding may grant
//! the scope kinds the loaded plane images state (`allowed_agents`, `allowed_tools`) before
//! any plane mounts, and a kind no loaded plane states stays refused.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{
    bearer, chat_answer, realtime_entries, send, streams_section, Reply, Scripted,
    ADMISSION_STATUSES,
};

/// The operator's token, and its SHA-256 as the admin-tokens plugin's settings state it (the
/// pair `mcp_open_front_door.rs` boots with).
const ADMIN_TOKEN: &str = "front-door-test-admin-token";
const ADMIN_TOKEN_SHA256: &str = "d321b271cf1b9bdf54eb40c5011b7168a5e8ccb42cb18a60bbc0697fed3e6d84";

/// What the anonymous caller is granted: the pool `e2e`, one agent and one MCP server (`probe`;
/// the node also registers `other`, not granted). The two plane kinds are stated by the a2a and
/// mcp images' routes (`agent`, `mcp_server`).
const BINDING: &str =
    "{ allowed_pools: [e2e], allowed_agents: [conformance-agent], allowed_tools: [probe, probe_ping], allowed_decisions: [e2e], allowed_streams: [\"*\"] }";

/// The MCP session revision the tests open, and the tool both registrations serve.
const REVISION: &str = "2025-06-18";
const TOOL: &str = "ping";
const TOOL_DESCRIPTION: &str = "Returns the label it was given.";

struct Node {
    child: std::process::Child,
    dir: PathBuf,
    data: u16,
    admin: u16,
    log: PathBuf,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("--- the node's log:\n{}", self.log());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

fn fixture_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-anonymous-profile-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

// ── the MCP upstream: a real tool server on a loopback TLS socket (qa_mcp_integrity's shape) ──

fn ping_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "label": { "type": "string" } },
        "additionalProperties": false,
    })
}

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

/// The approval digest of a tool (`trust.tools.<server>.items.<tool>`), pinned by
/// qa_mcp_integrity's cross-language fixture.
fn tool_digest(name: &str, description: &str, schema: &Value) -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [name, description, &canonical(schema)] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

struct Upstream {
    port: u16,
    calls: Arc<Mutex<Vec<String>>>,
    pin: String,
    ca_pem: String,
}

impl Upstream {
    fn start() -> Upstream {
        use busbar_contract::crypto::testing::rcgen;
        use rcgen::PublicKeyData as _;
        let ca_key = rcgen::KeyPair::generate().expect("a CA key");
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("CA parameters");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("the CA certificate");
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let key = rcgen::KeyPair::generate().expect("an upstream key");
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
            .expect("the upstream SAN")
            .signed_by(&key, &issuer)
            .expect("the upstream certificate");
        // `tls.pin_spki`: the SHA-256 of the leaf's SubjectPublicKeyInfo, in hex (the MCP plane's
        // written form, as e2e_mcp_grant).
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
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (tls, seen) = (Arc::clone(&tls), Arc::clone(&seen));
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
                    let session = rustls::ServerConnection::new(tls).expect("a TLS session");
                    serve_tool(rustls::StreamOwned::new(session, conn), &seen);
                });
            }
        });
        Upstream {
            port,
            calls,
            pin,
            ca_pem: ca.pem(),
        }
    }

    /// The labels of the `tools/call`s that reached the upstream.
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("the calls").clone()
    }
}

fn serve_tool(
    mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    calls: &Mutex<Vec<String>>,
) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if conn.read_exact(&mut byte).is_err() {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let len = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    if conn.read_exact(&mut body).is_err() {
        return;
    }
    let req: Value = busbar_contract::json::parse_value(&body).unwrap_or_default();
    let id = req.get("id").cloned().unwrap_or_default();
    let answer = match req.get("method").and_then(Value::as_str) {
        Some("tools/list") => json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [{
            "name": TOOL, "description": TOOL_DESCRIPTION, "inputSchema": ping_schema(),
        }] } }),
        Some("tools/call") => {
            let label = busbar_contract::json::pointer(&req, "/params/arguments/label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            calls.lock().expect("the calls").push(label.clone());
            json!({ "jsonrpc": "2.0", "id": id, "result": {
                "content": [{ "type": "text", "text": format!("ping: {label}") }],
                "isError": false,
            } })
        }
        other => json!({ "jsonrpc": "2.0", "id": id, "error": {
            "code": -32601, "message": format!("unknown method {other:?}"),
        } }),
    };
    let raw = answer.to_string();
    let _ = write!(
        conn,
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{raw}",
        raw.len()
    );
    let _ = conn.flush();
}

/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the root key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The fronted A2A agent the conformance registration points at: its card, signed by an operator
/// root (A2A v1.0 AgentCardSignature: a detached `EdDSA` JWS over the card's canonical JSON
/// without `signatures`, as `e2e_trust_after_reload.rs` signs it), at the well-known path, and a
/// JSON-RPC answer to every POST. An unpinned agent is never sighted, so it could not be approved.
/// Serves for the life of the test process; returns its port and the root the card is pinned to.
fn a2a_agent() -> (u16, String) {
    let signer = SigningKey::from_seed(&[1; 32]).expect("an Ed25519 seed");
    let root = STANDARD.encode([&SPKI_HEAD[..], &signer.verifying_key().to_bytes()[..]].concat());
    let mut card = json!({
        "name": "conformance agent",
        "description": "answers the conformance run",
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
    let payload = card.to_string();
    let protected =
        URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "conformance-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let card = card.clone();
            std::thread::spawn(move || {
                let mut conn = conn;
                let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                let line = head.lines().next().unwrap_or_default().to_owned();
                if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
                    common::upstream::respond(&mut conn, 200, &card);
                } else if line.starts_with("POST ") {
                    let id = busbar_contract::json::parse_value(&body)
                        .map(|request| request["id"].clone())
                        .unwrap_or_default();
                    let answer = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "message": {
                            "messageId": "agent-reply-1",
                            "role": "ROLE_AGENT",
                            "parts": [{ "text": "ok" }],
                        }},
                    });
                    common::upstream::respond(&mut conn, 200, &answer);
                } else {
                    common::upstream::respond(&mut conn, 404, &json!({}));
                }
            });
        }
    });
    (port, root)
}

/// The MCP plane's sections: the `mcp:` block with no issuer (the plane carries no auth policy)
/// and two registrations of the one upstream, `probe` (granted) and `other` (not granted).
fn mcp_sections(data: u16, upstream: &Upstream) -> String {
    let digest = tool_digest(TOOL, TOOL_DESCRIPTION, &ping_schema());
    let ca =
        busbar_contract::json::to_string(&upstream.ca_pem).expect("a YAML-compatible PEM string");
    let registration = |name: &str| {
        format!(
            r#"    {name}:
      url: "https://127.0.0.1:{port}/mcp"
      tls:
        pin_spki: ["{pin}"]
        trust: {ca}
      core_upstream: true
      allow_private: true
      pin: {{ mechanism: cert_spki }}
      verify_ttl: "0s"
      tools_allow:
        {TOOL}:
          description: "{TOOL_DESCRIPTION}"
"#,
            port = upstream.port,
            pin = upstream.pin,
        )
    };
    let approval =
        |name: &str| format!("    {name}:\n      items:\n        {TOOL}: \"{digest}\"\n");
    let (agent_port, root) = a2a_agent();
    let agents = format!(
        "agents:\n  format: 2\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  agents:\n    conformance-agent:\n      url: \"http://127.0.0.1:{agent_port}/a2a\"\n      allow_private: true\n      pin: jws_issuer_key\n"
    );
    let agent_root = format!(
        "    conformance-agent:\n      root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n"
    );
    format!(
        "tools:\n  format: 2\n  canonical_uri: \"http://127.0.0.1:{data}/mcp\"\n  servers:\n{}{}trust:\n  tools:\n{}{}  agents:\n{}{}",
        registration("probe"),
        registration("other"),
        approval("probe"),
        approval("other"),
        agent_root,
        agents
    )
}

/// The anonymous deployment: one OpenAI provider at `upstream`, the model `test-model`, the pools
/// `e2e` (granted) and `other` (not granted), the streaming plane, `extra` sections, and `binding`
/// as the anonymous caller's grant.
fn write_config(
    dir: &Path,
    data: u16,
    admin: u16,
    upstream: &Scripted,
    binding: &str,
    extra: &str,
    public_url: bool,
) -> PathBuf {
    let public = if public_url {
        format!("public_url: \"http://127.0.0.1:{data}\"\n")
    } else {
        String::new()
    };
    // The streaming plane's own provider `rt` beside the llm plane's `mock`: its member is on a provider
    // speaking its own word. An anonymous caller's mint is refused before it dials it (PM
    // plane-pin-streaming-anon-mint (a)), granted or not.
    let (realtime_entry, realtime_keyed) = realtime_entries(&upstream.url(""));
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            "mock:\n  protocol: openai\n  base_url: \"{base}\"\n  error_map: {{}}\ndecider:\n  protocol: jev\n  base_url: \"{base}\"\n{realtime_entry}",
            base = upstream.url("")
        ),
    )
    .expect("write providers.yaml");
    let path = dir.join("config.yaml");
    std::fs::write(
        &path,
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{module: memory}}
{public}identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
auth:
  signing_key: {{ env: ANONYMOUS_SIGNING_KEY }}
  chain: [anonymous]
  admin_auth: [admin-tokens]
  role_bindings:
    anonymous:
      "*": {binding}
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
    allow_private: true
  decider:
    api_key: none
    allow_private: true
{realtime_keyed}pools:
  models:
    test-model:
      provider: mock
  e2e:
    members:
      - {{ model: test-model }}
  other:
    members:
      - {{ model: test-model }}
  # The upstream is plaintext loopback: only the llm plane's own audited acceptance admits that dial.
  insecure_transport: {{ accept: plaintext, reason: "loopback test upstream" }}
decisions:
  models:
    e2e: {{ provider: decider }}
    other: {{ provider: decider }}
  insecure_transport: {{ accept: plaintext, reason: "loopback test upstream" }}
{streams}{extra}"#,
            // `voice-model`: `test-model` is the llm block's (on `mock`), and one model name is one lane.
            streams = streams_section(
                &["voice-model"],
                "  insecure_transport: { accept: plaintext, reason: \"loopback test upstream\" }\n",
            ),
        ),
    )
    .expect("write config.yaml");
    path
}

fn busbar(config: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .args(args)
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        .env("MOCK_KEY", "k")
        // A fixed loopback-test ed25519 secret, 64 hex characters (32 bytes): `auth.signing_key` must
        // resolve to a 32-byte key (raw or hex), or the node refuses to boot.
        .env(
            "ANONYMOUS_SIGNING_KEY",
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
        )
        .env("RUST_LOG", "info");
    command
}

/// Boots the anonymous profile with every plane, the MCP plane's two registrations approved.
fn boot(tag: &str, upstream: &Scripted, tools: &Upstream, public_url: bool) -> Node {
    boot_with(tag, upstream, tools, public_url, BINDING)
}

/// [`boot`] with `binding` as the anonymous caller's grant.
fn boot_with(
    tag: &str,
    upstream: &Scripted,
    tools: &Upstream,
    public_url: bool,
    binding: &str,
) -> Node {
    let dir = fixture_dir(tag);
    let data = common::boot::free_port();
    let admin = common::boot::free_port();
    let config = write_config(
        &dir,
        data,
        admin,
        upstream,
        binding,
        &mcp_sections(data, tools),
        public_url,
    );
    let log = dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let child = busbar(&config, &[])
        .stdin(Stdio::null())
        .stdout(out.try_clone().expect("the node's log, twice"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar");
    let mut node = Node {
        child,
        dir,
        data,
        admin,
        log,
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.child.try_wait().expect("try_wait") {
            panic!(
                "the anonymous profile did not boot ({status:?}):\n{}",
                node.log()
            );
        }
        if common::boot::log_shows_data_and_admin_listening(&node.log())
            && common::boot::healthz_answers(node.data)
        {
            break;
        }
        assert!(Instant::now() < deadline, "busbar never served");
        std::thread::sleep(Duration::from_millis(50));
    }
    let operator = bearer(ADMIN_TOKEN);
    for server in ["probe", "other"] {
        let connect = send(
            node.admin,
            "POST",
            &format!("/api/v1/admin/tools/{server}/connect"),
            &[("Authorization", operator.as_str())],
            &[],
        );
        assert!(
            connect.text().contains("approved"),
            "the operator approves `{server}`: {} {}",
            connect.status,
            connect.text()
        );
    }
    // The fronted agent serves only once the operator approves the fingerprint connect reports.
    let connect = send(
        node.admin,
        "POST",
        "/api/v1/admin/agents/conformance-agent/connect",
        &[("Authorization", operator.as_str())],
        &[],
    );
    assert_eq!(
        connect.status,
        200,
        "the operator connects the conformance agent: {}",
        connect.text()
    );
    let fingerprint = connect.json()["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {}", connect.text()))
        .to_owned();
    let approve = send(
        node.admin,
        "POST",
        "/api/v1/admin/agents/conformance-agent/approve",
        &[
            ("Authorization", operator.as_str()),
            ("Content-Type", "application/json"),
        ],
        json!({ "fingerprint": fingerprint }).to_string().as_bytes(),
    );
    assert_eq!(
        approve.status,
        200,
        "the operator approves the conformance agent: {}",
        approve.text()
    );
    node
}

/// An anonymous realtime client-secret mint is refused: at admission (outside the grant), or by
/// the host's ticket mint, which issues tickets only to a key (`mint_failed`, never a secret).
fn secret_refused(reply: &Reply) -> bool {
    refused(reply)
        || (!(200..300).contains(&reply.status)
            && reply.text().contains("mint_failed")
            && !reply.text().contains("\"ek_"))
}

fn refused(reply: &Reply) -> bool {
    // A plane can answer an admitted request at an admission status too (for example,
    // A2A's TASK_NOT_FOUND and METHOD_NOT_FOUND are 404). Both JSON-RPC planes render
    // core refusals as -32000; their other numeric errors are the plane's own answers.
    ADMISSION_STATUSES.contains(&reply.status)
        && !busbar_contract::json::parse_value(&reply.body).is_ok_and(|answer| {
            answer["jsonrpc"].as_str() == Some("2.0")
                && answer["error"]["code"]
                    .as_i64()
                    .is_some_and(|code| code != -32000)
        })
}

fn post(port: u16, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    let mut all = vec![("Content-Type", "application/json")];
    all.extend_from_slice(headers);
    send(port, "POST", path, &all, body.as_bytes())
}

// ── MCP: one session, through the endpoint, as an anonymous caller ──

const ACCEPT: (&str, &str) = ("Accept", "application/json, text/event-stream");

/// `initialize` at the session revision: the session id the node issued.
fn mcp_open(port: u16) -> String {
    let reply = post(
        port,
        "/mcp",
        &[ACCEPT],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": REVISION, "capabilities": {},
            "clientInfo": { "name": "anonymous-profile", "version": "1" },
        } })
        .to_string(),
    );
    assert_eq!(
        reply.status,
        200,
        "an anonymous `initialize` is served: {}",
        reply.text()
    );
    let id = reply
        .header("mcp-session-id")
        .unwrap_or_else(|| panic!("the session id is issued: {:?}", reply.headers))
        .to_owned();
    assert!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "a session id is 16 random bytes as hex: {id}"
    );
    id
}

/// One message of session `id`.
fn mcp(port: u16, id: &str, method: &str, params: Value) -> Reply {
    post(
        port,
        "/mcp",
        &[
            ACCEPT,
            ("Mcp-Session-Id", id),
            ("MCP-Protocol-Version", REVISION),
        ],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params }).to_string(),
    )
}

fn call(port: u16, id: &str, tool: &str, label: &str) -> Reply {
    mcp(
        port,
        id,
        "tools/call",
        json!({ "name": tool, "arguments": { "label": label } }),
    )
}

/// EVERY plane linked in the default distribution, one config shape (`chain: [anonymous]` and the
/// one binding): each serves the anonymous caller within its grant and refuses it outside, through
/// the same core path. The admin API is never served to it.
#[test]
fn anonymous_profile_every_plane_serves_within_the_binding_and_refuses_outside_it() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let tools = Upstream::start();
    let node = boot("planes", &upstream, &tools, true);
    let chat = |pool: &str| {
        json!({ "model": pool, "messages": [{ "role": "user", "content": "hi" }] }).to_string()
    };
    let decide = |pool: &str| json!({ "model": pool, "state": { "amount": 7 } }).to_string();
    let a2a = json!({ "jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {
        "message": { "role": "user", "parts": [{ "kind": "text", "text": "hi" }], "messageId": "m1" },
    } })
    .to_string();
    // (plane, path, within the grant, outside it): the same request, granted and not.
    let planes: [(&str, String, String, String, String); 3] = [
        (
            "llm",
            "/v1/chat/completions".into(),
            chat("e2e"),
            "/v1/chat/completions".into(),
            chat("other"),
        ),
        (
            "decisions",
            "/v1/systemone".into(),
            decide("e2e"),
            "/v1/systemone".into(),
            decide("other"),
        ),
        (
            "a2a",
            "/a2a/agents/conformance-agent".into(),
            a2a.clone(),
            "/a2a/agents/not-granted-agent".into(),
            a2a,
        ),
    ];
    let mut failures = Vec::new();
    for (plane, within_path, within, outside_path, outside) in &planes {
        let served = post(node.data, within_path, &[], within);
        if refused(&served) {
            failures.push(format!(
                "{plane}: within the grant refused: {} {}",
                served.status,
                served.text()
            ));
        }
        let other = post(node.data, outside_path, &[], outside);
        if !refused(&other) {
            failures.push(format!(
                "{plane}: outside the grant served: {} {}",
                other.status,
                other.text()
            ));
        }
    }
    // Streaming: a realtime client secret is a ticket held by a key, and a caller with no
    // credential has none, so the mint is refused whatever the binding grants (by design, PM
    // D-ENGINE-OWNER-Q 4a). The mint names the node's own streams member: the mint selects the
    // session's model from its body (D9105), and a name the plane does not serve is no mint at all.
    let body = json!({ "session": { "type": "realtime", "model": "voice-model" } }).to_string();
    let minted = post(node.data, "/v1/realtime/client_secrets", &[], &body);
    if !secret_refused(&minted) {
        failures.push(format!(
            "streaming: an anonymous realtime client secret is not refused: {} {}",
            minted.status,
            minted.text()
        ));
    }
    // Refused before anything dials the provider (PM plane-pin-streaming-anon-mint (a)): no
    // outbound mint, no provider-side session, no cost.
    let dials = upstream.posts("/v1/realtime/client_secrets");
    if dials != 0 {
        failures.push(format!(
            "streaming: an anonymous mint dialled the provider {dials} time(s), want none"
        ));
    }
    // MCP: the session revision, within the grant (`probe`) and outside it (`other`).
    let session = mcp_open(node.data);
    let listed = mcp(node.data, &session, "tools/list", json!({}));
    if listed.status != 200 || !listed.text().contains("probe") || listed.text().contains("other_")
    {
        failures.push(format!(
            "mcp: tools/list lists only the granted server: {} {}",
            listed.status,
            listed.text()
        ));
    }
    let served = call(node.data, &session, "probe_ping", "anonymous");
    if served.status != 200 || !served.text().contains("ping: anonymous") {
        failures.push(format!(
            "mcp: a granted tools/call is served: {} {}",
            served.status,
            served.text()
        ));
    }
    let other = call(node.data, &session, "other_ping", "outside");
    if other.text().contains("ping: outside") {
        failures.push(format!(
            "mcp: a tools/call outside the grant is refused: {} {}",
            other.status,
            other.text()
        ));
    }
    if tools.calls() != ["anonymous"] {
        failures.push(format!(
            "mcp: only the granted call reached the upstream: {:?}",
            tools.calls()
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // The admin API never admits a caller that presents no credential, on either listener.
    for port in [node.admin, node.data] {
        let admin = send(port, "GET", "/api/v1/admin/keys", &[], &[]);
        assert!(
            refused(&admin),
            "the admin API refuses an anonymous caller on port {port}: {} {}",
            admin.status,
            admin.text()
        );
    }
    let foreign = bearer("not-the-operator-token");
    let admin = send(
        node.admin,
        "GET",
        "/api/v1/admin/keys",
        &[("Authorization", foreign.as_str())],
        &[],
    );
    assert!(
        refused(&admin),
        "the admin API refuses a credential it did not issue: {} {}",
        admin.status,
        admin.text()
    );
    let operator = bearer(ADMIN_TOKEN);
    let admin = send(
        node.admin,
        "GET",
        "/api/v1/admin/keys",
        &[("Authorization", operator.as_str())],
        &[],
    );
    assert_eq!(
        admin.status,
        200,
        "the operator reads keys: {}",
        admin.text()
    );
}

/// The same anonymous deployment with a binding that grants no kind the matrix requests: the pool
/// `other` only and the tool server `other` (no pool `e2e`, no agent, no `probe` tool server). The
/// tools plane mounts only when some binding grants a tool server, and its trust approval of
/// `other` is refused (BUSBAR-9007) on a node where it does not.
const UNGRANTED: &str = "{ allowed_pools: [other], allowed_tools: [other] }";

/// ANON-MATRIX: one request per linked plane (llm, mcp, a2a, decisions, streaming) from a caller
/// that presents no credential, on the node whose `role_bindings.anonymous` grants it and on the
/// node whose binding grants nothing the request names. Every plane answers the granted caller
/// exactly 200 (served by its own plane, not merely "not refused": a 5xx is a failure), except
/// the streaming plane's client-secret mint, which no caller without a key is ever granted, and the
/// ungranted caller exactly 403 (refusal row 10, one core path), and nothing the ungranted caller
/// sent reaches an upstream. Every plane is judged before the test fails, so one run names every
/// plane that departs.
#[test]
fn anonymous_matrix_every_plane_serves_the_granted_caller_and_refuses_the_ungranted_one() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let tools = Upstream::start();
    let granted = boot_with("matrix-granted", &upstream, &tools, true, BINDING);
    let ungranted = boot_with("matrix-ungranted", &upstream, &tools, true, UNGRANTED);
    let a2a = json!({ "jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {
        "message": { "role": "user", "parts": [{ "kind": "text", "text": "hi" }], "messageId": "m1" },
    } })
    .to_string();
    let planes: [(&str, &str, String); 4] = [
        (
            "llm",
            "/v1/chat/completions",
            json!({ "model": "e2e", "messages": [{ "role": "user", "content": "hi" }] })
                .to_string(),
        ),
        (
            "decisions",
            "/v1/systemone",
            json!({ "model": "e2e", "state": { "amount": 7 } }).to_string(),
        ),
        (
            "streaming",
            "/v1/realtime/client_secrets",
            // The node's own streams member: the mint selects the session's model from its body.
            json!({ "session": { "type": "realtime", "model": "voice-model" } }).to_string(),
        ),
        ("a2a", "/a2a/agents/conformance-agent", a2a),
    ];
    let mut failures = Vec::new();
    for (plane, path, body) in &planes {
        let served = post(granted.data, path, &[], body);
        if *plane == "streaming" {
            // A realtime client secret is a ticket held by a key: even granted, a caller with
            // no credential is refused it (by design, PM D-ENGINE-OWNER-Q 4a).
            if !secret_refused(&served) {
                failures.push(format!(
                    "streaming: the granted anonymous caller is minted a client secret: {} {}",
                    served.status,
                    served.text()
                ));
            }
        } else if served.status != 200 {
            failures.push(format!(
                "{plane}: the granted anonymous caller is answered {} (want 200): {}",
                served.status,
                served.text()
            ));
        }
        let denied = post(ungranted.data, path, &[], body);
        if denied.status != 403 {
            failures.push(format!(
                "{plane}: the ungranted anonymous caller is answered {} (want 403): {}",
                denied.status,
                denied.text()
            ));
        }
    }
    // Neither anonymous caller, granted or not, made the provider mint anything (PM
    // plane-pin-streaming-anon-mint (a)): the refusal comes before any dial.
    let dials = upstream.posts("/v1/realtime/client_secrets");
    if dials != 0 {
        failures.push(format!(
            "streaming: an anonymous mint dialled the provider {dials} time(s), want none"
        ));
    }
    // MCP: a session opens for either caller; the tool call is served under the grant and refused
    // without it, and only the served one reaches the upstream.
    let session = mcp_open(granted.data);
    let served = call(granted.data, &session, "probe_ping", "granted");
    if served.status != 200 || !served.text().contains("ping: granted") {
        failures.push(format!(
            "mcp: the granted anonymous caller's tools/call is answered {} (want 200 and its result): {}",
            served.status,
            served.text()
        ));
    }
    let session = mcp_open(ungranted.data);
    let denied = call(ungranted.data, &session, "probe_ping", "ungranted");
    if denied.text().contains("ping: ungranted") {
        failures.push(format!(
            "mcp: the ungranted anonymous caller's tools/call was served: {} {}",
            denied.status,
            denied.text()
        ));
    }
    if tools.calls() != ["granted"] {
        failures.push(format!(
            "mcp: only the granted call reached the upstream: {:?}",
            tools.calls()
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Two anonymous MCP sessions are two capabilities: each is served under its own id, a guessed or
/// foreign id is 404, and ending one leaves the other serving while the ended one is 404.
#[test]
fn anonymous_profile_mcp_sessions_are_reached_only_by_their_own_id() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let tools = Upstream::start();
    let node = boot("sessions", &upstream, &tools, true);
    let first = mcp_open(node.data);
    let second = mcp_open(node.data);
    assert_ne!(first, second, "every session has its own id");
    for id in [&first, &second] {
        let listed = mcp(node.data, id, "tools/list", json!({}));
        assert_eq!(listed.status, 200, "session {id} serves: {}", listed.text());
    }
    let guessed = "0b7e2f4c6a8d4e1f9a3c5b7d9e1f2a4c";
    let foreign = mcp(node.data, guessed, "tools/list", json!({}));
    assert_eq!(
        foreign.status,
        404,
        "a guessed session id is not found: {}",
        foreign.text()
    );
    let ended = send(
        node.data,
        "DELETE",
        "/mcp",
        &[
            ("Mcp-Session-Id", first.as_str()),
            ("MCP-Protocol-Version", REVISION),
        ],
        &[],
    );
    assert!(
        (200..300).contains(&ended.status),
        "the first session ends: {} {}",
        ended.status,
        ended.text()
    );
    let gone = mcp(node.data, &first, "tools/list", json!({}));
    assert_eq!(
        gone.status,
        404,
        "an ended session is not found: {}",
        gone.text()
    );
    let kept = call(node.data, &second, "probe_ping", "second");
    assert!(
        kept.status == 200 && kept.text().contains("ping: second"),
        "the other session still serves: {} {}",
        kept.status,
        kept.text()
    );
}

/// An anonymous A2A task is reached only by its id: a task id no anonymous caller holds (guessed,
/// or another's) answers TASK_NOT_FOUND on the JSON-RPC binding, through admission like any other.
#[test]
fn anonymous_profile_a2a_foreign_task_id_is_not_found() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let tools = Upstream::start();
    let node = boot("a2a", &upstream, &tools, true);
    let reply = post(
        node.data,
        "/a2a/agents/conformance-agent",
        &[],
        &json!({ "jsonrpc": "2.0", "id": 7, "method": "tasks/get",
                 "params": { "id": "a2a-guessed-0123456789abcdef" } })
        .to_string(),
    );
    assert!(
        !refused(&reply) && reply.text().contains("-32001"),
        "a foreign task id is TASK_NOT_FOUND to an anonymous caller: {} {}",
        reply.status,
        reply.text()
    );
}

/// BOUNDARY-AUDIT F-3: no-auth needs no `public_url`. With `chain: [anonymous]` no 401 is ever
/// answered, so the challenge a plane's route declares (MCP's RFC 9728 `resource_metadata`, which
/// names the public URL) is never written and does not decide the mount: the MCP session route is
/// served without `public_url`, as the LLM plane's routes are, within the same grant.
#[test]
fn anonymous_profile_without_a_public_url_serves_mcp_sessions_and_the_llm_plane() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let tools = Upstream::start();
    let node = boot("no-public-url", &upstream, &tools, false);
    let chat = json!({ "model": "e2e", "messages": [{ "role": "user", "content": "hi" }] });
    let served = post(node.data, "/v1/chat/completions", &[], &chat.to_string());
    assert!(
        !refused(&served),
        "the llm plane serves without public_url: {} {}",
        served.status,
        served.text()
    );
    let session = mcp_open(node.data);
    let called = call(node.data, &session, "probe_ping", "no-public-url");
    assert!(
        called.status == 200 && called.text().contains("ping: no-public-url"),
        "the MCP session serves without public_url: {} {}",
        called.status,
        called.text()
    );
}

#[test]
fn anonymous_profile_binding_of_a_kind_no_loaded_plane_states_is_refused() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let validate = |tag: &str, binding: &str| {
        let dir = fixture_dir(tag);
        let config = write_config(
            &dir,
            common::boot::free_port(),
            common::boot::free_port(),
            &upstream,
            binding,
            "",
            true,
        );
        let out = busbar(&config, &["--validate"])
            .output()
            .expect("run busbar --validate");
        let _ = std::fs::remove_dir_all(&dir);
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };

    // The kinds the loaded a2a and mcp images state are grantable before any plane mounts (the
    // boot test above serves this binding). `--validate` judges role bindings before it judges
    // secret references, so no binding refusal is what it says of them here.
    let (_, text) = validate("declared", BINDING);
    assert!(
        !text.contains("BUSBAR-3114"),
        "a binding of kinds the loaded planes state is not refused:\n{text}"
    );

    // `allowed_tool` is no loaded plane's grant (the tool plane's is `allowed_tools`, its root
    // term): refused, naming it.
    let (code, text) = validate(
        "undeclared",
        "{ allowed_pools: [e2e], allowed_tool: [search] }",
    );
    assert_ne!(
        code,
        Some(0),
        "a kind no loaded plane states is refused:\n{text}"
    );
    assert!(
        text.contains("allowed_tool") && text.contains("BUSBAR-3114"),
        "the refusal names the field and its code:\n{text}"
    );
}

/// XC-F11 (BUSBAR-8014, docs/errors/1.6/BUSBAR-8014.md): the explicit open relay
/// (`auth: { chain: [anonymous] }`) is said at boot at ERROR and unconditionally on stderr, "so the
/// state cannot be masked by log configuration". The anonymous profile boots and its log carries
/// the `[error]` stderr line naming the OPEN RELAY and the explicit anonymous chain, beside the
/// BUSBAR-8014 diagnostic.
#[test]
fn anonymous_profile_boot_says_the_open_relay_at_error_on_stderr() {
    let upstream = Scripted::start(200, &chat_answer(1, 1));
    let tools = Upstream::start();
    let node = boot("open-relay-banner", &upstream, &tools, true);
    let log = node.log();
    let line = log
        .lines()
        .find(|line| line.starts_with("[error]") && line.contains("OPEN RELAY"))
        .unwrap_or_else(|| panic!("no `[error]` OPEN RELAY line on stderr at boot:\n{log}"));
    assert!(
        line.contains("chain: [anonymous]"),
        "the banner names the explicit anonymous chain: {line}"
    );
    assert!(
        log.lines()
            .any(|line| line.contains("BUSBAR-8014") && line.contains("OPEN RELAY")),
        "the BUSBAR-8014 diagnostic names the open relay:\n{log}"
    );
}
