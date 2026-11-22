// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An engine-minted token is good on the plane it was minted for and on no other, and a 1.5.5 `mcp:`
//! deployment keeps that audience across the upgrade. The fixture is the 1.5.5 flat `mcp:` block (the
//! audience `canonical_uri`, the issuer, and one tool server beside them, no `config_version`). The first
//! boot migrates it and writes the document back; the node is then RESTARTED on the written document, the
//! restart a migrate-once-and-refuse bug would fail. The MCP plane's audience is that `canonical_uri`: it
//! is bound on the plane's three audience routes (2, 3 and 4) in the written document, a key minted for it
//! is admitted at `/mcp` and served one tool call, a key minted for no audience or for another resource
//! is refused there, and the MCP key is refused on the plane that binds no audience. Each refusal is the
//! one unverified answer.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

mod common;
mod e2e_support;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{self, json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use busbar_contract::yaml::prelude::{MappingExt as _, Value as Yaml, ValueExt as _};
use common::chat_spend::Gateway;
use e2e_support::{chat_answer, post_json, send, Reply, Scripted};

const INITIALIZE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}"#;
const CHAT_BODY: &[u8] = br#"{"model":"test-model","messages":[{"role":"user","content":"hi"}]}"#;

const PROTOCOL: &str = "2026-07-28";
/// The one tool server of the 1.5.5 block, the tool it approves, and the plane's routes that bind the
/// audience (`/mcp`, the task-run route and the line route).
const SERVER: &str = "t1";
const TOOL: &str = "ping";
const DESCRIPTION: &str = "Returns the label it was given.";
const AUDIENCE_ROUTES: [u64; 3] = [2, 3, 4];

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

/// The approval digest of `ping` as the tool server serves it (the plane's own is crate-private).
fn ping_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [TOOL, DESCRIPTION, &canonical(&ping_schema())] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

/// A real MCP tool server on a loopback TLS socket, and how many `tools/call` it has served.
struct ToolServer {
    port: u16,
    calls: Arc<Mutex<usize>>,
    pin: String,
    ca_pem: String,
}

impl ToolServer {
    fn start() -> ToolServer {
        use busbar_contract::crypto::testing::rcgen::PublicKeyData as _;

        let ca_key =
            busbar_contract::crypto::testing::rcgen::KeyPair::generate().expect("a CA key");
        let mut ca_params =
            busbar_contract::crypto::testing::rcgen::CertificateParams::new(Vec::new())
                .expect("CA parameters");
        ca_params.is_ca = busbar_contract::crypto::testing::rcgen::IsCa::Ca(
            busbar_contract::crypto::testing::rcgen::BasicConstraints::Unconstrained,
        );
        let ca = ca_params.self_signed(&ca_key).expect("the CA certificate");
        let issuer = busbar_contract::crypto::testing::rcgen::Issuer::new(ca_params, ca_key);
        let key = busbar_contract::crypto::testing::rcgen::KeyPair::generate()
            .expect("a tool server key");
        let leaf = busbar_contract::crypto::testing::rcgen::CertificateParams::new(vec![
            "127.0.0.1".into(),
        ])
        .expect("the tool server SAN")
        .signed_by(&key, &issuer)
        .expect("the tool server certificate");
        let pin = busbar_contract::transport::trust::key_pin(&key.subject_public_key_info());
        let tls = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der())
                    .expect("tool server key DER"),
            )
        })
        .expect("tool server TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the tool server");
        let port = listener.local_addr().expect("its address").port();
        let calls = Arc::new(Mutex::new(0));
        let state = calls.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let state = state.clone();
                let tls = Arc::clone(&tls);
                std::thread::spawn(move || {
                    conn.set_read_timeout(Some(Duration::from_secs(20)))
                        .expect("a read timeout");
                    conn.set_write_timeout(Some(Duration::from_secs(20)))
                        .expect("a write timeout");
                    let session = rustls::ServerConnection::new(tls).expect("a TLS session");
                    serve_one(rustls::StreamOwned::new(session, conn), &state);
                });
            }
        });
        ToolServer {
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
        *self.calls.lock().expect("the tool server's calls")
    }
}

fn read_request(conn: &mut impl Read) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        conn.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    if !head.starts_with("POST ") {
        return None;
    }
    let len = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    })?;
    let mut body = vec![0; len];
    conn.read_exact(&mut body).ok()?;
    Some(body)
}

fn serve_one(
    mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    calls: &Mutex<usize>,
) {
    let Some(body) = read_request(&mut conn) else {
        return;
    };
    let req: Value = json::parse_value(&body).unwrap_or_default();
    let id = req.get("id").cloned().unwrap_or_default();
    let answer = match req.get("method").and_then(Value::as_str) {
        Some("tools/list") => json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [{
            "name": TOOL,
            "description": DESCRIPTION,
            "inputSchema": ping_schema(),
        }] } }),
        Some("tools/call") => {
            *calls.lock().expect("the tool server's calls") += 1;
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

/// A node booted from a 1.5.5 document, migrated on its first boot and restarted on what that boot
/// wrote. It owns its directory and the far ends it serves from.
struct Node {
    gateway: Gateway,
    dir: PathBuf,
    /// The document the first boot wrote back.
    migrated: String,
    chat: Scripted,
    tools: ToolServer,
}

impl Drop for Node {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("--- the node's log:\n{}", self.gateway.log());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn audience(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.gateway.data)
    }

    fn mint(&self, spec: &Value) -> String {
        let (status, minted) =
            self.gateway
                .admin("POST", "/api/v1/admin/keys", Some(&spec.to_string()));
        assert!(status < 300, "mint a key: {status} {minted}");
        minted
            .split("\"token\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
            .to_owned()
    }
}

/// A mint body granting every pool and every tool (keys are deny by default, docs/admin-api.md
/// `POST /keys`), so the only thing a refusal below can turn on is the key's audience.
fn spec(name: &str, audience: Option<String>) -> Value {
    match audience {
        None => json!({ "name": name, "allowed_pools": ["*"], "allowed_tools": ["*"] }),
        Some(audience) => json!({
            "name": name,
            "allowed_pools": ["*"],
            "allowed_tools": ["*"],
            "audience": audience,
        }),
    }
}

fn workdir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-mcp-audience-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// The 1.5.5 document: no `config_version`, a keyless OpenAI provider, and the flat `mcp:` block with
/// its audience, its issuer and the one tool server `t1` beside them (the tool approved at its digest,
/// pinned by `cert_spki`, its CA in `tls.ca_cert_pem`).
fn document(data: u16, admin: u16, signing: &std::path::Path, tools: &ToolServer) -> String {
    format!(
        r#"listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
public_url: "http://127.0.0.1:{data}"
admin_require_mtls: false
store: {{ module: memory }}
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: none
models:
  test-model:
    provider: mock
per_request_fee: 0
public_url: "http://127.0.0.1:{data}"
tools:
  canonical_uri: "http://127.0.0.1:{data}/mcp"
  authorization_servers: ["http://127.0.0.1:{admin}"]
  {SERVER}:
    url: "{url}"
    allow_private: true
    tls:
      ca_cert_pem: {ca_pem}
    pin:
      mechanism: cert_spki
      key: "{pin}"
    allow_private: true
    verify_ttl: "0s"
    tools_allow:
      {TOOL}:
        schema_hash: "{digest}"
        description: "{DESCRIPTION}"
"#,
        signing = signing.display(),
        url = tools.url(),
        pin = tools.pin,
        ca_pem = json::to_string(&tools.ca_pem).expect("a YAML-compatible PEM string"),
        digest = ping_digest(),
    )
}

/// Boot the 1.5.5 deployment, let it migrate, then restart the node on the document it wrote.
fn boot(tag: &str) -> Node {
    let dir = workdir(tag);
    let chat = Scripted::start(200, &chat_answer(1, 1));
    let tools = ToolServer::start();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(&config, document(data, admin, &signing, &tools)).expect("write config.yaml");
    let providers = dir.join("providers.yaml");
    std::fs::write(
        &providers,
        format!(
            "mock:\n  protocol: openai\n  base_url: \"{}\"\n  error_map: {{}}\n",
            chat.url("")
        ),
    )
    .expect("write providers.yaml");

    let mut first = Gateway::spawn(&dir, &config, &providers, data, admin, &[]);
    first
        .ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 mcp deployment boots migrated; log:\n{log}"));
    let migrated = std::fs::read_to_string(&config).expect("the migrated config.yaml");
    assert!(
        busbar_contract::yaml::from_str::<Yaml>(&migrated)
            .expect("the migrated YAML")
            .get("config_version")
            .is_some(),
        "the first boot stamped the migrated document:\n{migrated}"
    );
    drop(first);

    let mut gateway = Gateway::spawn(&dir, &config, &providers, data, admin, &[]);
    gateway.ready().unwrap_or_else(|log| {
        panic!("the migrated mcp document restarts; document:\n{migrated}\nlog:\n{log}")
    });
    admin_accepts(&gateway);
    Node {
        gateway,
        dir,
        migrated,
        chat,
        tools,
    }
}

/// `Gateway::ready` answers once the data listener serves `/healthz`; the admin listener binds
/// after it. Wait (the same 60 s bound) until the admin listener accepts too, or the node exits.
fn admin_accepts(gateway: &Gateway) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while TcpStream::connect(("127.0.0.1", gateway.admin)).is_err() {
        assert!(
            Instant::now() < deadline,
            "the admin listener never accepted; log:\n{}",
            gateway.log()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The audience the written document binds to route `id` under the `tools` plane block (the route key
/// in either YAML form).
fn route_audience(doc: &Yaml, id: u64) -> Option<String> {
    doc.get("tools")?
        .get("routes")?
        .as_mapping()?
        .iter()
        .find(|(key, _)| key.as_str() == Some(id.to_string().as_str()) || key.as_u64() == Some(id))
        .and_then(|(_, route)| route.get("audience"))
        .and_then(Yaml::as_str)
        .map(str::to_owned)
}

/// The MCP plane's refusal of a presented credential it did not verify: the one answer with the
/// plane's own challenge, and what a caller with no credential at all is told save RFC 6750
/// §3.1's `error="invalid_token"` in the challenge, so the refusal says nothing about why.
fn assert_refused_at_mcp(node: &Node, reply: &Reply, what: &str) {
    assert!(
        reply.is_the_unverified_answer(),
        "{what}: answered {} {}",
        reply.status,
        reply.text()
    );
    let challenge = reply.header("www-authenticate").unwrap_or_default();
    assert!(
        challenge.starts_with("Bearer") && challenge.contains("resource_metadata=\"http"),
        "{what}: the plane's challenge, got {challenge:?}"
    );
    let nobody = send(
        node.gateway.data,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        INITIALIZE,
    );
    assert_eq!(
        (reply.status, &reply.body),
        (nobody.status, &nobody.body),
        "{what} is told something a caller with no credential is not"
    );
    let unchallenged = nobody.header("www-authenticate").unwrap_or_default();
    assert!(
        !unchallenged.contains("error="),
        "a caller with no credential is told no error, got {unchallenged:?}"
    );
    assert_eq!(
        Some(challenge),
        unchallenged
            .strip_prefix("Bearer ")
            .map(|params| format!("Bearer error=\"invalid_token\", {params}"))
            .as_deref(),
        "{what}: the plane's challenge and that the presented token was rejected"
    );
    assert_eq!(reply.header_names(), nobody.header_names(), "{what}");
}

/// The cases live under the target's own name, so the target's name selects every one of them.
mod e2e_mcp_audience {
    use super::*;

    #[test]
    fn the_migrated_document_binds_the_audience_on_routes_2_3_and_4_and_restarts() {
        let node = boot("routes");
        let doc: Yaml = busbar_contract::yaml::from_str(&node.migrated).expect("the migrated YAML");
        for id in AUDIENCE_ROUTES {
            assert_eq!(
                route_audience(&doc, id),
                Some(node.audience()),
                "route {id} carries the 1.5.5 `canonical_uri` as its audience:\n{}",
                node.migrated
            );
        }
        // The restart wrote nothing new: the document is the one the first boot settled.
        let rewritten = std::fs::read_to_string(node.dir.join("config.yaml")).expect("config.yaml");
        let after: Yaml = busbar_contract::yaml::from_str(&rewritten).expect("the restarted YAML");
        for id in AUDIENCE_ROUTES {
            assert_eq!(
                route_audience(&after, id),
                Some(node.audience()),
                "route {id}"
            );
        }
    }

    #[test]
    fn a_key_minted_for_the_mcp_audience_is_admitted_at_mcp_and_served_a_tool_call() {
        let node = boot("mcp-right");
        let doc: Yaml = busbar_contract::yaml::from_str(&node.migrated).expect("the migrated YAML");
        assert_eq!(
            doc.get("trust")
                .and_then(|trust| trust.get("tools"))
                .and_then(|tools| tools.get(SERVER))
                .and_then(|server| server.get("items"))
                .and_then(|items| items.get(TOOL))
                .and_then(Yaml::as_str),
            Some(ping_digest().as_str()),
            "the 1.5.5 approval is filed in core's trust:\n{}",
            node.migrated
        );
        let token = node.mint(&spec("e2e-mcp", Some(node.audience())));

        let reply = post_json(node.gateway.data, "/mcp", &token, INITIALIZE);
        assert!(
            reply.admitted(),
            "a key minted for the plane's audience: answered {} {}",
            reply.status,
            reply.text()
        );
        assert_eq!(
            reply.header("www-authenticate"),
            None,
            "an admitted caller is not challenged"
        );

        let name = format!("{SERVER}_{TOOL}");
        let authorization = e2e_support::bearer(&token);
        let body = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": name,
                "arguments": { "label": "migrated" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": PROTOCOL,
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        })
        .to_string();
        let before = node.tools.calls();
        let called = send(
            node.gateway.data,
            "POST",
            "/mcp",
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
                ("mcp-method", "tools/call"),
                ("mcp-protocol-version", PROTOCOL),
                ("Mcp-Name", name.as_str()),
            ],
            body.as_bytes(),
        );
        assert_eq!(
            called.status,
            200,
            "the migrated registration serves a tool call: {}\n{}",
            called.text(),
            node.gateway.log()
        );
        assert!(
            called.text().contains("ping: migrated"),
            "the tool server's answer came back: {}",
            called.text()
        );
        assert_eq!(
            node.tools.calls(),
            before + 1,
            "the call reached the moved registration's tool server exactly once"
        );
    }

    #[test]
    fn a_key_minted_for_no_audience_is_refused_at_mcp() {
        let node = boot("mcp-plain");
        let token = node.mint(&spec("e2e-plain", None));

        let reply = post_json(node.gateway.data, "/mcp", &token, INITIALIZE);

        assert_refused_at_mcp(&node, &reply, "a key minted for the data plane");
    }

    #[test]
    fn a_key_minted_for_another_resource_is_refused_at_mcp() {
        let node = boot("mcp-other");
        // Another resource of the same origin, one path segment away: equality, never a prefix.
        let token = node.mint(&spec(
            "e2e-other",
            Some(format!(
                "http://127.0.0.1:{}/mcp-staging",
                node.gateway.data
            )),
        ));

        let reply = post_json(node.gateway.data, "/mcp", &token, INITIALIZE);

        assert_refused_at_mcp(&node, &reply, "a key minted for another resource");
    }

    #[test]
    fn a_key_minted_for_the_mcp_audience_is_refused_on_the_llm_plane() {
        let node = boot("mcp-elsewhere");
        let token = node.mint(&spec("e2e-mcp", Some(node.audience())));

        let reply = post_json(node.gateway.data, "/v1/chat/completions", &token, CHAT_BODY);

        assert!(
            reply.is_the_unverified_answer(),
            "an MCP key on a plane that binds no audience: answered {} {}",
            reply.status,
            reply.text()
        );
        assert_eq!(
            reply.header("www-authenticate"),
            Some("Bearer error=\"invalid_token\""),
            "RFC 6750 §3.1: a presented token that is rejected"
        );
        assert_eq!(
            node.chat.posts("chat/completions"),
            0,
            "a refused request reached the provider"
        );
        // The same node serves the same request to a key minted for this plane.
        let plain = node.mint(&spec("e2e-plain", None));
        let served = post_json(node.gateway.data, "/v1/chat/completions", &plain, CHAT_BODY);
        assert_eq!(
            served.status,
            200,
            "the data plane's own key: {}",
            served.text()
        );
    }
}
