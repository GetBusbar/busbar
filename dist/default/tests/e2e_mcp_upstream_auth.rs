// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An MCP server's `auth:` reaches the server, and only as the credential the operator bound: the
//! shipped binary serves `/mcp` over one tool server, `probe`, registered with
//! `auth: { bearer: <secret reference> }` (docs/configuration.md, a registration's core fields;
//! IF §12.18 upstream bindings). Core opens the implicit `bearer` auth instance for that form and
//! the walk asks it for the credential on every attempt, so:
//!
//! 1. every request that reaches the tool server carries `Authorization: Bearer <the secret>`;
//! 2. the secret's value is in no answer a caller is given and nowhere in the node's log (the
//!    plane is handed neither the value nor its reference: `auth` is a core-owned field).
//!
//! The upstream is a real MCP server on a loopback TLS socket, as in `e2e_mcp_grant.rs`, that
//! records the `authorization` field of every request it is sent.

#![cfg(linked_section_tools)]

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{self, json, JsonContainerTrait as _, JsonValueTrait, Value};

const PROTOCOL: &str = "2026-07-28";
const DOOR: &str = "/mcp";
const SERVER: &str = "probe";
const TOOL: &str = "ping";
const DESCRIPTION: &str = "Returns the label it was given.";
/// The operator's admin token (its SHA-256 is the admin-tokens settings).
const ADMIN_TOKEN: &str = "e2e-mcp-upstream-auth-admin-token";
/// The variable the server's bearer is read from, through the `env` secret source.
const TOKEN_VAR: &str = "BUSBAR_E2E_MCP_UPSTREAM_TOKEN";
/// The bearer the operator bound for `probe`.
const SECRET: &str = "mcp-upstream-bearer-7f3c91d2a4b8";

fn published(tool: &str) -> String {
    format!("{SERVER}_{tool}")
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

/// The approval digest (`qa_mcp_integrity.rs` pins it to the plane's cross-language fixture).
fn tool_digest(name: &str) -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [name, DESCRIPTION, &canonical(&schema())] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": { "label": { "type": "string" } },
        "additionalProperties": false,
    })
}

/// Every request that reached the upstream: its JSON-RPC method and its `authorization` field
/// (`None` = the request carried none).
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct Upstream {
    port: u16,
    seen: Seen,
    pin: String,
    ca_pem: String,
}

impl Upstream {
    fn start() -> Upstream {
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
        let port = listener
            .local_addr()
            .expect("the upstream's address")
            .port();
        let seen: Seen = Arc::default();
        let state = Arc::clone(&seen);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let state = Arc::clone(&state);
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
        Upstream {
            port,
            seen,
            pin,
            ca_pem: ca.pem(),
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}{DOOR}", self.port)
    }

    fn seen(&self) -> Vec<(String, Option<String>)> {
        self.seen.lock().expect("the upstream's requests").clone()
    }
}

/// One request's `authorization` field and its body.
fn read_request(conn: &mut impl Read) -> Option<(Option<String>, Vec<u8>)> {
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
    let field = |wanted: &str| {
        head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case(wanted)
                .then(|| value.trim().to_owned())
        })
    };
    let len = field("content-length")?.parse::<usize>().ok()?;
    let mut body = vec![0; len];
    conn.read_exact(&mut body).ok()?;
    Some((field("authorization"), body))
}

fn serve_one(
    mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    seen: &Mutex<Vec<(String, Option<String>)>>,
) {
    let Some((authorization, body)) = read_request(&mut conn) else {
        return;
    };
    let req: Value = json::parse_value(&body).unwrap_or_default();
    let id = req.get("id").cloned().unwrap_or_default();
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    seen.lock()
        .expect("the upstream's requests")
        .push((method.clone(), authorization));
    let answer = match method.as_str() {
        "tools/list" => json!({ "jsonrpc": "2.0", "id": id, "result": {
            "tools": [{ "name": TOOL, "description": DESCRIPTION, "inputSchema": schema() }],
        } }),
        "tools/call" => {
            let label = json::pointer(&req, "/params/arguments/label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            json!({ "jsonrpc": "2.0", "id": id, "result": {
                "content": [{ "type": "text", "text": format!("{TOOL}: {label}") }],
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

fn fixture_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "busbar-e2e-mcp-upstream-auth-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).expect("the fixture directory");
    d
}

/// The deployment: the keys chain, the operator's admin token, and the MCP plane with `probe`
/// registered with `auth: { bearer: <reference> }` and its one tool approved in core trust.
fn write_config(dir: &Path, data: u16, admin: u16, upstream: &Upstream) -> PathBuf {
    let (_, key_hex) = common::credentials::generate_signing_key();
    let key_file = dir.join("signing.key");
    std::fs::write(&key_file, &key_hex).expect("write the signing key");
    std::fs::write(dir.join("providers.yaml"), "{}\n").expect("write providers.yaml");
    let cfg = dir.join("config.yaml");
    std::fs::write(
        &cfg,
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test listener" }}
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test admin listener" }}
admin_require_mtls: false
store: {{ module: memory }}
public_url: "http://127.0.0.1:{data}"
providers: {{}}
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_sha256}" }}
auth:
  chain: [keys]
  admin_auth: [admin-tokens]
  signing_key: {{ file: "{key}" }}
  role_bindings:
    keys:
      "*": {{ allowed_tools: [{SERVER}, {published}] }}
tools:
  format: 2
  resource:
    authorization_servers: ["http://127.0.0.1:{admin}"]
  servers:
   {SERVER}:
    url: "{url}"
    tls:
      trust: {ca_pem}
      pin_spki: ["{pin}"]
    auth:
      bearer: {{ module: env, settings: {{ key: {TOKEN_VAR} }} }}
    core_upstream: true
    allow_private: true
    verify_ttl: "0s"
    pin:
      mechanism: cert_spki
    tools_allow:
      {TOOL}:
        description: "{DESCRIPTION}"
trust:
  tools:
    {SERVER}:
      items:
        {TOOL}: "{digest}"
"#,
            key = key_file.display(),
            admin_sha256 = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes()),
            published = published(TOOL),
            url = upstream.url(),
            pin = upstream.pin,
            ca_pem = json::to_string(&upstream.ca_pem).expect("a YAML-compatible PEM string"),
            digest = tool_digest(TOOL),
        ),
    )
    .expect("write config.yaml");
    cfg
}

struct Node {
    child: Child,
    dir: PathBuf,
    data: u16,
    admin: u16,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "--- the node's log:\n{}",
                self.log().replace(SECRET, "<SECRET>")
            );
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn door(&self) -> String {
        format!("http://127.0.0.1:{}{DOOR}", self.data)
    }

    fn admin_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.admin)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("busbar.log")).unwrap_or_default()
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("an HTTP client")
}

fn boot(tag: &str, upstream: &Upstream) -> Node {
    let dir = fixture_dir(tag);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let cfg = write_config(&dir, data, admin, upstream);
    let log = std::fs::File::create(dir.join("busbar.log")).expect("the node's log");
    let child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", &cfg)
        .env_remove("BUSBAR_PROVIDERS")
        .env(TOKEN_VAR, SECRET)
        .env("RUST_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().expect("the node's log, twice")))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn busbar");
    let mut node = Node {
        child,
        dir,
        data,
        admin,
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = node.child.try_wait().expect("try_wait") {
            panic!("busbar exited before serving ({status})");
        }
        let up = |p: u16| {
            TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
                Duration::from_millis(300),
            )
            .is_ok()
        };
        if up(node.data) && up(node.admin) {
            return node;
        }
        assert!(
            Instant::now() < deadline,
            "busbar did not listen within 120s"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A key granted the server and its tool, minted for the door's audience (RFC 8707).
async fn mint(node: &Node) -> String {
    let resp = client()
        .post(node.admin_url("/api/v1/admin/keys"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "name": "e2e-mcp-upstream-auth",
            "allowed_tools": [SERVER, published(TOOL)],
            "audience": node.door(),
        }))
        .send()
        .await
        .expect("POST /keys");
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    assert!(
        (200..300).contains(&status),
        "the operator mints the key: {status} {text}"
    );
    let minted: Value = json::parse_value(text.as_bytes())
        .unwrap_or_else(|_| panic!("/keys answered JSON: {text}"));
    minted["token"]
        .as_str()
        .unwrap_or_else(|| panic!("/keys minted no token: {text}"))
        .to_string()
}

/// One MCP request at the door, as a 2026-07-28 client sends it: the status and the body.
async fn ask(
    node: &Node,
    bearer: &str,
    method: &str,
    params: Value,
    name: Option<&str>,
) -> (u16, String) {
    let mut request = client()
        .post(node.door())
        .bearer_auth(bearer)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-method", method)
        .header("mcp-protocol-version", PROTOCOL);
    if let Some(name) = name {
        request = request.header("Mcp-Name", name);
    }
    let resp = request
        .body(json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string())
        .send()
        .await
        .unwrap_or_else(|why| panic!("POST {method}: {why}"));
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap_or_default())
}

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": PROTOCOL,
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_mcp_upstream_auth_a_server_with_auth_bearer_receives_the_bearer_upstream() {
    let upstream = Upstream::start();
    let node = boot("bearer", &upstream);
    let key = mint(&node).await;

    let (_, listed) = ask(&node, &key, "tools/list", json!({ "_meta": meta() }), None).await;
    let name = published(TOOL);
    let (_, called) = ask(
        &node,
        &key,
        "tools/call",
        json!({ "name": name, "arguments": { "label": "auth" }, "_meta": meta() }),
        Some(&name),
    )
    .await;

    // The caller's own key never travels upstream, and the operator's bearer rides every request.
    let seen = upstream.seen();
    assert!(
        !seen.is_empty(),
        "no request reached the tool server (tools/list answered {listed}; tools/call answered {called})"
    );
    let expected = format!("Bearer {SECRET}");
    for (method, authorization) in &seen {
        assert_eq!(
            authorization.as_deref(),
            Some(expected.as_str()),
            "`{method}` reached the tool server without the bearer `auth:` binds: {:?}",
            authorization
                .as_deref()
                .map(|value| value.replace(SECRET, "<SECRET>"))
        );
    }

    // The value is in no answer and nowhere in the node's log.
    for (what, text) in [("tools/list", &listed), ("tools/call", &called)] {
        assert!(
            !text.contains(SECRET),
            "the {what} answer carries the server's bearer"
        );
    }
    assert!(
        !node.log().contains(SECRET),
        "the node's log carries the server's bearer"
    );
}
