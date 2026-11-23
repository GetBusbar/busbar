// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller-mode MCP server (CONNECT-EMIT, IF §12.12, E01 D7): the shipped binary serves `/mcp`
//! over one tool server, `probe`, registered with `auth: { connection: ... }` (the `oauth-connection`
//! style, STYLE_CALLER: each caller presents their own connection to the server's upstream, never a
//! shared credential). With no connection held for the calling key:
//!
//! 1. `tools/call` is answered MCP 2025-11-25 `URLElicitationRequiredError` (`-32042`, HTTP 200)
//!    whose one URL-mode elicitation is core's consent address (`RF_CONNECT_URL`):
//!    `<public_url>/auth/connect?id=<opaque>`, naming nothing of the caller or the upstream;
//! 2. nothing reaches the tool server bare (the walk presents the caller's grant or nothing);
//! 3. the address, visited with another key, is core's security check (400) and begins no login,
//!    and it is spent; a fresh address visited with the same key is sent (303) to the upstream's
//!    authorization endpoint, with core's PKCE challenge and its redirect URI.

#![cfg(linked_section_tools)]

mod common;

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
const ADMIN_TOKEN: &str = "e2e-caller-connection-admin-token";
/// The upstream's authorization server, as the operator configured the connection. Never dialled by
/// this test: a BEGIN only builds the address the browser is sent to.
const AUTHORIZE: &str = "https://as.example.test/authorize";
const CALLBACK: &str = "/connect/probe/callback";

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

/// Every request that reached the upstream: its JSON-RPC method and its `authorization` field.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct Upstream {
    port: u16,
    seen: Seen,
    pin: String,
    ca_pem: String,
}

impl Upstream {
    fn start() -> Upstream {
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
        let key =
            busbar_contract::crypto::testing::rcgen::KeyPair::generate().expect("an upstream key");
        let leaf = busbar_contract::crypto::testing::rcgen::CertificateParams::new(vec![
            "127.0.0.1".into(),
        ])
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
        "tools/call" => json!({ "jsonrpc": "2.0", "id": id, "result": {
            "content": [{ "type": "text", "text": TOOL }],
            "isError": false,
        } }),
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
        "busbar-e2e-caller-connection-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).expect("the fixture directory");
    d
}

/// The deployment: the keys chain, the operator's admin token, a public URL and a signing key (the
/// connections' at-rest key), and the MCP plane with `probe` registered with a `connection` form and
/// its one tool approved in core trust.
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
outbound:
  block_private_addresses: false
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
      connection:
        issuer: "https://as.example.test"
        resource: "{url}"
        client_id: "busbar-e2e-caller-connection"
        redirect_uri: "http://127.0.0.1:{data}{CALLBACK}"
        authorization_endpoint: "{AUTHORIZE}"
        token_endpoint: "https://as.example.test/token"
        scopes: ["tools"]
    core_upstream: true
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
            eprintln!("--- the node's log:\n{}", self.log());
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.data)
    }

    fn door(&self) -> String {
        format!("{}{DOOR}", self.origin())
    }

    fn admin_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.admin)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("busbar.log")).unwrap_or_default()
    }
}

/// A client that never follows a redirect: a 303 is read as it is answered.
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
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
async fn mint(node: &Node, name: &str) -> String {
    mint_for(node, name, &node.door()).await
}

/// [`mint`] for `audience`.
async fn mint_for(node: &Node, name: &str, audience: &str) -> String {
    let resp = client()
        .post(node.admin_url("/api/v1/admin/keys"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "name": name,
            "allowed_tools": [SERVER, published(TOOL)],
            "audience": audience,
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

fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": PROTOCOL,
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// `tools/call` of the tool at the door, as a 2026-07-28 client sends it: the status and the body.
async fn call(node: &Node, bearer: &str) -> (u16, String) {
    let name = published(TOOL);
    let resp = client()
        .post(node.door())
        .bearer_auth(bearer)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-method", "tools/call")
        .header("mcp-protocol-version", PROTOCOL)
        .header("Mcp-Name", &name)
        .body(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": name, "arguments": { "label": "connect" }, "_meta": meta(),
            } })
            .to_string(),
        )
        .send()
        .await
        .unwrap_or_else(|why| panic!("POST tools/call: {why}"));
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap_or_default())
}

/// The consent address of a `-32042` answer: its one URL-mode elicitation's `url`.
fn connect_url(node: &Node, status: u16, body: &str) -> String {
    assert_eq!(
        status, 200,
        "a connect-required call is a JSON-RPC error the client reads, not a transport failure: {body}"
    );
    let answer: Value = json::parse_value(body.as_bytes())
        .unwrap_or_else(|_| panic!("tools/call answered JSON: {body}"));
    assert_eq!(
        json::pointer(&answer, "/error/code").and_then(Value::as_i64),
        Some(-32042),
        "a call with no connection held is URLElicitationRequiredError: {body}"
    );
    let elicitations = json::pointer(&answer, "/error/data/elicitations")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("data.elicitations is an array: {body}"));
    assert_eq!(elicitations.len(), 1, "one elicitation: {body}");
    assert_eq!(
        elicitations[0].get("mode").and_then(Value::as_str),
        Some("url"),
        "{body}"
    );
    let url = elicitations[0]
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the elicitation carries core's URL: {body}"))
        .to_owned();
    let prefix = format!("{}/auth/connect?id=", node.origin());
    assert!(
        url.starts_with(&prefix) && url.len() > prefix.len(),
        "core's consent address on public_url: {url}"
    );
    for named in [SERVER, TOOL, "as.example.test"] {
        assert!(
            !url[prefix.len()..].contains(named),
            "the address names nothing of the call: {url}"
        );
    }
    url
}

/// A visit to `url` as `bearer`: the status and the `location` it answers.
async fn visit(url: &str, bearer: &str) -> (u16, Option<String>) {
    let resp = client()
        .get(url)
        .bearer_auth(bearer)
        .send()
        .await
        .unwrap_or_else(|why| panic!("GET {url}: {why}"));
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (resp.status().as_u16(), location)
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_caller_connection_a_call_with_no_connection_answers_core_s_connect_url_and_only_its_caller_begins_the_login(
) {
    let upstream = Upstream::start();
    let node = boot("connect", &upstream);
    let alice = mint(&node, "e2e-caller-connection-alice").await;
    let mallory = mint(&node, "e2e-caller-connection-mallory").await;

    // 1. No connection held: the call is answered with core's consent address.
    let (status, body) = call(&node, &alice).await;
    let first = connect_url(&node, status, &body);

    // 2. Nothing reached the tool server bare.
    for (method, authorization) in upstream.seen() {
        assert!(
            authorization.is_some(),
            "`{method}` reached the caller-mode server with no credential"
        );
    }
    assert!(
        !upstream
            .seen()
            .iter()
            .any(|(method, _)| method == "tools/call"),
        "the call reached the server though no connection is held"
    );

    // 3. Another key visiting the address meets the security check, and the address is spent.
    let (status, location) = visit(&first, &mallory).await;
    assert_eq!(
        (status, location.as_deref()),
        (400, None),
        "another subject's visit begins no login"
    );
    let (status, _) = visit(&first, &alice).await;
    assert_eq!(status, 400, "an address opened by anyone is spent");

    // 4. A fresh address, visited by the caller it was minted for, is sent to the upstream's login.
    let (status, body) = call(&node, &alice).await;
    let second = connect_url(&node, status, &body);
    assert_ne!(first, second, "every refusal mints its own address");
    let (status, location) = visit(&second, &alice).await;
    let location = location.unwrap_or_default();
    assert_eq!(
        status, 303,
        "the caller is sent to the upstream's login: {location}"
    );
    assert!(
        location.starts_with(AUTHORIZE),
        "the upstream's authorization endpoint: {location}"
    );
    assert!(
        location.contains("code_challenge="),
        "with core's PKCE challenge: {location}"
    );
    let redirect = format!("{}{CALLBACK}", node.origin());
    assert!(
        location.contains(&redirect)
            || location.contains(&redirect.replace(':', "%3A").replace('/', "%2F")),
        "with core's callback as the redirect URI: {location}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_caller_connection_a_key_bound_to_another_audience_cannot_visit_the_connect_address() {
    let upstream = Upstream::start();
    let node = boot("connect-foreign", &upstream);
    let alice = mint(&node, "e2e-caller-connection-alice").await;
    let stranger = mint_for(
        &node,
        "e2e-caller-connection-stranger",
        "https://other.example/mcp",
    )
    .await;

    let (status, body) = call(&node, &alice).await;
    let address = connect_url(&node, status, &body);

    // A key bound to an audience no seat holds is the one 401, and spends nothing.
    let (status, location) = visit(&address, &stranger).await;
    assert_eq!(
        (status, location.as_deref()),
        (401, None),
        "a key bound to another audience is not admitted on the connect route"
    );
    let (status, location) = visit(&address, &alice).await;
    assert_eq!(
        status, 303,
        "the refused visit left the address unspent for its caller: {location:?}"
    );
}
