// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller with no grant for a tool never sees it, and the grant is checked twice: before the tool
//! is listed, and again before a call leaves for the tool server (pages/planes/mcp.astro, "Nobody
//! borrows a permission they were not given").
//!
//! The shipped binary serves `/mcp` over one tool server, `probe`, that serves two approved tools.
//! A key granted both is the control: it lists both and is served both. A RESTRICTED key, granted
//! the server and only `probe_ping`:
//!
//! 1. lists `probe_ping` and not `probe_pong` (the first check: visibility);
//! 2. calling `probe_pong` by name anyway, without listing it, is refused, and no byte of that call
//!    reaches the tool server (the second check: the call);
//! 3. that refusal is the answer a tool that does not exist gets, so it says nothing about a tool
//!    the caller was not given.
//!
//! The upstream is a real MCP server on a loopback TLS socket, as in `role_binding_plane_scope.rs`.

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
/// The tool the restricted key is granted, and the one it is not. Both are approved by the operator.
const GRANTED: &str = "ping";
const UNGRANTED: &str = "pong";
/// A tool no server serves: the answer it gets is the answer an ungranted tool must get.
const ABSENT: &str = "nope";
const DESCRIPTION: &str = "Returns the label it was given.";
/// The operator's admin token (its SHA-256 is the admin-tokens settings).
const ADMIN_TOKEN: &str = "e2e-mcp-grant-admin-token";
/// The keys' role binding: the server and both of its tools, in the tool plane's one grant
/// `allowed_tools`. Each key narrows it at mint.
const BINDING: &str = "{ allowed_tools: [probe, probe_ping, probe_pong] }";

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

/// The `tools/call` requests that reached the upstream, by tool name.
#[derive(Default)]
struct Served {
    calls: Vec<String>,
}

struct Upstream {
    port: u16,
    served: Arc<Mutex<Served>>,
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
        // `tls.pin_spki`: the SHA-256 of the leaf's SubjectPublicKeyInfo, in hex.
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
        let served = Arc::new(Mutex::new(Served::default()));
        let state = served.clone();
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
        Upstream {
            port,
            served,
            pin,
            ca_pem: ca.pem(),
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}{DOOR}", self.port)
    }

    fn calls(&self) -> Vec<String> {
        self.served
            .lock()
            .expect("the upstream's calls")
            .calls
            .clone()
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
    state: &Mutex<Served>,
) {
    let Some(body) = read_request(&mut conn) else {
        return;
    };
    let req: Value = json::parse_value(&body).unwrap_or_default();
    let id = req.get("id").cloned().unwrap_or_default();
    let answer = match req.get("method").and_then(Value::as_str) {
        Some("tools/list") => {
            let tool = |name: &str| json!({ "name": name, "description": DESCRIPTION, "inputSchema": schema() });
            json!({ "jsonrpc": "2.0", "id": id, "result": {
                "tools": [tool(GRANTED), tool(UNGRANTED)],
            } })
        }
        Some("tools/call") => {
            let name = json::pointer(&req, "/params/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let label = json::pointer(&req, "/params/arguments/label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            state
                .lock()
                .expect("the upstream's calls")
                .calls
                .push(name.clone());
            json!({ "jsonrpc": "2.0", "id": id, "result": {
                "content": [{ "type": "text", "text": format!("{name}: {label}") }],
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
        "busbar-e2e-mcp-grant-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).expect("the fixture directory");
    d
}

/// The deployment: the keys chain, the operator's admin token, and the MCP plane with `probe`
/// serving two approved tools.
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
      "*": {BINDING}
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
    core_upstream: true
    allow_private: true
    verify_ttl: "0s"
    pin:
      mechanism: cert_spki
    tools_allow:
      {GRANTED}:
        description: "{DESCRIPTION}"
      {UNGRANTED}:
        description: "{DESCRIPTION}"
trust:
  tools:
    {SERVER}:
      items:
        {GRANTED}: "{granted}"
        {UNGRANTED}: "{ungranted}"
"#,
            key = key_file.display(),
            admin_sha256 = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes()),
            url = upstream.url(),
            pin = upstream.pin,
            ca_pem = json::to_string(&upstream.ca_pem).expect("a YAML-compatible PEM string"),
            granted = tool_digest(GRANTED),
            ungranted = tool_digest(UNGRANTED),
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
    fn door(&self) -> String {
        format!("http://127.0.0.1:{}{DOOR}", self.data)
    }

    fn admin_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.admin)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("busbar.log")).unwrap_or_default()
    }

    /// The log's last ERROR line (else its last line), so a failed assertion's first line names it.
    fn last_error(&self) -> String {
        let log = self.log();
        let lines = || log.lines().map(str::trim).filter(|line| !line.is_empty());
        lines()
            .rfind(|line| line.contains("ERROR"))
            .or_else(|| lines().next_back())
            .unwrap_or("<empty log>")
            .to_string()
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

/// A key granted the server and exactly these of its tools.
async fn mint(node: &Node, name: &str, tools: &[&str]) -> String {
    let tools: Vec<String> = tools.iter().map(|tool| published(tool)).collect();
    let granted: Vec<String> = [vec![SERVER.to_owned()], tools].concat();
    let resp = client()
        .post(node.admin_url("/api/v1/admin/keys"))
        .bearer_auth(ADMIN_TOKEN)
        // A key reaches the MCP door only when minted for its resource (RFC 8707): the door judges a
        // core key's audience for equality with `<public_url>/mcp`, and a key minted for none is refused.
        .json(&json!({
            "name": name,
            "allowed_tools": granted,
            "audience": node.door(),
        }))
        .send()
        .await
        .expect("POST /keys");
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    assert!(
        (200..300).contains(&status),
        "the operator mints `{name}`: {status} {text}"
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

/// The JSON-RPC message an answer carries: the body itself, or the last `data:` of an event stream.
fn message(body: &str) -> Value {
    let payload = body
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .filter(|data| !data.is_empty())
        .next_back()
        .unwrap_or(body);
    json::parse_value(payload.as_bytes())
        .unwrap_or_else(|_| panic!("the answer carries one JSON-RPC message: {body}"))
}

/// The published names a caller's `tools/list` shows it.
async fn listed(node: &Node, bearer: &str) -> Vec<String> {
    let (status, body) = ask(node, bearer, "tools/list", json!({ "_meta": meta() }), None).await;
    assert_eq!(status, 200, "tools/list is answered: {body}");
    let answer = message(&body);
    let tools = json::pointer(&answer, "/result/tools")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("tools/list answers a `tools` array: {body}"));
    let mut names: Vec<String> = tools
        .iter()
        .map(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("a listed tool states its name: {body}"))
                .to_string()
        })
        .collect();
    names.sort_unstable();
    names
}

async fn call(node: &Node, bearer: &str, tool: &str) -> (u16, String) {
    let name = published(tool);
    ask(
        node,
        bearer,
        "tools/call",
        json!({ "name": name, "arguments": { "label": "grant" }, "_meta": meta() }),
        Some(&name),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_mcp_grant_a_caller_with_no_grant_never_sees_the_tool_and_cannot_call_it() {
    let upstream = Upstream::start();
    let node = boot("grant", &upstream);
    let full = mint(&node, "e2e-mcp-full", &[GRANTED, UNGRANTED]).await;
    let restricted = mint(&node, "e2e-mcp-restricted", &[GRANTED]).await;

    // The control: a key granted both tools is served both, so a refusal below is the grant's, not
    // a node that serves nothing or an approval that does not hold.
    for tool in [GRANTED, UNGRANTED] {
        let (status, body) = call(&node, &full, tool).await;
        assert_eq!(
            status,
            200,
            "a key granted `{tool}` is served it ({status}; the node's last error: {}): {body}",
            node.last_error()
        );
        assert!(
            body.contains(&format!("{tool}: grant")),
            "the served call carries the upstream's answer: {body}"
        );
    }
    assert_eq!(upstream.calls(), [GRANTED, UNGRANTED]);
    let mut both = vec![published(GRANTED), published(UNGRANTED)];
    both.sort_unstable();
    assert_eq!(
        listed(&node, &full).await,
        both,
        "a key granted both tools lists both"
    );

    // The first check: the restricted key's listing shows the granted tool and not the other.
    assert_eq!(
        listed(&node, &restricted).await,
        [published(GRANTED)],
        "a key granted one tool lists that tool only"
    );

    // The second check: the unlisted tool, called by name anyway, is refused before it leaves.
    let (status, refused) = call(&node, &restricted, UNGRANTED).await;
    assert_ne!(
        status, 200,
        "a tool the key is not granted is served: {refused}"
    );
    let refusal = message(&refused);
    assert!(
        refusal.get("error").is_some() && refusal.get("result").is_none(),
        "a tool the key is not granted is answered with an error: {refused}"
    );
    assert!(
        !refused.contains(&format!("{UNGRANTED}: grant")),
        "a refused call carried the upstream's answer: {refused}"
    );
    assert_eq!(
        upstream.calls(),
        [GRANTED, UNGRANTED],
        "a call to a tool the key is not granted reached the tool server"
    );

    // The refusal tells the caller nothing a tool that does not exist would not.
    let (absent_status, absent) = call(&node, &restricted, ABSENT).await;
    assert_eq!(
        (
            status,
            refused.replace(&published(UNGRANTED), &published(ABSENT))
        ),
        (absent_status, absent.clone()),
        "an ungranted tool is answered otherwise than a tool that does not exist"
    );

    // The granted tool is still served to the restricted key.
    let (status, body) = call(&node, &restricted, GRANTED).await;
    assert_eq!(
        status, 200,
        "the restricted key's granted tool is served: {body}"
    );
    assert_eq!(upstream.calls(), [GRANTED, UNGRANTED, GRANTED]);
}
