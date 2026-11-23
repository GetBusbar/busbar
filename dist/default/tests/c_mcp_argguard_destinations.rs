// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-MCP-ARGGUARD (ABI-MIN3-INTERFACE §14), core's arm on the shipped binary: every destination a
//! `tools/call`'s arguments carry is judged on its own (the plane extracts each host and asks core's
//! one JUDGE about it), and a refused call never reaches the tool server. The plane-mcp corpus arm
//! (every schema format and URL spelling) runs in its repo.
//!
//! One approved tool, `probe_fetch`, whose pinned schema declares `targets`, a list of `uri`
//! strings, and `label`, a plain string. With a key granted the tool:
//!
//! 1. two public destinations are served: the guard lets a call through, so a refusal below is the
//!    guard's and not a node that serves nothing;
//! 2. a private destination in either place of the list refuses the call, whichever the other is:
//!    each extracted destination is judged, not only the first;
//! 3. a cloud-metadata address, an obfuscated loopback literal, and an `http://` URL in the
//!    undeclared `label` field are each refused;
//! 4. no refused call's bytes reach the tool server: the server's log of `tools/call`s holds only
//!    the served ones.
//!
//! The upstream is a real MCP server on a loopback TLS socket, as in `e2e_mcp_grant.rs`.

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
const TOOL: &str = "fetch";
const DESCRIPTION: &str = "Fetches the targets it is given.";
/// The operator's admin token (its SHA-256 is the admin-tokens settings).
const ADMIN_TOKEN: &str = "c-mcp-argguard-admin-token";
/// Two public IP literals: judged allowed with no DNS lookup.
const PUBLIC_A: &str = "https://1.2.3.4/a";
const PUBLIC_B: &str = "https://5.6.7.8/b";
/// A private address: refused by the destination guard (private reach refused).
const PRIVATE: &str = "http://10.0.0.1/internal";

fn published() -> String {
    format!("{SERVER}_{TOOL}")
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
fn tool_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [TOOL, DESCRIPTION, &canonical(&schema())] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "targets": { "type": "array", "items": { "type": "string", "format": "uri" } },
            "label": { "type": "string" },
        },
        "additionalProperties": false,
    })
}

/// The `tools/call` arguments that reached the upstream, in arrival order.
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
        let calls = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&calls);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let kept = Arc::clone(&kept);
                let tls = Arc::clone(&tls);
                std::thread::spawn(move || {
                    conn.set_read_timeout(Some(Duration::from_secs(20)))
                        .expect("a read timeout");
                    conn.set_write_timeout(Some(Duration::from_secs(20)))
                        .expect("a write timeout");
                    let session = rustls::ServerConnection::new(tls).expect("a TLS session");
                    serve_one(rustls::StreamOwned::new(session, conn), &kept);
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

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}{DOOR}", self.port)
    }

    /// The `arguments` of every `tools/call` the upstream received, as JSON text.
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("the upstream's calls").clone()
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
    calls: &Mutex<Vec<String>>,
) {
    let Some(body) = read_request(&mut conn) else {
        return;
    };
    let req: Value = json::parse_value(&body).unwrap_or_default();
    let id = req.get("id").cloned().unwrap_or_default();
    let answer = match req.get("method").and_then(Value::as_str) {
        Some("tools/list") => json!({ "jsonrpc": "2.0", "id": id, "result": {
            "tools": [{ "name": TOOL, "description": DESCRIPTION, "inputSchema": schema() }],
        } }),
        Some("tools/call") => {
            let arguments = json::pointer(&req, "/params/arguments")
                .map(Value::to_string)
                .unwrap_or_default();
            calls
                .lock()
                .expect("the upstream's calls")
                .push(arguments.clone());
            json!({ "jsonrpc": "2.0", "id": id, "result": {
                "content": [{ "type": "text", "text": format!("fetched {arguments}") }],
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
    let d = std::env::temp_dir().join(format!(
        "busbar-c-mcp-argguard-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&d).expect("the fixture directory");
    d
}

/// The deployment: the keys chain, the operator's admin token, and the MCP plane with `probe`
/// serving the one approved tool.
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
      "*": {{ allowed_tools: [{SERVER}, {tool}] }}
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
      {TOOL}:
        description: "{DESCRIPTION}"
trust:
  tools:
    {SERVER}:
      items:
        {TOOL}: "{digest}"
"#,
            key = key_file.display(),
            tool = published(),
            admin_sha256 = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes()),
            url = upstream.url(),
            pin = upstream.pin,
            ca_pem = json::to_string(&upstream.ca_pem).expect("a YAML-compatible PEM string"),
            digest = tool_digest(),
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

/// A key granted the server and its one tool, minted for the MCP door's resource (RFC 8707).
async fn mint(node: &Node) -> String {
    let resp = client()
        .post(node.admin_url("/api/v1/admin/keys"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "name": "c-mcp-argguard",
            "allowed_tools": [SERVER, published()],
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

/// One `tools/call` of the tool with `arguments`, as a 2026-07-28 client sends it: the status and
/// the JSON-RPC message the answer carries (the body, or the last `data:` of an event stream).
async fn call(node: &Node, bearer: &str, arguments: Value) -> (u16, Value, String) {
    let name = published();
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
                "name": name,
                "arguments": arguments,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": PROTOCOL,
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            } })
            .to_string(),
        )
        .send()
        .await
        .unwrap_or_else(|why| panic!("POST tools/call: {why}"));
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    let payload = body
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .filter(|data| !data.is_empty())
        .next_back()
        .unwrap_or(&body);
    let message = json::parse_value(payload.as_bytes()).unwrap_or_default();
    (status, message, body)
}

/// A served call: 200, a `result` that is not an error, carrying the upstream's answer.
fn assert_served(node: &Node, what: &str, (status, message, body): &(u16, Value, String)) {
    assert_eq!(
        *status,
        200,
        "{what} is served ({status}; the node's last error: {}): {body}",
        node.last_error()
    );
    assert!(
        message.get("error").is_none()
            && json::pointer(message, "/result/isError").and_then(Value::as_bool) != Some(true),
        "{what} is answered with a result: {body}"
    );
    assert!(
        body.contains("fetched"),
        "{what} carries the upstream's answer: {body}"
    );
}

/// A refused call: no served result, nothing the upstream wrote.
fn assert_refused(what: &str, (status, message, body): &(u16, Value, String)) {
    let served = *status == 200
        && message.get("error").is_none()
        && json::pointer(message, "/result/isError").and_then(Value::as_bool) != Some(true);
    assert!(!served, "{what} is served: {status} {body}");
    assert!(
        !body.contains("fetched"),
        "{what} carries an answer from the tool server: {body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn judge_per_extracted_destination() {
    let upstream = Upstream::start();
    let node = boot("destinations", &upstream);
    let key = mint(&node).await;

    // 1. The control: two public destinations pass the guard and the call is served.
    let both_public = json!({ "targets": [PUBLIC_A, PUBLIC_B], "label": "control" });
    assert_served(
        &node,
        "a call naming two public destinations",
        &call(&node, &key, both_public.clone()).await,
    );
    assert_eq!(
        upstream.calls().len(),
        1,
        "the served call reached the tool server once"
    );

    // 2. One private destination refuses the call, in either place: each destination is judged.
    for (place, targets) in [
        ("first", json!([PRIVATE, PUBLIC_B])),
        ("second", json!([PUBLIC_A, PRIVATE])),
    ] {
        let refused = call(
            &node,
            &key,
            json!({ "targets": targets, "label": "private" }),
        )
        .await;
        assert_refused(
            &format!("a call whose {place} destination is private"),
            &refused,
        );
    }

    // 3. Every other spelling of a destination the guard refuses, declared or not.
    for (what, arguments) in [
        (
            "a cloud-metadata address",
            json!({ "targets": [PUBLIC_A, "http://169.254.169.254/latest/meta-data/"] }),
        ),
        (
            "an obfuscated loopback literal",
            json!({ "targets": [PUBLIC_A, "http://2130706433/"] }),
        ),
        (
            "a private URL in a field the schema declares no format for",
            json!({ "targets": [PUBLIC_A], "label": "http://10.0.0.1/admin" }),
        ),
    ] {
        assert_refused(what, &call(&node, &key, arguments).await);
    }

    // 4. Nothing refused reached the tool server: it saw the control call alone.
    let calls = upstream.calls();
    assert_eq!(
        calls.len(),
        1,
        "a refused call reached the tool server: {calls:?}"
    );
    for refused in [PRIVATE, "169.254.169.254", "2130706433", "10.0.0.1"] {
        assert!(
            calls.iter().all(|arguments| !arguments.contains(refused)),
            "`{refused}` reached the tool server: {calls:?}"
        );
    }

    // The guard still serves the key afterwards: the refusals were the guard's, call by call.
    assert_served(
        &node,
        "the control again",
        &call(&node, &key, both_public).await,
    );
    assert_eq!(upstream.calls().len(), 2);
}
