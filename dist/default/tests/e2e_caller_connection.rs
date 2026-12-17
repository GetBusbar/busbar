// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A caller-mode MCP server (CONNECT-EMIT, IF §12.12, E01 D7): the shipped binary serves `/mcp`
//! over one tool server, `probe`, registered with `auth: { connection: ... }` (the `caller-connection`
//! style, STYLE_CALLER: each caller presents their own connection to the server's upstream, never a
//! shared credential). With no connection held for the calling key:
//!
//! 1. `tools/call` is answered MCP 2025-11-25 `URLElicitationRequiredError` (`-32042`, HTTP 200)
//!    whose one URL-mode elicitation is core's consent address (`RF_CONNECT_URL`):
//!    `<public_url>/auth/connect?id=<opaque>`, naming nothing of the caller or the upstream;
//! 2. under IF §12.12 C1 (STYLE_CHALLENGE), an unconnected caller sends only an uncredentialed probe that the server refuses 401 (never the caller's Busbar key, and no tool call is served);
//! 3. the address, visited with another key, is core's security check (400) and begins no login,
//!    and it is spent; a fresh address visited with the same key is sent (303) to the upstream's
//!    authorization endpoint, with core's PKCE challenge and its redirect URI;
//! 4. the configured OAuth instance exchanges the code over verified TLS, core stores the grant,
//!    and only the connected caller can call the tool, including after a real binary restart over
//!    the same SQLite store, signing key, plane/instance, subject and upstream binding.

#![cfg(linked_section_tools)]

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use busbar_contract::json::{self, json, JsonContainerTrait as _, JsonValueTrait, Value};

const PROTOCOL: &str = "2026-07-28";
const DOOR: &str = "/mcp";
const SERVER: &str = "probe";
const TOOL: &str = "ping";
const DESCRIPTION: &str = "Returns the label it was given.";
/// The operator's admin token (its SHA-256 is the admin-tokens settings).
const ADMIN_TOKEN: &str = "e2e-caller-connection-admin-token";
const CLIENT_ID: &str = "busbar-e2e-caller-connection";
const ACCESS_TOKEN: &str = "alice-connected-upstream-token";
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
/// Every request that reached the upstream, head and body, byte for byte.
type Wire = Arc<Mutex<Vec<Vec<u8>>>>;

#[derive(Default)]
struct OAuth {
    pending: Option<url::Url>,
    exchanges: usize,
    /// The metadata documents (RFC 9728 protected resource, RFC 8414 authorization server) served.
    discovered: Vec<String>,
}

struct Upstream {
    port: u16,
    seen: Seen,
    /// Every request that reached the upstream, its head and body as they came on the wire.
    wire: Wire,
    /// Every bare (uncredentialed) tool-route request answered 401: its JSON-RPC method (`""` when none).
    probes: Arc<Mutex<Vec<String>>>,
    pin: String,
    ca_pem: String,
    oauth: Arc<Mutex<OAuth>>,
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
        let wire: Wire = Arc::default();
        let wired = Arc::clone(&wire);
        let probes: Arc<Mutex<Vec<String>>> = Arc::default();
        let probed = Arc::clone(&probes);
        let oauth = Arc::new(Mutex::new(OAuth::default()));
        let auth = Arc::clone(&oauth);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let state = Arc::clone(&state);
                let wired = Arc::clone(&wired);
                let probed = Arc::clone(&probed);
                let tls = Arc::clone(&tls);
                let auth = Arc::clone(&auth);
                std::thread::spawn(move || {
                    conn.set_read_timeout(Some(Duration::from_secs(20)))
                        .expect("a read timeout");
                    conn.set_write_timeout(Some(Duration::from_secs(20)))
                        .expect("a write timeout");
                    let session = rustls::ServerConnection::new(tls).expect("a TLS session");
                    serve_one(
                        rustls::StreamOwned::new(session, conn),
                        (&state, &wired, &probed),
                        &auth,
                        port,
                    );
                });
            }
        });
        Upstream {
            port,
            seen,
            wire,
            probes,
            pin,
            ca_pem: ca.pem(),
            oauth,
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}{DOOR}", self.port)
    }

    fn wire(&self) -> Vec<Vec<u8>> {
        self.wire.lock().expect("the upstream's wire").clone()
    }

    fn seen(&self) -> Vec<(String, Option<String>)> {
        self.seen.lock().expect("the upstream's requests").clone()
    }

    fn probes(&self) -> Vec<String> {
        self.probes
            .lock()
            .expect("the upstream's bare probes")
            .clone()
    }

    fn issuer(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// The browser's TLS visit uses the product crypto provider and verifies the fixture CA/name.
    fn authorize(&self, location: &str) -> String {
        use rustls_pki_types::pem::PemObject as _;

        let url = url::Url::parse(location).expect("authorization URL");
        assert_eq!(url.origin().ascii_serialization(), self.issuer());
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(
                rustls_pki_types::CertificateDer::from_pem_slice(self.ca_pem.as_bytes())
                    .expect("fixture CA"),
            )
            .expect("trusted fixture CA");
        let config = busbar_contract::crypto::tls::client_config(|b| {
            Ok(b.with_root_certificates(roots).with_no_client_auth())
        })
        .expect("browser TLS config");
        let session = rustls::ClientConnection::new(
            config,
            rustls_pki_types::ServerName::try_from("127.0.0.1").expect("server name"),
        )
        .expect("browser TLS session");
        let conn = TcpStream::connect(("127.0.0.1", self.port)).expect("authorization connection");
        conn.set_read_timeout(Some(Duration::from_secs(30)))
            .expect("browser read timeout");
        conn.set_write_timeout(Some(Duration::from_secs(30)))
            .expect("browser write timeout");
        let mut conn = rustls::StreamOwned::new(session, conn);
        write!(
            conn,
            "GET {}?{} HTTP/1.1\r\nhost: 127.0.0.1:{}\r\nconnection: close\r\n\r\n",
            url.path(),
            url.query().expect("authorization parameters"),
            self.port
        )
        .expect("browser request");
        conn.flush().expect("flush browser request");
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            conn.read_exact(&mut byte).expect("authorization response");
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).expect("authorization response headers");
        assert_eq!(head.lines().next(), Some("HTTP/1.1 303 See Other"));
        head.lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("location")
                    .then(|| value.trim().to_owned())
            })
            .expect("provider callback")
    }
}

struct Request {
    method: String,
    target: String,
    authorization: Option<String>,
    /// The request as it came: its head and its body.
    raw: Vec<u8>,
    body: Vec<u8>,
}

fn read_request(conn: &mut impl Read) -> Option<Request> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        conn.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let raw_head = head.clone();
    let head = String::from_utf8(head).ok()?;
    let mut line = head.lines().next()?.split_whitespace();
    let method = line.next()?.to_owned();
    let target = line.next()?.to_owned();
    let field = |wanted: &str| {
        head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case(wanted)
                .then(|| value.trim().to_owned())
        })
    };
    let len = field("content-length").map_or(Some(0), |len| len.parse::<usize>().ok())?;
    let mut body = vec![0; len];
    conn.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        target,
        authorization: field("authorization"),
        raw: [raw_head.as_slice(), body.as_slice()].concat(),
        body,
    })
}

fn query(url: &url::Url, name: &str) -> String {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .unwrap_or_else(|| panic!("missing OAuth parameter {name}"))
        .1
        .into_owned()
}

#[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
fn serve_one(
    mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    (seen, wire, probes): (
        &Mutex<Vec<(String, Option<String>)>>,
        &Mutex<Vec<Vec<u8>>>,
        &Mutex<Vec<String>>,
    ),
    oauth: &Mutex<OAuth>,
    port: u16,
) {
    let Some(request) = read_request(&mut conn) else {
        return;
    };
    wire.lock()
        .expect("the upstream's wire")
        .push(request.raw.clone());
    let issuer = format!("https://127.0.0.1:{port}");
    let url = url::Url::parse(&format!("{issuer}{}", request.target)).expect("request URL");
    // The metadata a discovered connection reads: the resource's (RFC 9728), naming this issuer, and the
    // issuer's (RFC 8414), naming the endpoints the configured form would otherwise state.
    if url
        .path()
        .starts_with("/.well-known/oauth-protected-resource")
    {
        assert_eq!(request.method, "GET");
        oauth
            .lock()
            .expect("OAuth state")
            .discovered
            .push(url.path().to_owned());
        let answer = json!({
            "resource": format!("{issuer}{DOOR}"),
            "authorization_servers": [issuer.clone()],
            "scopes_supported": ["tools"],
        });
        reply(&mut conn, &answer);
        return;
    }
    if url.path() == "/.well-known/oauth-authorization-server"
        || url.path() == "/.well-known/openid-configuration"
    {
        assert_eq!(request.method, "GET");
        oauth
            .lock()
            .expect("OAuth state")
            .discovered
            .push(url.path().to_owned());
        let answer = json!({
            "issuer": issuer.clone(),
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "authorization_response_iss_parameter_supported": true,
        });
        reply(&mut conn, &answer);
        return;
    }
    if url.path() == "/authorize" {
        assert_eq!(request.method, "GET");
        assert_eq!(query(&url, "response_type"), "code");
        assert_eq!(query(&url, "client_id"), CLIENT_ID);
        assert_eq!(query(&url, "resource"), format!("{issuer}{DOOR}"));
        assert_eq!(query(&url, "scope"), "tools");
        assert_eq!(query(&url, "code_challenge_method"), "S256");
        let mut callback = url::Url::parse(&query(&url, "redirect_uri")).expect("callback URI");
        assert_eq!(callback.path(), CALLBACK);
        callback
            .query_pairs_mut()
            .append_pair("state", &query(&url, "state"))
            .append_pair("code", "alice-authorized-code")
            .append_pair("iss", &issuer);
        oauth.lock().expect("OAuth state").pending = Some(url);
        write!(conn, "HTTP/1.1 303 See Other\r\nlocation: {callback}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").expect("authorization redirect");
        conn.flush().expect("flush authorization redirect");
    } else if url.path() == "/token" {
        assert_eq!(request.method, "POST");
        let mut form = url::Url::parse(&issuer).expect("issuer URL");
        form.set_query(Some(
            std::str::from_utf8(&request.body).expect("token form"),
        ));
        let mut state = oauth.lock().expect("OAuth state");
        let authorization = state
            .pending
            .take()
            .expect("an authorized, single-use code");
        assert_eq!(query(&form, "grant_type"), "authorization_code");
        assert_eq!(query(&form, "code"), "alice-authorized-code");
        for field in ["client_id", "redirect_uri", "resource"] {
            assert_eq!(query(&form, field), query(&authorization, field));
        }
        let mut digest = busbar_contract::crypto::Sha256::new();
        digest.update(query(&form, "code_verifier").as_bytes());
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.finish()),
            query(&authorization, "code_challenge"),
            "the configured auth instance redeems its PKCE verifier"
        );
        state.exchanges += 1;
        let answer = json!({"access_token": ACCESS_TOKEN, "token_type": "Bearer", "expires_in": 3600, "scope": "tools"});
        reply(&mut conn, &answer);
    } else {
        assert_eq!(url.path(), DOOR);
        assert_eq!(request.method, "POST");
        serve_tool(&mut conn, &issuer, seen, probes, request);
    }
}

fn serve_tool(
    conn: &mut impl Write,
    issuer: &str,
    seen: &Mutex<Vec<(String, Option<String>)>>,
    probes: &Mutex<Vec<String>>,
    request: Request,
) {
    // IF §12.12 C1 (STYLE_CALLER | STYLE_CHALLENGE): an unconnected caller makes one bare probe;
    // the resource server records it and refuses it with 401 and a Bearer challenge without
    // executing any tool.
    if request.authorization.is_none() {
        let probe: Value = json::parse_value(&request.body).unwrap_or_default();
        let method = probe.get("method").and_then(Value::as_str).unwrap_or("");
        probes
            .lock()
            .expect("the upstream's bare probes")
            .push(method.to_owned());
        let _ = write!(
            conn,
            "HTTP/1.1 401 Unauthorized\r\n\
             www-authenticate: Bearer resource_metadata=\"{issuer}/.well-known/oauth-protected-resource{DOOR}\", scope=\"tools\"\r\n\
             content-length: 0\r\n\
             connection: close\r\n\r\n"
        );
        let _ = conn.flush();
        return;
    }
    let req: Value = json::parse_value(&request.body).unwrap_or_default();
    let id = req.get("id").cloned().unwrap_or_default();
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    assert_eq!(
        request.authorization.as_deref(),
        Some(format!("Bearer {ACCESS_TOKEN}").as_str()),
        "the TLS tool server accepts only the connected caller's credential"
    );
    seen.lock()
        .expect("the upstream's requests")
        .push((method.clone(), request.authorization.clone()));
    let answer = match method.as_str() {
        "initialize" => json!({ "jsonrpc": "2.0", "id": id, "result": {
            "protocolVersion": PROTOCOL, "capabilities": {"tools": {}},
            "serverInfo": {"name": "connection-probe", "version": "1"}
        }}),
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
    reply(conn, &answer);
}

fn reply(conn: &mut impl Write, answer: &Value) {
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
    std::fs::create_dir_all(dir.join("plugins")).expect("plugin directory");
    common::fresh_namespace::stage(dir);
    let store = common::fresh_namespace::selection(dir).expect("the durable SQLite selection");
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
plugins: {plugins}
store: {store}
outbound:
  block_private_addresses: false
  tls:
    destinations:
      - match: "127.0.0.1"
        trust_anchors: [{ca_pem}]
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
        issuer: "{issuer}"
        resource: "{url}"
        client_id: "{CLIENT_ID}"
        redirect_uri: "http://127.0.0.1:{data}{CALLBACK}"
        authorization_endpoint: "{issuer}/authorize"
        token_endpoint: "{issuer}/token"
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
            plugins = common::plugins::trusted_config_document(&dir.join("plugins")),
            issuer = upstream.issuer(),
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
    fn restart(&mut self) {
        self.child.kill().expect("stop the first binary");
        self.child.wait().expect("reap the first binary");
        std::fs::rename(
            self.dir.join("busbar.log"),
            self.dir.join("before-restart.log"),
        )
        .expect("retain the first boot log");
        self.child = spawn(&self.dir);
        assert!(
            self.wait_ready(),
            "restarted busbar did not listen within 120s"
        );
    }

    fn wait_ready(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                panic!("busbar exited before serving ({status})");
            }
            let up = |p: u16| {
                TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], p)),
                    Duration::from_millis(300),
                )
                .is_ok()
            };
            if up(self.data) && up(self.admin) {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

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
    write_config(&dir, data, admin, upstream);
    let mut node = Node {
        child: spawn(&dir),
        dir,
        data,
        admin,
    };
    assert!(node.wait_ready(), "busbar did not listen within 120s");
    node
}

fn spawn(dir: &Path) -> Child {
    let log = std::fs::File::create(dir.join("busbar.log")).expect("the node's log");
    Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env(
            common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
            common::credentials::harness_release_key_hex(),
        )
        .env("RUST_LOG", "warn")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().expect("the node's log, twice")))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn busbar")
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

/// A visit to `url` as `bearer`: the status, the `location` it answers, and the `name=value` of the connect
/// login cookie it sets (93-auth H1: the browser sends it back on the callback).
async fn visit(url: &str, bearer: &str) -> (u16, Option<String>, String) {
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
    let jar = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or_default()
        .to_owned();
    (resp.status().as_u16(), location, jar)
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_caller_connection_a_call_with_no_connection_answers_core_s_connect_url_and_only_its_caller_begins_the_login(
) {
    let upstream = Upstream::start();
    let mut node = boot("connect", &upstream);
    let alice = mint(&node, "e2e-caller-connection-alice").await;
    let mallory = mint(&node, "e2e-caller-connection-mallory").await;

    // 1. No connection held: the call is answered with core's consent address.
    let (status, body) = call(&node, &alice).await;
    let first = connect_url(&node, status, &body);

    // 2. Only the bare C1 probe reached the tool server: no credential rode it, and the server
    //    refused it (401) before executing any tool. On HTTP the probe is the uncredentialed
    //    `tools/call` itself, so the proof is that no authenticated request was seen.
    let probes = upstream.probes();
    assert!(
        !probes.is_empty(),
        "the unconnected call made its bare C1 probe"
    );
    assert!(
        upstream.seen().is_empty(),
        "a credentialed request reached the server though no connection is held: {:?}",
        upstream.seen()
    );

    // 3. Another key visiting the address meets the security check, and the address is spent.
    let (status, location, _) = visit(&first, &mallory).await;
    assert_eq!(
        (status, location.as_deref()),
        (400, None),
        "another subject's visit begins no login"
    );
    let (status, _, _) = visit(&first, &alice).await;
    assert_eq!(status, 400, "an address opened by anyone is spent");

    // 4. A fresh address, visited by the caller it was minted for, is sent to the upstream's login.
    let (status, body) = call(&node, &alice).await;
    let second = connect_url(&node, status, &body);
    assert_ne!(first, second, "every refusal mints its own address");
    let (status, location, jar) = visit(&second, &alice).await;
    let location = location.unwrap_or_default();
    assert_eq!(
        status, 303,
        "the caller is sent to the upstream's login: {location}"
    );
    assert!(
        location.starts_with(&format!("{}/authorize?", upstream.issuer())),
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

    // 5. The browser authorizes at the configured TLS peer. The callback is public; the stored
    // single-use state, issuer and PKCE verifier establish which caller receives the grant.
    let callback = upstream.authorize(&location);
    let completed = client()
        .get(&callback)
        .header("cookie", &jar)
        .send()
        .await
        .expect("public callback");
    let status = completed.status().as_u16();
    let return_to = completed
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = completed.text().await.expect("callback body");
    assert_eq!(status, 303, "configured auth completes the login: {body}");
    assert_eq!(return_to.as_deref(), Some("/"));
    assert_eq!(upstream.oauth.lock().expect("OAuth state").exchanges, 1);
    assert_eq!(
        client()
            .get(&callback)
            .header("cookie", &jar)
            .send()
            .await
            .expect("callback replay")
            .status()
            .as_u16(),
        400
    );

    connected_call(&node, &alice).await;
    let before = upstream.seen().len();
    let (status, body) = call(&node, &mallory).await;
    connect_url(&node, status, &body);
    assert_eq!(
        upstream.seen().len(),
        before,
        "Mallory cannot borrow Alice's grant"
    );

    // 6. Neither the store nor the at-rest key nor any binding is regenerated at restart.
    node.restart();
    connected_call(&node, &alice).await;
    let before = upstream.seen().len();
    let (status, body) = call(&node, &mallory).await;
    connect_url(&node, status, &body);
    assert_eq!(
        upstream.seen().len(),
        before,
        "restart preserves caller isolation"
    );
    assert_eq!(
        client()
            .get(&callback)
            .header("cookie", &jar)
            .send()
            .await
            .expect("replay after restart")
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        upstream.oauth.lock().expect("OAuth state").exchanges,
        1,
        "the durable caller grant is reused without another token exchange"
    );
    let seen = upstream.seen();
    assert_eq!(
        seen.iter()
            .filter(|(method, _)| method == "tools/call")
            .count(),
        2
    );
    for (method, authorization) in seen {
        assert_eq!(
            authorization.as_deref(),
            Some(format!("Bearer {ACCESS_TOKEN}").as_str()),
            "every {method} uses the connected caller's grant"
        );
    }
}

async fn connected_call(node: &Node, bearer: &str) {
    let (status, body) = call(node, bearer).await;
    assert_eq!(status, 200, "connected call: {body}");
    let answer: Value = json::parse_value(body.as_bytes()).expect("connected JSON-RPC response");
    assert!(answer.get("error").is_none(), "connected call: {body}");
    assert_eq!(answer["result"]["isError"].as_bool(), Some(false), "{body}");
    assert_eq!(
        answer["result"]["content"][0]["text"].as_str(),
        Some(TOOL),
        "{body}"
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
    let (status, location, _) = visit(&address, &stranger).await;
    assert_eq!(
        (status, location.as_deref()),
        (401, None),
        "a key bound to another audience is not admitted on the connect route"
    );
    let (status, location, _) = visit(&address, &alice).await;
    assert_eq!(
        status, 303,
        "the refused visit left the address unspent for its caller: {location:?}"
    );

    // 93-auth H1: the upstream callback completes only in the browser that began the login. A victim's browser
    // (no connect cookie) finishing a login the caller began is refused before any code is redeemed.
    let callback = upstream.authorize(&location.unwrap_or_default());
    let forged = client()
        .get(&callback)
        .send()
        .await
        .expect("cookieless callback");
    assert_eq!(
        forged.status().as_u16(),
        400,
        "a callback without the login's cookie is refused"
    );
    assert_eq!(
        upstream.oauth.lock().expect("OAuth state").exchanges,
        0,
        "and redeems no code"
    );
}

/// Whether `raw` carries any 16-byte run of `key` (the whole key when it is shorter).
fn carries(raw: &[u8], key: &[u8]) -> bool {
    let run = key.len().min(16);
    key.windows(run)
        .any(|piece| raw.windows(run).any(|seen| seen == piece))
}

/// R3 REVIEW (1): the caller-connection server is sent the connection's grant, and no request that
/// reaches the upstream (tool calls, discovery, the token exchange) carries any run of the caller's
/// Busbar key, before or after the connection is made.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_caller_connection_the_upstream_sees_the_connection_grant_and_never_the_callers_busbar_key(
) {
    let upstream = Upstream::start();
    let node = boot("connect-no-leak", &upstream);
    let alice = mint(&node, "e2e-caller-connection-alice").await;

    let (status, body) = call(&node, &alice).await;
    let address = connect_url(&node, status, &body);
    let (status, location, jar) = visit(&address, &alice).await;
    let location = location.unwrap_or_default();
    assert_eq!(
        status, 303,
        "alice is sent to the upstream's login: {location}"
    );
    let callback = upstream.authorize(&location);
    let completed = client()
        .get(&callback)
        .header("cookie", &jar)
        .send()
        .await
        .expect("public callback");
    assert_eq!(completed.status().as_u16(), 303, "the login completes");
    connected_call(&node, &alice).await;

    let seen = upstream.seen();
    assert!(
        seen.iter().any(|(method, _)| method == "tools/call"),
        "the connected call reached the server"
    );
    for (method, authorization) in &seen {
        assert_eq!(
            authorization.as_deref(),
            Some(format!("Bearer {ACCESS_TOKEN}").as_str()),
            "`{method}` carries the connection's grant, nothing else"
        );
    }
    let wire = upstream.wire();
    assert!(!wire.is_empty(), "the upstream saw the exchange");
    for (n, raw) in wire.iter().enumerate() {
        assert!(
            !carries(raw, alice.as_bytes()),
            "request {n} to the upstream carries the caller's Busbar key"
        );
    }
}

/// [`boot`] with the `connection` form in its DISCOVERED shape: `issuer` (the pin), `resource`,
/// `client_id`, `redirect_uri` and `scopes`, and no `authorization_endpoint` or `token_endpoint`.
fn boot_discovering(tag: &str, upstream: &Upstream) -> Node {
    let dir = fixture_dir(tag);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let cfg = write_config(&dir, data, admin, upstream);
    let written = std::fs::read_to_string(&cfg).expect("read config.yaml");
    let discovered: String = written
        .lines()
        .filter(|line| {
            let key = line.trim_start();
            !key.starts_with("authorization_endpoint:") && !key.starts_with("token_endpoint:")
        })
        .map(|line| format!("{line}\n"))
        .collect();
    assert_ne!(written, discovered, "the configured endpoints were written");
    std::fs::write(&cfg, discovered).expect("write the discovered form");
    let mut node = Node {
        child: spawn(&dir),
        dir,
        data,
        admin,
    };
    assert!(node.wait_ready(), "busbar did not listen within 120s");
    node
}

/// PROM-614b5425c8e289b1 ("Authorize, callback, discover, refresh and revoke upstream connections
/// with caller-bound state and PKCE"), the DISCOVER clause: a tool server whose `connection` states
/// only its issuer (the pin) and resource, no endpoint, finds its authorization server from the
/// upstream's own metadata (the RFC 9728 protected-resource document naming the issuer, then the
/// issuer's RFC 8414 document naming its endpoints). The caller is sent to the DISCOVERED
/// authorization endpoint with core's PKCE challenge, the code is redeemed at the discovered token
/// endpoint, and the connected caller's call is served with the upstream grant.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_caller_connection_a_discovered_connection_finds_its_endpoints_from_upstream_metadata()
{
    let upstream = Upstream::start();
    let node = boot_discovering("connect-discovered", &upstream);
    let alice = mint(&node, "e2e-caller-connection-discovered").await;

    let (status, body) = call(&node, &alice).await;
    let address = connect_url(&node, status, &body);
    let (status, location, jar) = visit(&address, &alice).await;
    let location = location.unwrap_or_default();
    assert_eq!(
        status, 303,
        "the caller is sent to the discovered login: {location}"
    );
    assert!(
        location.starts_with(&format!("{}/authorize?", upstream.issuer())),
        "the authorization endpoint the issuer's metadata names: {location}"
    );
    assert!(
        location.contains("code_challenge="),
        "with core's PKCE challenge: {location}"
    );
    let discovered = upstream
        .oauth
        .lock()
        .expect("OAuth state")
        .discovered
        .clone();
    assert!(
        discovered
            .iter()
            .any(|path| path == "/.well-known/oauth-authorization-server"
                || path == "/.well-known/openid-configuration"),
        "the authorization server's metadata was read from the upstream: {discovered:?}"
    );

    let callback = upstream.authorize(&location);
    let completed = client()
        .get(&callback)
        .header("cookie", &jar)
        .send()
        .await
        .expect("public callback");
    let status = completed.status().as_u16();
    let body = completed.text().await.expect("callback body");
    assert_eq!(status, 303, "the discovered login completes: {body}");
    assert_eq!(
        upstream.oauth.lock().expect("OAuth state").exchanges,
        1,
        "the code is redeemed at the discovered token endpoint"
    );
    connected_call(&node, &alice).await;
}
