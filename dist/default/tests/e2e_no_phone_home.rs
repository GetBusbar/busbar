// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SITE'S PROMISE, PROVEN ON THE REAL BINARY: one self-contained glibc binary, no runtime and
//! no sidecar, deployable in an air gap, and the engine never phones home.
//!
//! Three cases, each a real boot of the product binary with all five planes (LLM, MCP, A2A,
//! decisions, streaming) configured against loopback stubs:
//!
//! 1. AIR GAP. The engine runs inside a user + network namespace whose only interface is
//!    loopback. It boots, `/healthz` answers 200, one request per plane is served by its stub, the
//!    log holds no ERROR line and no line about a host it could not reach, no DNS question reaches
//!    the resolver the namespace holds, and SIGTERM ends it cleanly. If the machine cannot make the
//!    namespace the case FAILS with the machine's reason: it is never skipped.
//! 2. NO UNASKED DIAL. Outside the namespace, with the same config: through boot, 60 requests and
//!    an idle minute, every connection the engine holds is to an address the config names, and a
//!    listening catch-all stub that no config line names records zero connections. The engine takes
//!    no clock a test can supply, so the idle minute is the real 60 s wait: an outbound dial a
//!    background timer would make (a version check, telemetry, a refresh) fires on the engine's own
//!    clock, and the only way to see it is to let that clock run. The held-connection sampler reads
//!    the engine's own socket table (`/proc/<pid>/net/{tcp,tcp6,udp,udp6}`) every few ms.
//! 3. SELF-CONTAINED. The binary's dynamic dependencies are the C library family only (the
//!    machine's own loader listing, `ldd`), and a booted engine has no child process.
//!
//! The red proof of case 2: the same run with ONE extra provider, in the serving pool, that the
//! config points at the catch-all. The detector must then fail (`RED_PROOF` below states which
//! commit carries it).

#![cfg(target_os = "linux")]

#[path = "common/no_phone_home.rs"]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonValueTrait as _, Value};

/// Set in the environment of the namespaced re-execution of case 1.
const INSIDE: &str = "BUSBAR_E2E_NO_PHONE_HOME_INSIDE";
/// Where the namespaced run writes why it failed (its stderr is not always carried back).
const REPORT: &str = "BUSBAR_E2E_NO_PHONE_HOME_REPORT";

/// The red proof of case 2: when true the config adds one provider pointed at the catch-all.
const RED_PROOF: bool = false;

const ADMIN_TOKEN: &str = "e2e-no-phone-home-admin";

const TOOL_DIGEST: &str = "sha256:7939d1408e8fc1ac98025ed864c53703091d173e733b1d5c6156f14732da75b0";
const TOOL_DESCRIPTION: &str = "Returns the label it was given.";
const MCP_PROTOCOL: &str = "2026-07-28";

const DECISIONS_REQUEST: &str = "{\"model\":\"jev-1\",\"state\":{\"amount\":7}}";
const DECISIONS_ANSWER: &str =
    "{\"request_id\":\"req_e2e\",\"usage\":{\"units\":1},\"answers\":{\"decision\":\"approve\"}}";
const REALTIME_BODY: &str = "{\"session\":{\"type\":\"realtime\",\"model\":\"voice-model\"}}";

// ---------------------------------------------------------------------------------------------
// The stubs.
// ---------------------------------------------------------------------------------------------

/// What every stub saw: one `METHOD path [rpc method]` key per request.
type Seen = Arc<Mutex<BTreeMap<String, usize>>>;

/// One loopback server answering for the five planes (the config names exactly this address).
struct Far {
    port: u16,
    seen: Seen,
    /// The MCP server, on its own TLS port (its approval needs an authenticity root).
    mcp: McpTls,
}

fn http_json(conn: &mut std::net::TcpStream, body: &Value) {
    common::upstream::respond(conn, 200, &body.to_string());
}

/// The A2A agent's out-of-band root: an unpinned agent is never sighted, never approved and never served
/// (docs/a2a.md), so the stub signs its card and the config pins it `jws_issuer_key` under this key.
fn agent_root() -> SigningKey {
    SigningKey::from_seed(&[11; 32]).expect("an Ed25519 seed")
}

/// `trust.agents.probe.root.key`: the root's Ed25519 SubjectPublicKeyInfo (RFC 8410), standard base64.
fn agent_root_spki() -> String {
    const SPKI_HEAD: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    STANDARD.encode([&SPKI_HEAD[..], &agent_root().verifying_key().to_bytes()[..]].concat())
}

/// The agent's card, signed by [`agent_root`] (a JWS over the card without its `signatures`).
fn agent_card() -> Value {
    let mut card = json!({
        "name": "e2e agent",
        "description": "answers one message",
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
    let protected = URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "e2e-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(agent_root().sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

impl Far {
    fn start() -> Far {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the far stub");
        let port = listener.local_addr().unwrap().port();
        let seen: Seen = Arc::default();
        let mcp = McpTls::start(Arc::clone(&seen));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or("");
                    let mut parts = line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let raw_path = parts.next().unwrap_or("");
                    let path = format!("/{}", raw_path.trim_start_matches('/'));
                    let rpc: Value = busbar_contract::json::parse_value(&body).unwrap_or_default();
                    let rpc_method = rpc["method"].as_str().unwrap_or("").to_string();
                    let id = rpc["id"].clone();
                    let key = if rpc_method.is_empty() {
                        format!("{method} {path}")
                    } else {
                        format!("{method} {path} {rpc_method}")
                    };
                    *log.lock().unwrap().entry(key).or_default() += 1;
                    if method == "GET" && path.ends_with("/.well-known/agent-card.json") {
                        return http_json(&mut conn, &agent_card());
                    }
                    match (method, path.as_str(), rpc_method.as_str()) {
                        ("POST", "/v1/chat/completions", _) => http_json(
                            &mut conn,
                            &json!({
                                "id": "chatcmpl-e2e", "object": "chat.completion",
                                "created": 1, "model": "test-model",
                                "choices": [{"index": 0, "finish_reason": "stop",
                                    "message": {"role": "assistant", "content": "pong"}}],
                                "usage": {"prompt_tokens": 1, "completion_tokens": 1,
                                    "total_tokens": 2},
                            }),
                        ),
                        ("POST", "/mcp", "tools/list") => http_json(
                            &mut conn,
                            &json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [{
                                "name": "ping", "description": TOOL_DESCRIPTION,
                                "inputSchema": {"type": "object",
                                    "properties": {"label": {"type": "string"}},
                                    "additionalProperties": false},
                            }]}}),
                        ),
                        ("POST", "/mcp", "tools/call") => http_json(
                            &mut conn,
                            &json!({"jsonrpc": "2.0", "id": id, "result": {
                                "content": [{"type": "text", "text": "ping: e2e"}],
                                "isError": false}}),
                        ),
                        ("POST", _, "SendMessage") => http_json(
                            &mut conn,
                            &json!({"jsonrpc": "2.0", "id": id, "result": {"message": {
                                "messageId": "agent-reply-1", "role": "ROLE_AGENT",
                                "parts": [{"text": "entry posted"}]}}}),
                        ),
                        ("POST", "/v1/systemone", _) => {
                            common::upstream::respond(&mut conn, 200, &DECISIONS_ANSWER);
                        }
                        ("POST", "/v1/realtime/client_secrets", _) => http_json(
                            &mut conn,
                            // A GA mint the plane accepts (D9105): an unexpired secret and the
                            // provider's own session (id + object), never a nested client_secret.
                            &json!({
                                "value": "ek_e2e_0001",
                                "expires_at": std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map_or(0, |since| since.as_secs())
                                    + 3_600,
                                "session": {
                                    "id": "sess_e2e_0001",
                                    "object": "realtime.session",
                                    "type": "realtime",
                                    "model": "voice-model"
                                }
                            }),
                        ),
                        _ => common::upstream::respond(&mut conn, 404, &"{}"),
                    }
                });
            }
        });
        Far { port, seen, mcp }
    }
}

/// The MCP server `probe` over TLS at `127.0.0.1`: an MCP tool is approved only under an authenticity root
/// (docs/configuration.md `trust`), so the config holds its leaf to `tls.pin_spki` under its own CA and
/// approves `ping` at its digest in `trust.tools.probe.items`. Each request is logged in the far stub's
/// `seen` as the plaintext ones are; one request per connection.
struct McpTls {
    port: u16,
    /// `tls.pin_spki`: the SHA-256 of the leaf's SubjectPublicKeyInfo, hex.
    pin: String,
    ca_pem: String,
}

impl McpTls {
    fn start(seen: Seen) -> McpTls {
        use busbar_contract::crypto::testing::rcgen::{
            BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData as _,
        };
        let ca_key = KeyPair::generate().expect("a CA key");
        let mut ca_params = CertificateParams::new(Vec::new()).expect("CA parameters");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("the CA certificate");
        let issuer = Issuer::new(ca_params, ca_key);
        let key = KeyPair::generate().expect("the server key");
        let leaf = CertificateParams::new(vec!["127.0.0.1".into()])
            .expect("the server SAN")
            .signed_by(&key, &issuer)
            .expect("the server certificate");
        let pin = {
            let mut h = busbar_contract::crypto::Sha256::new();
            h.update(&key.subject_public_key_info());
            hex::encode(h.finish())
        };
        let tls = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(key.serialize_der())
                    .expect("the server key DER"),
            )
        })
        .expect("the server TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the MCP server");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (seen, tls) = (Arc::clone(&seen), Arc::clone(&tls));
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
                    let Ok(session) = rustls::ServerConnection::new(tls) else {
                        return;
                    };
                    mcp_serve(rustls::StreamOwned::new(session, conn), &seen);
                });
            }
        });
        McpTls {
            port,
            pin,
            ca_pem: ca.pem(),
        }
    }
}

/// `ping`'s input schema (serde_json's map is sorted: `to_string` is its canonical form).
fn tool_schema() -> Value {
    json!({"type": "object",
        "properties": {"label": {"type": "string"}},
        "additionalProperties": false})
}

/// One MCP request over TLS: `tools/list` lists `ping`, `tools/call` answers it.
fn mcp_serve(mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>, seen: &Seen) {
    use std::io::{Read as _, Write as _};
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if conn.read_exact(&mut byte).is_err() {
            return;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let line = head.lines().next().unwrap_or("").to_owned();
    let len = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    if conn.read_exact(&mut body).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let rpc: Value = busbar_contract::json::parse_value(&body).unwrap_or_default();
    let rpc_method = rpc["method"].as_str().unwrap_or("").to_string();
    let id = rpc["id"].clone();
    *seen
        .lock()
        .unwrap()
        .entry(format!("{method} {path} {rpc_method}"))
        .or_default() += 1;
    let answer = match rpc_method.as_str() {
        "tools/list" => json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [{
            "name": "ping", "description": TOOL_DESCRIPTION, "inputSchema": tool_schema(),
        }]}}),
        "tools/call" => json!({"jsonrpc": "2.0", "id": id, "result": {
            "content": [{"type": "text", "text": "ping: e2e"}], "isError": false}}),
        other => json!({"jsonrpc": "2.0", "id": id, "error": {
            "code": -32601, "message": format!("unknown method {other:?}")}}),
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

/// The catch-all: no configuration line names it, and it must record zero connections. (In the
/// red proof one provider is pointed at it, and the count must then be above zero.)
struct CatchAll {
    port: u16,
    connections: Arc<AtomicUsize>,
}

impl CatchAll {
    fn start() -> CatchAll {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the catch-all stub");
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&connections);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let mut conn = conn;
                std::thread::spawn(move || {
                    let _ = common::upstream::read_request(&mut conn);
                    common::upstream::respond(&mut conn, 503, &"{}");
                });
            }
        });
        CatchAll { port, connections }
    }

    fn count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------------------------
// The socket sampler (the engine's own socket table).
// ---------------------------------------------------------------------------------------------

fn v4(hex: &str) -> Option<Ipv4Addr> {
    u32::from_str_radix(hex, 16)
        .ok()
        .map(|n| Ipv4Addr::from(n.swap_bytes()))
}

fn v6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for group in 0..4 {
        let word = u32::from_str_radix(&hex[group * 8..group * 8 + 8], 16).ok()?;
        octets[group * 4..group * 4 + 4].copy_from_slice(&word.swap_bytes().to_be_bytes());
    }
    Some(Ipv6Addr::from(octets))
}

/// `ip:port` as text from a `/proc/net` address column, IPv4-mapped IPv6 shown as IPv4.
fn endpoint(column: &str) -> Option<(String, u16)> {
    let (ip, port) = column.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if ip.len() == 8 {
        v4(ip)?.to_string()
    } else {
        v6(ip)?.to_canonical().to_string()
    };
    Some((ip, port))
}

/// Every connection the process holds that it did not accept: `proto local->remote`, with the
/// remote as `ip:port`. A listener, and a socket on one of `own` ports (an accepted connection),
/// are not outbound.
fn held_connections(pid: u32, own: &[u16]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return found;
    };
    let inodes: BTreeSet<String> = fds
        .flatten()
        .filter_map(|fd| std::fs::read_link(fd.path()).ok())
        .filter_map(|link| {
            link.to_string_lossy()
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .map(str::to_string)
        })
        .collect();
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")) else {
            continue;
        };
        for row in text.lines().skip(1) {
            let cols: Vec<&str> = row.split_whitespace().collect();
            if cols.len() < 10 || !inodes.contains(cols[9]) {
                continue;
            }
            let (Some((_, local_port)), Some((remote_ip, remote_port))) =
                (endpoint(cols[1]), endpoint(cols[2]))
            else {
                continue;
            };
            let listener = if table.starts_with("tcp") {
                cols[3] == "0A"
            } else {
                remote_port == 0
            };
            if listener || own.contains(&local_port) {
                continue;
            }
            found.insert(format!("{table} {remote_ip}:{remote_port}"));
        }
    }
    found
}

/// Every pid whose parent is `pid`, transitively.
fn descendants(pid: u32) -> Vec<String> {
    let mut parent_of: BTreeMap<u32, (u32, String)> = BTreeMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(child) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
                continue;
            };
            let comm = stat[open + 1..close].to_string();
            let ppid = stat[close + 1..]
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.parse::<u32>().ok());
            if let Some(ppid) = ppid {
                parent_of.insert(child, (ppid, comm));
            }
        }
    }
    let mut out = Vec::new();
    let mut frontier = vec![pid];
    while let Some(next) = frontier.pop() {
        for (child, (ppid, comm)) in &parent_of {
            if *ppid == next {
                out.push(format!("{child} {comm}"));
                frontier.push(*child);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// The scenario: one boot, every plane configured, requests, shutdown.
// ---------------------------------------------------------------------------------------------

struct Options {
    /// Requests per plane (five planes).
    per_plane: usize,
    /// The wait after the requests, with the sampler still running.
    idle: Duration,
    /// Sample the engine's socket table throughout.
    sample: bool,
    /// Add one provider, in the serving pool, that the config points at the catch-all.
    point_at_catch_all: bool,
}

struct Report {
    log: String,
    exit_ok: bool,
    exit_text: String,
    held: BTreeSet<String>,
    samples: usize,
    children_after_boot: Vec<String>,
    children_at_end: Vec<String>,
    far: BTreeMap<String, usize>,
    catch_all: usize,
    named: BTreeSet<String>,
    unserved: Vec<String>,
}

/// A temp directory of this process alone for the port claims and the deployment: a shared
/// one may hold files an earlier namespaced (root) run left, which this user cannot open.
fn private_tmp() {
    let dir = std::env::temp_dir().join(format!("busbar-e2e-nph-own-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("this process's temp directory");
    std::env::set_var("TMPDIR", &dir);
}

fn work_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-e2e-no-phone-home-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_config(dir: &Path, far: &Far, catch: Option<u16>, (data, admin): (u16, u16)) -> PathBuf {
    let (mcp, far) = (&far.mcp, far.port);
    let mut catalog = format!(
        "rt:\n  protocol: openai\n  base_url: \"http://127.0.0.1:{far}\"\n  error_map: {{}}\n\
         voice:\n  protocol: openai_realtime\n  base_url: \"http://127.0.0.1:{far}\"\n\
         typesafe:\n  protocol: jev\n  base_url: \"http://127.0.0.1:{far}\"\n"
    );
    let mut keyed = String::from(
        "  rt:\n    api_key: none\n    allow_private: true\n  voice:\n    api_key: none\n    allow_private: true\n  \
         typesafe:\n    api_key: { env: MOCK_KEY }\n    auth: bearer\n    allow_private: true\n",
    );
    let mut models = String::from("    test-model:\n      provider: rt\n");
    let mut red_pool = String::new();
    if let Some(catch) = catch {
        catalog.push_str(&format!(
            "extra:\n  protocol: openai\n  base_url: \"http://127.0.0.1:{catch}\"\n  error_map: {{}}\n"
        ));
        keyed.push_str("  extra:\n    api_key: none\n    allow_private: true\n");
        models.push_str("    m-extra:\n      provider: extra\n");
        red_pool.push_str("  red:\n    members:\n      - { model: m-extra }\n");
    }
    std::fs::write(dir.join("providers.yaml"), catalog).unwrap();
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{module: memory}}
public_url: "http://127.0.0.1:{data}"
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_sha}" }}
auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
{keyed}pools:
  models:
{models}  insecure_transport: {{ accept: plaintext, reason: "loopback stub" }}
  e2e:
    members:
      - {{ model: test-model }}
{red_pool}tools:
  format: 2
  canonical_uri: "http://127.0.0.1:{data}/mcp"
  resource:
    authorization_servers: ["http://127.0.0.1:{admin}"]
  servers:
    probe:
      url: "https://127.0.0.1:{mcp_port}/mcp"
      tls:
        trust: {mcp_ca}
        pin_spki: ["{mcp_pin}"]
      core_upstream: true
      allow_private: true
      pin:
        mechanism: cert_spki
      tools_allow:
        ping:
          description: "{TOOL_DESCRIPTION}"
agents:
  format: 2
  insecure_transport: {{ accept: plaintext, reason: "loopback stub" }}
  agents:
    probe:
      url: "http://127.0.0.1:{far}/a2a"
      allow_private: true
      pin: jws_issuer_key
streams:
  models:
    voice-model:
      provider: voice
  session:
    model: voice-model
  context_window_tokens: 16384
  insecure_transport: {{ accept: plaintext, reason: "loopback stub" }}
decisions:
  insecure_transport: {{ accept: plaintext, reason: "loopback stub" }}
  catalog:
    jev-1:
      description: "Busbar Decisions no-phone-home fixture (not a provider model)"
      release_date: "2026-11-09"
  models:
    jev-1:
      provider: typesafe
  rate_card:
    jev-1: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}
trust:
  agents:
    probe:
      root: {{ mechanism: jws_issuer_key, key: "{agent_root}" }}
  tools:
    probe:
      items:
        ping: "{TOOL_DIGEST}"
"#,
            agent_root = agent_root_spki(),
            mcp_port = mcp.port,
            mcp_pin = mcp.pin,
            mcp_ca = busbar_contract::json::to_string(&mcp.ca_pem)
                .expect("a YAML-compatible PEM string"),
            admin_sha = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes()),
            signing = dir.join("signing.key").display(),
        ),
    )
    .unwrap();
    config
}

fn spawn_busbar(
    dir: &Path,
    config: &Path,
    log: std::fs::File,
    log_err: std::fs::File,
) -> common::boot::Reap {
    let mut cmd = Command::new(common::boot::exe());
    cmd.env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "k")
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        .env("RUST_LOG", "info")
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(log_err);
    for proxy in [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        cmd.env_remove(proxy);
    }
    common::boot::Reap(cmd.spawn().expect("spawn busbar"))
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("client")
}

async fn send(
    client: &reqwest::Client,
    method: &str,
    url: &str,
    bearer: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut req = client
        .request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), url)
        .bearer_auth(bearer)
        .header("content-type", "application/json");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    match req.body(body.to_string()).send().await {
        Ok(resp) => (
            resp.status().as_u16(),
            resp.text().await.unwrap_or_default(),
        ),
        Err(why) => (0, format!("{method} {url}: {why}")),
    }
}

/// One request per plane, `n` times, as one caller; what was not served (200) is returned.
async fn drive((data, admin): (u16, u16), n: usize, red: bool) -> Vec<String> {
    let c = client();
    let mut failures = Vec::new();
    let admin_url = |p: &str| format!("http://127.0.0.1:{admin}/api/v1/admin{p}");
    let mint = |spec: Value| {
        let c = c.clone();
        let url = admin_url("/keys");
        async move {
            let (status, body) = send(&c, "POST", &url, ADMIN_TOKEN, &[], &spec.to_string()).await;
            let token = busbar_contract::json::parse_value(body.as_bytes())
                .ok()
                .and_then(|v| v["token"].as_str().map(str::to_string));
            (status, body, token)
        }
    };
    let (status, body, plain) = mint(json!({
        "name": "e2e-plain",
        "allowed_pools": ["*"],
        "allowed_tools": ["*"],
        "allowed_streams": ["*"],
        "allowed_decisions": ["*"],
        "allowed_agents": ["*"],
    }))
    .await;
    let Some(plain) = plain else {
        return vec![format!("mint the caller key: {status} {body}")];
    };
    let (status, body, mcp_token) = mint(json!({
        "name": "e2e-mcp", "allowed_tools": ["*"], "allowed_pools": ["*"],
        "audience": format!("http://127.0.0.1:{data}/mcp"),
    }))
    .await;
    let Some(mcp_token) = mcp_token else {
        return vec![format!("mint the MCP key: {status} {body}")];
    };
    let (status, body, a2a_token) = mint(json!({
        "name": "e2e-a2a", "allowed_agents": ["*"],
        "audience": format!("http://127.0.0.1:{data}/a2a"),
    }))
    .await;
    let Some(a2a_token) = a2a_token else {
        return vec![format!("mint the A2A key: {status} {body}")];
    };

    let (status, view) = send(
        &c,
        "POST",
        &admin_url("/tools/probe/connect"),
        ADMIN_TOKEN,
        &[],
        "",
    )
    .await;
    if status != 200 {
        failures.push(format!("connect the tool server: {status} {view}"));
    }
    let (status, view) = send(
        &c,
        "POST",
        &admin_url("/agents/probe/connect"),
        ADMIN_TOKEN,
        &[],
        "",
    )
    .await;
    if status != 200 {
        failures.push(format!("connect the agent: {status} {view}"));
    } else {
        let fingerprint = busbar_contract::json::parse_value(view.as_bytes())
            .ok()
            .and_then(|v| v["fingerprint"].as_str().map(str::to_string))
            .unwrap_or_default();
        let (status, view) = send(
            &c,
            "POST",
            &admin_url("/agents/probe/approve"),
            ADMIN_TOKEN,
            &[],
            &json!({ "fingerprint": fingerprint }).to_string(),
        )
        .await;
        if status != 200 {
            failures.push(format!("approve the agent: {status} {view}"));
        }
    }

    let mcp_call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "probe_ping", "arguments": {"label": "e2e"},
        "_meta": {"io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL,
            "io.modelcontextprotocol/clientCapabilities": {}}}})
    .to_string();
    let a2a_call = json!({"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {
        "message": {"messageId": "caller-1", "role": "ROLE_USER",
            "parts": [{"text": "post entry 42"}]}}})
    .to_string();
    let chat = |model: &str| {
        json!({"model": model, "messages": [{"role": "user", "content": "ping"}]}).to_string()
    };
    let at = |path: &str| format!("http://127.0.0.1:{data}{path}");
    for i in 0..n {
        let mut calls: Vec<(&str, (u16, String))> = vec![
            (
                "LLM",
                send(
                    &c,
                    "POST",
                    &at("/v1/chat/completions"),
                    &plain,
                    &[],
                    &chat("e2e"),
                )
                .await,
            ),
            (
                "MCP",
                send(
                    &c,
                    "POST",
                    &at("/mcp"),
                    &mcp_token,
                    &[
                        ("accept", "application/json, text/event-stream"),
                        ("mcp-method", "tools/call"),
                        ("mcp-protocol-version", MCP_PROTOCOL),
                        ("Mcp-Name", "probe_ping"),
                    ],
                    &mcp_call,
                )
                .await,
            ),
            (
                "A2A",
                send(
                    &c,
                    "POST",
                    &at("/a2a/agents/probe"),
                    &a2a_token,
                    &[],
                    &a2a_call,
                )
                .await,
            ),
            (
                "decisions",
                send(
                    &c,
                    "POST",
                    &at("/v1/systemone"),
                    &plain,
                    &[],
                    DECISIONS_REQUEST,
                )
                .await,
            ),
            (
                "streaming",
                send(
                    &c,
                    "POST",
                    &at("/v1/realtime/client_secrets"),
                    &plain,
                    &[],
                    REALTIME_BODY,
                )
                .await,
            ),
        ];
        if red {
            calls.push((
                "LLM (the pool the red proof points at the catch-all)",
                send(
                    &c,
                    "POST",
                    &at("/v1/chat/completions"),
                    &plain,
                    &[],
                    &chat("red"),
                )
                .await,
            ));
        }
        for (plane, (status, body)) in calls {
            if status != 200 && !plane.starts_with("LLM (") {
                failures.push(format!("{plane} plane request {i}: {status} {body}"));
            }
        }
    }
    failures
}

/// The sampler's stop/join responsibility survives every assertion unwind in the fixture.
struct ConnectionSampler {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl ConnectionSampler {
    fn finish(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("connection sampler");
        }
    }
}
impl Drop for ConnectionSampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn scenario(tag: &str, opts: &Options, catch_all: &CatchAll, far: &Far) -> Report {
    let dir = work_dir(tag);
    let ports = (common::boot::free_port(), common::boot::free_port());
    let key = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("generate a signing key");
    assert!(key.status.success(), "--generate-signing-key");
    let key_hex = String::from_utf8(key.stdout).unwrap().trim().to_string();
    std::fs::write(dir.join("signing.key"), &key_hex).unwrap();
    let catch = opts.point_at_catch_all.then_some(catch_all.port);
    let config = write_config(&dir, far, catch, ports);
    let mut named: BTreeSet<String> = BTreeSet::new();
    for port in [far.port, far.mcp.port, ports.0, ports.1]
        .into_iter()
        .chain(catch)
    {
        named.insert(format!("127.0.0.1:{port}"));
    }

    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = spawn_busbar(&dir, &config, log.try_clone().unwrap(), log);
    let _dump = common::boot::DumpOnPanic(&log_path);
    let pid = child.id();
    let read = || std::fs::read_to_string(&log_path).unwrap_or_default();

    let stop = Arc::new(AtomicBool::new(false));
    let held: Arc<Mutex<BTreeSet<String>>> = Arc::default();
    let samples = Arc::new(AtomicUsize::new(0));
    let sampler_thread = opts.sample.then(|| {
        let (stop, held, samples) = (Arc::clone(&stop), Arc::clone(&held), Arc::clone(&samples));
        let own = [ports.0, ports.1];
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let now = held_connections(pid, &own);
                held.lock().unwrap().extend(now);
                samples.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(3));
            }
        })
    });

    let mut sampler = ConnectionSampler {
        stop: Arc::clone(&stop),
        thread: sampler_thread,
    };

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "busbar exited before it was serving ({status:?}); log:\n{}",
                read()
            );
        }
        if common::boot::log_shows_data_and_admin_listening(&read())
            && common::boot::healthz_answers(ports.0)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "busbar did not serve in 120 s; log:\n{}",
            read()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        common::boot::healthz_answers(ports.0),
        "/healthz answers 200 on the data listener"
    );
    let children_after_boot = descendants(pid);

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let unserved = rt.block_on(drive(ports, opts.per_plane, opts.point_at_catch_all));
    let waited = Instant::now();
    while waited.elapsed() < opts.idle {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!("busbar exited while idle ({status:?}); log:\n{}", read());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let children_at_end = descendants(pid);

    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status();
    let (exit_ok, exit_text) =
        match common::lines::try_wait_bounded(&mut child, Duration::from_secs(30)) {
            Ok(code) => (code == 0, format!("exit code {code}")),
            Err(why) => {
                let _ = child.kill();
                (false, format!("did not exit within 30 s of SIGTERM: {why}"))
            }
        };
    sampler.finish();
    let report = Report {
        log: read(),
        exit_ok,
        exit_text,
        held: held.lock().unwrap().clone(),
        samples: samples.load(Ordering::SeqCst),
        children_after_boot,
        children_at_end,
        far: far.seen.lock().unwrap().clone(),
        catch_all: catch_all.count(),
        named,
        unserved,
    };
    let _ = std::fs::remove_dir_all(&dir);
    report
}

/// The log lines that say the engine failed, or tried to reach a host it could not reach.
fn log_complaints(log: &str) -> Vec<String> {
    const UNREACHED: [&str; 7] = [
        "unreachable",
        "could not resolve",
        "failed to lookup",
        "dns",
        "connection refused",
        "connect error",
        "timed out",
    ];
    log.lines()
        .filter(|l| {
            let lower = l.to_lowercase();
            let declared_plaintext = l.contains(" ERROR ") && l.contains("serves PLAINTEXT under");
            (l.contains(" ERROR ") && !declared_plaintext)
                || UNREACHED.iter().any(|w| lower.contains(w))
        })
        .map(str::to_string)
        .collect()
}

fn assert_every_plane_served(report: &Report, per_plane: usize) {
    assert!(
        report.unserved.is_empty(),
        "requests not served 200:\n{}\nfar stub saw: {:?}\nlog:\n{}",
        report.unserved.join("\n"),
        report.far,
        report.log
    );
    for (key, what) in [
        ("POST /v1/chat/completions", "LLM"),
        ("POST /mcp tools/call", "MCP"),
        ("POST /a2a SendMessage", "A2A"),
        ("POST /v1/systemone", "decisions"),
        ("POST /v1/realtime/client_secrets", "streaming"),
    ] {
        let seen = report.far.get(key).copied().unwrap_or(0);
        assert!(
            seen >= per_plane.min(1),
            "the {what} plane's stub saw no `{key}`: {:?}",
            report.far
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Case 1: the air gap.
// ---------------------------------------------------------------------------------------------

fn only_loopback_here() {
    let dev = std::fs::read_to_string("/proc/net/dev").expect("/proc/net/dev");
    let names: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|l| l.split(':').next())
        .map(str::trim)
        .collect();
    assert_eq!(names, ["lo"], "the namespace holds loopback only");
}

fn inside_the_namespace() {
    let up = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .output()
        .expect("`ip` (iproute2) must run to bring loopback up in the namespace");
    assert!(
        up.status.success(),
        "bringing loopback up failed: {}",
        String::from_utf8_lossy(&up.stderr)
    );
    only_loopback_here();

    // Any DNS question the engine asks lands on this resolver, the only one the namespace holds.
    let resolv = work_dir("resolv");
    std::fs::write(resolv.join("resolv.conf"), "nameserver 127.0.0.1\n").unwrap();
    let mount = Command::new("mount")
        .arg("--bind")
        .arg(resolv.join("resolv.conf"))
        .arg("/etc/resolv.conf")
        .output()
        .expect("`mount` must run to point the namespace at its own resolver");
    assert!(
        mount.status.success(),
        "bind-mounting the namespace's resolv.conf failed: {}",
        String::from_utf8_lossy(&mount.stderr)
    );
    let dns = UdpSocket::bind("127.0.0.1:53").expect("the namespace's resolver binds 127.0.0.1:53");
    let questions = Arc::new(AtomicUsize::new(0));
    let asked = Arc::clone(&questions);
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while dns.recv_from(&mut buf).is_ok() {
            asked.fetch_add(1, Ordering::SeqCst);
        }
    });

    let far = Far::start();
    let catch_all = CatchAll::start();
    let report = scenario(
        "airgap",
        &Options {
            per_plane: 1,
            idle: Duration::from_secs(2),
            sample: false,
            point_at_catch_all: false,
        },
        &catch_all,
        &far,
    );
    assert_every_plane_served(&report, 1);
    let complaints = log_complaints(&report.log);
    assert!(
        complaints.is_empty(),
        "the air-gapped log holds complaints:\n{}",
        complaints.join("\n")
    );
    assert_eq!(
        questions.load(Ordering::SeqCst),
        0,
        "a DNS question reached the namespace's resolver"
    );
    assert_eq!(catch_all.count(), 0, "the catch-all saw a connection");
    assert!(
        report.exit_ok,
        "shutdown was not clean: {}\n{}",
        report.exit_text, report.log
    );
}

#[test]
fn air_gap_boots_serves_every_plane_and_stops_clean() {
    if std::env::var_os(INSIDE).is_some() {
        let outcome = std::panic::catch_unwind(inside_the_namespace);
        if let Err(why) = outcome {
            let text = why
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| why.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            let _ = std::fs::write(std::env::var(REPORT).unwrap_or_default(), text);
            #[allow(clippy::disallowed_methods)]
            // test child process: exits without the root takeover path
            std::process::exit(3);
        }
        return;
    }
    let me = std::env::current_exe().expect("this test's executable");
    let report = std::env::temp_dir().join(format!("busbar-e2e-nph-report-{}", std::process::id()));
    // The namespaced run may be root (the sudo form): its files must not land in the shared temp
    // directory, where a later case of the same user could not open them.
    let inner_tmp = std::env::temp_dir().join(format!("busbar-e2e-nph-tmp-{}", std::process::id()));
    std::fs::create_dir_all(&inner_tmp).expect("the namespaced run's temp directory");
    // The forms this machine may offer for a loopback-only namespace, the unprivileged one first.
    let forms: [&[&str]; 3] = [
        &[
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--kill-child",
        ],
        &["unshare", "--net", "--mount", "--kill-child"],
        &[
            "sudo",
            "-n",
            "-E",
            "unshare",
            "--net",
            "--mount",
            "--kill-child",
        ],
    ];
    let mut refusals = Vec::new();
    let mut form = None;
    for candidate in forms {
        let probe = Command::new(candidate[0])
            .args(&candidate[1..])
            .arg("--")
            .arg("true")
            .stdin(Stdio::null())
            .output();
        match probe {
            Ok(out) if out.status.success() => {
                form = Some(candidate);
                break;
            }
            Ok(out) => refusals.push(format!(
                "{}: {}",
                candidate.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => refusals.push(format!("{}: {e}", candidate.join(" "))),
        }
    }
    let Some(form) = form else {
        panic!(
            "this machine cannot make a network namespace holding only loopback, so the air-gap \
             case cannot run (it is never skipped):\n{}",
            refusals.join("\n")
        );
    };
    let out = Command::new(form[0])
        .args(&form[1..])
        .arg("--")
        .arg(me)
        .args([
            "--exact",
            "air_gap_boots_serves_every_plane_and_stops_clean",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
        .env(REPORT, &report)
        .env("TMPDIR", &inner_tmp)
        .stdin(Stdio::null())
        .output()
        .expect("run the namespaced test");
    assert!(
        out.status.success(),
        "the air-gapped run failed ({}) in form `{}`:\n{}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        form.join(" "),
        std::fs::read_to_string(&report).unwrap_or_default(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = Command::new("sudo")
        .args(["-n", "rm", "-rf"])
        .arg(&inner_tmp)
        .output();
    let _ = std::fs::remove_dir_all(&inner_tmp);
}

// ---------------------------------------------------------------------------------------------
// Case 2: no unasked dial.
// ---------------------------------------------------------------------------------------------

#[test]
fn no_unasked_dial_through_boot_sixty_requests_and_an_idle_minute() {
    private_tmp();
    // The idle window reads BUSBAR_LOOP_WINDOW_S (unset = the full 60 s).
    let window = common::loop_window_s();
    let far = Far::start();
    let catch_all = CatchAll::start();
    let report = scenario(
        "dial",
        &Options {
            per_plane: 12,
            idle: Duration::from_secs(window),
            sample: true,
            point_at_catch_all: RED_PROOF,
        },
        &catch_all,
        &far,
    );
    assert_every_plane_served(&report, 12);
    assert!(
        report.samples as u64 > (500 * window / 60).max(1),
        "the engine's sockets were sampled throughout: {} (more than 500 per 60 s of window)",
        report.samples
    );
    let unasked: Vec<&String> = report
        .held
        .iter()
        .filter(|c| {
            let remote = c.split_whitespace().nth(1).unwrap_or("");
            !report.named.contains(remote)
        })
        .collect();
    assert!(
        unasked.is_empty(),
        "connections to addresses the config does not name: {unasked:?}"
    );
    assert_eq!(
        report.catch_all, 0,
        "the catch-all stub no configuration line names recorded {} connection(s); held: {:?}",
        report.catch_all, report.held
    );
    assert!(
        report.exit_ok,
        "shutdown was not clean: {}",
        report.exit_text
    );
}

// ---------------------------------------------------------------------------------------------
// Case 3: self-contained.
// ---------------------------------------------------------------------------------------------

#[test]
fn the_binary_links_only_the_c_library_and_boots_one_process() {
    private_tmp();
    let exe = common::boot::exe();
    let ldd = Command::new("ldd")
        .arg(exe)
        .output()
        .expect("`ldd` (the machine's own loader listing) must run");
    let listing = format!(
        "{}{}",
        String::from_utf8_lossy(&ldd.stdout),
        String::from_utf8_lossy(&ldd.stderr)
    );
    let needed: Vec<String> = listing
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(|first| first.rsplit('/').next().unwrap_or(first).to_string())
        .collect();
    assert!(
        needed.iter().any(|n| n.starts_with("libc.so")),
        "the loader listing names the C library:\n{listing}"
    );
    eprintln!("dynamic dependencies of {exe}:\n{listing}");
    const FAMILY: [&str; 10] = [
        "linux-vdso.so",
        "ld-linux",
        "libc.so",
        "libm.so",
        "libpthread.so",
        "libdl.so",
        "librt.so",
        "libutil.so",
        "libresolv.so",
        "libgcc_s.so",
    ];
    let outside: Vec<&String> = needed
        .iter()
        .filter(|n| !FAMILY.iter().any(|f| n.starts_with(f)))
        .collect();
    assert!(
        outside.is_empty(),
        "dynamic dependencies beyond the C library family: {outside:?}\n{listing}"
    );

    let far = Far::start();
    let catch_all = CatchAll::start();
    let report = scenario(
        "tree",
        &Options {
            per_plane: 1,
            idle: Duration::from_secs(5),
            sample: false,
            point_at_catch_all: false,
        },
        &catch_all,
        &far,
    );
    assert!(
        report.children_after_boot.is_empty() && report.children_at_end.is_empty(),
        "the engine started a helper process: after boot {:?}, at end {:?}",
        report.children_after_boot,
        report.children_at_end
    );
}
