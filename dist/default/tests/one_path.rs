// SPDX-License-Identifie            .filter(|plane| {
                !items
                    .iter()
                    .any(|r| r["instance"].as_str() == Some(*plane) && sealed(plane, r))
            }): Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE PATH (BOUNDARY-AUDIT rule 8, R-ONE-PATH; ONE-PATH.md): every governed action takes the
//! same path, whichever plane the request rides: Authenticate, Verify, Approve, Admit, Route,
//! Audit. One parameterised run over EVERY plane the default distribution links, under
//! `auth.chain: [anonymous]` with no `public_url`, through the real binary. Each case is one step,
//! asserted identically for every plane; a plane that takes another path fails the case by name.
//!
//! - `auth_anonymous_every_plane`: served as the anonymous principal, granted only by
//!   `role_bindings.anonymous`.
//! - `verify_every_plane`: the destination is verified against what the operator approved, its
//!   configured host and anchor or pin (never an observed leaf): a renewed leaf under the anchor
//!   is served; a moved key or a wrong host is refused, and never sent a request byte, on every
//!   plane alike; a configured registration of a checked-kind plane still needs the operator's
//!   approval.
//! - `approve_same_grammar_every_plane`: one grant grammar, `allowed_<root term>` over the terms the
//!   planes declare (read from their describe); absent grants nothing, on every plane alike.
//! - `admit_audit_same_row_every_plane`: one unit record shape, usage as `{classes, fee_count}`; the
//!   anonymous streaming mint is refused by design (core issues no credential to an anonymous caller).
//! - `route_one_walk_every_plane`: one member walk; the lane is `<plane>\u{1f}<member>`, a direct
//!   member request and a named-group request alike.
//! - `empty_chain_same_refusal_every_plane`: `auth.chain: []` is refused at load with one text,
//!   whichever planes are configured.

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
use e2e_support::xdialect::signed_card;

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{
    bearer, chat_answer, realtime_entries, send, Reply, Scripted, ADMISSION_STATUSES,
    REALTIME_PROTOCOL,
};

/// The operator's token, and its SHA-256 as the admin-tokens plugin's settings state it (the pair
/// `anonymous_profile.rs` boots with).
const ADMIN_TOKEN: &str = "front-door-test-admin-token";
const ADMIN_TOKEN_SHA256: &str = "d321b271cf1b9bdf54eb40c5011b7168a5e8ccb42cb18a60bbc0697fed3e6d84";

/// The MCP session revision the tests open, and the tool every registration serves.
const REVISION: &str = "2025-06-18";
const TOOL: &str = "ping";
const TOOL_DESCRIPTION: &str = "Returns the label it was given.";

/// The plane instances the default distribution links, by the root term each declares.
const PLANES: [&str; 5] = ["llm", "decisions", "streaming", "a2a", "mcp"];

/// The refusal every plane answers for a destination that is not verified (`R_NOT_TRUSTED`).
const NOT_TRUSTED: u16 = 403;

// ── the node ─────────────────────────────────────────────────────────────────────────────────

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

    fn operator(&self, method: &str, path: &str) -> Reply {
        let operator = bearer(ADMIN_TOKEN);
        send(
            self.admin,
            method,
            path,
            &[("Authorization", operator.as_str())],
            &[],
        )
    }
}

fn fixture_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-one-path-{tag}-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// One upstream data source the deployment registers beyond the base one: its name, its URL and
/// the TLS identity written with it (the key pin and the CA it chains to).
struct Destination {
    name: &'static str,
    /// The host the URL is written with (the far end's certificate names `127.0.0.1`).
    host: &'static str,
    port: u16,
    /// The key pin written with it (`sha256:<64 hex>`), `None` for an entry anchored only by its
    /// CA. Always the operator's configured pin, never a leaf the node observed.
    pin: Option<String>,
    ca_pem: String,
}

/// What one deployment writes: the chain, the anonymous caller's grant, and the destinations of
/// each plane beyond the base LLM provider `mock` (plaintext loopback, model `test-model`, pools
/// `e2e` and `other`).
struct Shape<'a> {
    chain: &'a str,
    binding: &'a str,
    /// The plane whose own section references the providers-library entries.
    provider_plane: &'a str,
    /// Providers-library entries; each gets its own plane's member and, for LLM, pool.
    providers: &'a [Destination],
    /// MCP registrations (`tools:`).
    tools: &'a [Destination],
    /// A2A registrations (`a2a.agents`).
    agents: &'a [Destination],
}

fn yaml_text(text: &str) -> String {
    busbar_contract::json::to_string(text).expect("a YAML-compatible string")
}

/// The TLS identity of a destination as core's upstream grammar writes it, the same keys for every
/// plane's registration and every providers-library entry (ARCH-PLAN D2, D2a): the operator's CA
/// (`tls.trust`) and, when written, the key pin (`tls.pin_spki`).
fn tls_block(indent: &str, d: &Destination) -> String {
    let pin = d.pin.as_ref().map_or_else(String::new, |pin| {
        format!("{indent}  pin_spki: [\"{pin}\"]\n")
    });
    format!(
        "{indent}tls:\n{pin}{indent}  trust: {ca}\n",
        ca = yaml_text(&d.ca_pem)
    )
}

/// One plane registration: the URL and its TLS identity.
fn registration(indent: &str, d: &Destination, path: &str) -> String {
    format!(
        "{indent}{name}:\n{indent}  url: \"https://{host}:{port}{path}\"\n{tls}",
        name = d.name,
        host = d.host,
        port = d.port,
        tls = tls_block(&format!("{indent}  "), d),
    )
}

fn write_config(dir: &Path, data: u16, admin: u16, base: &Scripted, shape: &Shape<'_>) -> PathBuf {
    let mut catalog = format!(
        "mock:\n  protocol: openai\n  base_url: \"{}\"\n  error_map: {{}}\n",
        base.url("")
    );
    let mut keyed = "  mock:\n    api_key: { env: MOCK_KEY }\n".to_owned();
    let mut models = "    test-model:\n      provider: mock\n".to_owned();
    let mut pools = "  e2e:\n    members:\n      - { model: test-model }\n  other:\n    members:\n      - { model: test-model }\n".to_owned();
    catalog.push_str(&format!(
        "decision-mock:\n  protocol: jev\n  base_url: \"{}\"\n",
        base.url("")
    ));
    keyed.push_str("  decision-mock:\n    api_key: { env: MOCK_KEY }\n    auth: bearer\n");
    let mut decision_catalog = "    e2e:\n      description: \"one_path decisions fixture (not a provider model)\"\n      release_date: \"2026-11-09\"\n".to_owned();
    let mut decision_models = "    e2e:\n      provider: decision-mock\n".to_owned();
    let mut decision_rates =
        "    e2e: { units: { decision: 1, request: 0, input_tokens: 0, output_tokens: 0 } }\n"
            .to_owned();
    let mut stream_models = String::new();
    for d in shape.providers {
        let protocol = match shape.provider_plane {
            "decisions" => "jev",
            "streaming" => REALTIME_PROTOCOL,
            _ => "openai",
        };
        // A library entry and a named pool occupy distinct names. The plane owns its protocol
        // and its members; a destination is never reached through another plane's member table.
        let provider = format!("tls-{}", d.name);
        let options = if shape.provider_plane == "llm" {
            "  error_map: {}\n"
        } else {
            ""
        };
        catalog.push_str(&format!(
            "{provider}:\n  protocol: {protocol}\n  base_url: \"https://{host}:{port}\"\n{options}",
            host = d.host,
            port = d.port
        ));
        keyed.push_str(&format!(
            "  {provider}:\n    api_key: {{ env: MOCK_KEY }}\n    auth: bearer\n{tls}",
            tls = tls_block("    ", d),
        ));
        match shape.provider_plane {
            "decisions" => {
                decision_catalog.push_str(&format!(
                    "    {}:\n      description: \"one_path TLS fixture\"\n      release_date: \"2026-11-09\"\n",
                    d.name
                ));
                decision_models.push_str(&format!("    {}:\n      provider: {provider}\n", d.name));
                decision_rates.push_str(&format!(
                    "    {}: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}\n",
                    d.name
                ));
            }
            "streaming" => {
                stream_models.push_str(&format!("    {}:\n      provider: {provider}\n", d.name))
            }
            _ => {
                models.push_str(&format!(
                    "    {name}-model:\n      provider: {provider}\n",
                    name = d.name
                ));
                pools.push_str(&format!(
                    "  {name}:\n    members:\n      - {{ model: {name}-model }}\n",
                    name = d.name
                ));
            }
        }
    }
    // The streaming plane's own provider `rt`: its member is on a provider speaking its own word.
    let (realtime_entry, realtime_keyed) = realtime_entries(&base.url(""));
    catalog.push_str(&realtime_entry);
    keyed.push_str(realtime_keyed);
    std::fs::write(dir.join("providers.yaml"), catalog).expect("write providers.yaml");

    let digest = tool_digest(TOOL, TOOL_DESCRIPTION, &ping_schema());
    let mut tools = String::new();
    let mut approvals = String::new();
    for d in shape.tools {
        tools.push_str(&registration("    ", d, "/mcp"));
        // The MCP plane's own word for how the far end is known (docs/mcp.md `pin.mechanism`, required and never
        // inferred); the key itself is core's `tls.pin_spki` above.
        let mechanism = if d.pin.is_some() {
            "cert_spki"
        } else {
            "unpinned"
        };
        tools.push_str(&format!(
            "      core_upstream: true\n      allow_private: true\n      pin: {{ mechanism: {mechanism} }}\n      verify_ttl: \"0s\"\n      tools_allow:\n        {TOOL}:\n          description: \"{TOOL_DESCRIPTION}\"\n"
        ));
        // `UNAPPROVED` is configured and never approved: core's trust holds no approval for it.
        if d.name != UNAPPROVED {
            approvals.push_str(&format!(
                "    {name}:\n      items:\n        {TOOL}: \"{digest}\"\n",
                name = d.name
            ));
        }
    }
    let mut trust = String::new();
    if !approvals.is_empty() {
        trust.push_str(&format!("  tools:\n{approvals}"));
    }
    let tools = if tools.is_empty() {
        String::new()
    } else {
        format!(
            "tools:\n  format: 2\n  canonical_uri: \"http://127.0.0.1:{data}/mcp\"\n  servers:\n{tools}"
        )
    };
    let mut agents = String::new();
    let mut roots = String::new();
    for d in shape.agents {
        agents.push_str(&registration("    ", d, "/a2a"));
        // The A2A plane's own word for how the far end is known (`pin:`, required). A pinned far end
        // is `cert_spki`, the key itself core's `tls.pin_spki` above. One anchored by the operator's
        // CA alone has no key pin, and an `unpinned` agent is never sighted, so never approvable
        // (docs/a2a.md "What Busbar verifies"): its card is verified against the operator's
        // out-of-band root instead (`jws_issuer_key`, the card every far end serves is signed by
        // it), the TLS identity staying the configured anchor and host.
        let mechanism = if d.pin.is_some() {
            "cert_spki"
        } else {
            roots.push_str(&format!(
                "    {name}:\n      root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n",
                name = d.name,
                root = signed_card::root_of(&signed_card::key(1)),
            ));
            "jws_issuer_key"
        };
        agents.push_str(&format!(
            "      allow_private: true\n      pin: {mechanism}\n"
        ));
    }
    let agents = if agents.is_empty() {
        String::new()
    } else {
        format!("agents:\n  format: 2\n  agents:\n{agents}")
    };
    if !roots.is_empty() {
        trust.push_str(&format!("  agents:\n{roots}"));
    }
    let trust = if trust.is_empty() {
        String::new()
    } else {
        format!("trust:\n{trust}")
    };

    let bindings = if shape.binding.is_empty() {
        String::new()
    } else {
        format!(
            "  role_bindings:\n    anonymous:\n      \"*\": {}\n",
            shape.binding
        )
    };
    // The decisions plane's own section (as decisions_served.rs writes it): the model the walk names
    // (`e2e`), its catalog entry, its rate card and the audited acceptance of the plaintext loopback upstream.
    let decisions = format!("decisions:\n  insecure_transport: {{ accept: plaintext, reason: \"loopback test upstream\" }}\n  catalog:\n{decision_catalog}  models:\n{decision_models}  rate_card:\n{decision_rates}");
    // `voice-model`: `test-model` is the llm block's (on `mock`), and one model name is one lane.
    let streams = format!("streams:\n  models:\n    voice-model:\n      provider: rt\n{stream_models}  session:\n    model: voice-model\n  context_window_tokens: 16384\n");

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
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
auth:
  chain: {chain}
  admin_auth: [admin-tokens]
{bindings}providers:
{keyed}# The llm plane's block: its models, its pools, and the audited acceptance of the plaintext loopback base upstream.
pools:
  models:
{models}{pools}  insecure_transport: {{ accept: plaintext, reason: "loopback test upstream" }}
{streams}{decisions}{tools}{agents}{trust}"#,
            chain = shape.chain,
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
        .env("RUST_LOG", "info");
    command
}

/// Boots `shape` (no `public_url`), and has the operator approve its checked registrations.
/// `Err` carries the node's log when it does not serve.
fn boot(tag: &str, base: &Scripted, shape: &Shape<'_>) -> Result<Node, String> {
    let dir = fixture_dir(tag);
    let data = common::boot::free_port();
    let admin = common::boot::free_port();
    let config = write_config(&dir, data, admin, base, shape);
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
            return Err(format!(
                "the node did not boot ({status:?}):\n{}",
                node.log()
            ));
        }
        if common::boot::log_shows_data_and_admin_listening(&node.log())
            && common::boot::healthz_answers(node.data)
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("the node never served:\n{}", node.log()));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    for d in shape.tools.iter().filter(|d| d.name != UNAPPROVED) {
        // A registration whose identity does not verify cannot be approved; what it answers is
        // the Verify case's to judge, through the data path. `UNAPPROVED` is left as the operator
        // found it: configured, never approved.
        let _ = node.operator("POST", &format!("/api/v1/admin/tools/{}/connect", d.name));
    }
    for d in shape.agents.iter().filter(|d| d.name != UNAPPROVED) {
        let connected = node.operator("POST", &format!("/api/v1/admin/agents/{}/connect", d.name));
        // As with tools, an invalid destination in the Verify case cannot be sighted or approved.
        if connected.status == 200 {
            let report: Value = busbar_contract::json::parse_value(connected.text().as_bytes())
                .map_err(|why| format!("agent {} connect report: {why}", d.name))?;
            let fingerprint = report["fingerprint"].as_str().ok_or_else(|| {
                format!("agent {} connect reports no fingerprint: {report}", d.name)
            })?;
            let credential = bearer(ADMIN_TOKEN);
            let approved = send(
                node.admin,
                "POST",
                &format!("/api/v1/admin/agents/{}/approve", d.name),
                &[
                    ("Authorization", credential.as_str()),
                    ("Content-Type", "application/json"),
                ],
                json!({ "fingerprint": fingerprint }).to_string().as_bytes(),
            );
            if approved.status != 200 {
                return Err(format!(
                    "agent {} approval failed: {} {}\n{}",
                    d.name,
                    approved.status,
                    approved.text(),
                    node.log()
                ));
            }
        }
    }
    Ok(node)
}

// ── the planes' requests: one request per plane, at one target ───────────────────────────────

fn post(port: u16, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    let mut all = vec![("Content-Type", "application/json")];
    all.extend_from_slice(headers);
    send(port, "POST", path, &all, body.as_bytes())
}

const ACCEPT: (&str, &str) = ("Accept", "application/json, text/event-stream");

fn mcp(port: u16, session: Option<&str>, method: &str, params: Value) -> Reply {
    let mut headers = vec![ACCEPT];
    if let Some(id) = session {
        headers.push(("Mcp-Session-Id", id));
        headers.push(("MCP-Protocol-Version", REVISION));
    }
    post(
        port,
        "/mcp",
        &headers,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
    )
}

/// One request of `plane` at `target` (a pool for the planes that walk pools, an agent or an MCP
/// registration otherwise), as an anonymous caller.
fn request(node: &Node, plane: &str, target: &str) -> Reply {
    match plane {
        "llm" => post(
            node.data,
            "/v1/chat/completions",
            &[],
            &json!({ "model": target, "messages": [{ "role": "user", "content": "hi" }] })
                .to_string(),
        ),
        "decisions" => post(
            node.data,
            "/v1/systemone",
            &[],
            &json!({ "model": target, "state": { "amount": 7 } }).to_string(),
        ),
        "streaming" => post(
            node.data,
            "/v1/realtime/client_secrets",
            &[],
            &json!({ "session": { "type": "realtime", "model": target } }).to_string(),
        ),
        "a2a" => post(
            node.data,
            &format!("/a2a/agents/{target}"),
            &[],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {
                "message": { "role": "ROLE_USER", "parts": [{ "text": "hi" }],
                             "messageId": "m1" },
            } })
            .to_string(),
        ),
        "mcp" => {
            let opened = mcp(
                node.data,
                None,
                "initialize",
                json!({ "protocolVersion": REVISION, "capabilities": {},
                        "clientInfo": { "name": "one-path", "version": "1" } }),
            );
            let Some(session) = opened.header("mcp-session-id").map(str::to_owned) else {
                return opened;
            };
            mcp(
                node.data,
                Some(&session),
                "tools/call",
                json!({ "name": format!("{target}_{TOOL}"), "arguments": { "label": target } }),
            )
        }
        other => panic!("no request is written for plane `{other}`"),
    }
}

fn admission_refused(reply: &Reply) -> bool {
    ADMISSION_STATUSES.contains(&reply.status)
}

/// Whether a reply is a success: a 2xx whose body carries no in-band error (JSON-RPC planes answer
/// some refusals inside a 200).
fn succeeded(reply: &Reply) -> bool {
    if !(200..300).contains(&reply.status) {
        return false;
    }
    let body = busbar_contract::json::parse_value(reply.text().as_bytes()).unwrap_or_default();
    body.get("error").is_none()
        && busbar_contract::json::pointer(&body, "/result/isError").and_then(Value::as_bool)
            != Some(true)
}

// ── TLS destinations: one CA, leaf keys the test chooses ─────────────────────────────────────

use busbar_contract::crypto::testing::rcgen;

struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl Ca {
    fn new() -> Ca {
        let key = rcgen::KeyPair::generate().expect("a CA key");
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("CA parameters");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("the CA certificate");
        Ca {
            pem: cert.pem(),
            issuer: rcgen::Issuer::new(params, key),
        }
    }
}

/// A leaf key for `127.0.0.1` and its key pin (the SHA-256 of its SubjectPublicKeyInfo).
struct Leaf {
    key: rcgen::KeyPair,
    /// The key as core's `tls.pin_spki` writes it: `sha256:<64 hex>` of the SubjectPublicKeyInfo.
    spki: String,
}

impl Leaf {
    fn new() -> Leaf {
        use rcgen::PublicKeyData as _;
        let key = rcgen::KeyPair::generate().expect("a leaf key");
        let mut h = busbar_contract::crypto::Sha256::new();
        h.update(&key.subject_public_key_info());
        let spki = format!("sha256:{}", hex::encode(h.finish()));
        Leaf { key, spki }
    }
}

/// A far end on a loopback TLS socket presenting `presented`, answering every plane's request,
/// and keeping the HTTP requests that reached it (`method path`).
struct TlsServer {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl TlsServer {
    fn start(ca: &Ca, presented: &Leaf) -> TlsServer {
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
            .expect("the leaf SAN")
            .signed_by(&presented.key, &ca.issuer)
            .expect("the leaf certificate");
        let tls = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(presented.key.serialize_der())
                    .expect("leaf key DER"),
            )
        })
        .expect("the far end's TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the far end");
        let port = listener.local_addr().expect("its address").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&seen);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (tls, kept) = (Arc::clone(&tls), Arc::clone(&kept));
                std::thread::spawn(move || {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
                    let session = rustls::ServerConnection::new(tls).expect("a TLS session");
                    answer(rustls::StreamOwned::new(session, conn), &kept);
                });
            }
        });
        TlsServer { port, seen }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("the requests").clone()
    }

    /// This far end written as `name`, pinned to `pinned`'s key.
    fn destination(&self, name: &'static str, pinned: &Leaf, ca: &Ca) -> Destination {
        Destination {
            pin: Some(pinned.spki.clone()),
            ..self.anchored(name, "127.0.0.1", ca)
        }
    }

    /// This far end written as `name` at `host`, anchored only by the CA (no key pin).
    fn anchored(&self, name: &'static str, host: &'static str, ca: &Ca) -> Destination {
        Destination {
            name,
            host,
            port: self.port,
            pin: None,
            ca_pem: ca.pem.clone(),
        }
    }
}

fn answer(
    mut conn: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    seen: &Mutex<Vec<String>>,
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
    let line = head.lines().next().unwrap_or("").to_owned();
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
    let request_line = line
        .rsplit_once(' ')
        .map_or(line.clone(), |(l, _)| l.to_owned());
    seen.lock()
        .expect("the requests")
        .push(match req.get("method").and_then(Value::as_str) {
            Some(rpc) => format!("{request_line} {rpc}"),
            None => request_line,
        });
    let id = req.get("id").cloned().unwrap_or_default();
    let answer = if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
        let address = conn.sock.local_addr().expect("the agent's address");
        // Signed by the operator's out-of-band root, which an agent anchored by the CA alone is pinned
        // to (`jws_issuer_key`, `write_config`); a key-pinned agent's card is held to its key pin.
        signed_card::sign_card(
            json!({
            "name": "one path agent",
            "description": "answers the governed action",
            "version": "1",
            "protocolVersion": "1.0",
            "capabilities": {},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [],
            "supportedInterfaces": [{
                "url": format!("https://{address}/a2a"),
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }],
            }),
            &signed_card::key(1),
        )
    } else {
        match req.get("method").and_then(Value::as_str) {
            Some("tools/list") => json!({ "jsonrpc": "2.0", "id": id, "result": { "tools": [{
            "name": TOOL, "description": TOOL_DESCRIPTION, "inputSchema": ping_schema(),
        }] } }),
            Some("tools/call") => json!({ "jsonrpc": "2.0", "id": id, "result": {
            "content": [{ "type": "text", "text": "ping" }], "isError": false,
        } }),
            Some(_) => json!({ "jsonrpc": "2.0", "id": id, "result": { "message": {
            "role": "ROLE_AGENT", "messageId": "r1",
            "parts": [{ "text": "ok" }],
        } } }),
            None => chat_answer(1, 1),
        }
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

/// The approval digest of a tool (`trust.tools.<server>.items.<tool>`).
fn tool_digest(name: &str, description: &str, schema: &Value) -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [name, description, &canonical(schema)] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

/// The grant naming every target the cases use, by the kind each plane declares. A tool call needs
/// both the server and the tool, so the one list names both (docs/configuration.md, the grant
/// rule 6): `probe` and the tool the cases call on it, `probe_ping` (`{target}_{TOOL}`). A pool is
/// granted by its own name only and a model named directly by its own (the grant rule 1; 1.5.5
/// S-R10), so the list names both `e2e` and `test-model`, the member the Route case requests
/// directly.
const FULL_BINDING: &str =
    "{ allowed_pools: [e2e, test-model, good, renewed, moved, elsewhere], allowed_agents: [conformance-agent, good, renewed, moved, elsewhere, unapproved], allowed_tools: [probe, probe_ping, good, renewed, moved, elsewhere, unapproved], allowed_decisions: [\"*\"], allowed_streams: [\"*\"] }";

/// The registration of a checked-kind plane the operator never approves (Verify case).
const UNAPPROVED: &str = "unapproved";

/// The node every case but Verify boots: the base provider, and one MCP registration `probe` at a
/// TLS far end that presents the identity written with it.
fn standard(tag: &str, base: &Scripted, binding: &str) -> (Node, TlsServer) {
    let ca = Ca::new();
    let leaf = Leaf::new();
    let far = TlsServer::start(&ca, &leaf);
    // `other` is a second registration no grant names: a binding that grants nothing the requests
    // name still states a scope (core refuses a binding naming none, BUSBAR-3114).
    let tools = [
        far.destination("probe", &leaf, &ca),
        far.destination("other", &leaf, &ca),
    ];
    // The agent the a2a plane serves at `/a2a/agents/conformance-agent`.
    let agents = [far.destination("conformance-agent", &leaf, &ca)];
    let shape = Shape {
        chain: "[anonymous]",
        binding,
        provider_plane: "llm",
        providers: &[],
        tools: &tools,
        agents: &agents,
    };
    let node = boot(tag, base, &shape).unwrap_or_else(|log| panic!("{log}"));
    (node, far)
}

/// Each plane's target within the standard node.
fn target(plane: &str) -> &'static str {
    match plane {
        "a2a" => "conformance-agent",
        "mcp" => "probe",
        "streaming" => "voice-model",
        _ => "e2e",
    }
}

// ── the cases ────────────────────────────────────────────────────────────────────────────────

/// AUTHENTICATE: every plane serves a caller presenting no credential under `[anonymous]` with no
/// `public_url`, within `role_bindings.anonymous`; and the same node shape with an anonymous
/// binding that grants nothing refuses that caller on every plane.
#[test]
fn auth_anonymous_every_plane() {
    let base = Scripted::start(200, &chat_answer(1, 1));
    let mut failures = Vec::new();
    {
        let (node, _far) = standard("auth-granted", &base, FULL_BINDING);
        for plane in PLANES {
            let reply = request(&node, plane, target(plane));
            // RULED (PM, D-ENGINE-OWNER-Q): the anonymous streaming mint is refused by design (core
            // issues no credential to an anonymous caller), since E01 at admission (403); it must not
            // be served, as in every other case here.
            if plane == "streaming" {
                failures.extend(streaming_refused(&reply));
                continue;
            }
            if admission_refused(&reply) {
                failures.push(format!(
                    "{plane}: an anonymous caller within the binding is refused: {} {}",
                    reply.status,
                    reply.text()
                ));
            }
        }
    }
    {
        let (node, _far) = standard(
            "auth-nothing",
            &base,
            "{ allowed_pools: [other], allowed_tools: [other] }",
        );
        for plane in PLANES {
            let reply = request(&node, plane, target(plane));
            if succeeded(&reply) {
                failures.push(format!(
                    "{plane}: an anonymous caller the binding grants nothing is served: {} {}",
                    reply.status,
                    reply.text()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// VERIFY: on every plane, the destination is verified against the identity the operator
/// CONFIGURED (its host and its anchor or pin), never a leaf the node observed: a destination
/// pinned to the key it presents is served, and so is one anchored by its CA presenting a renewed
/// leaf; one whose key moved from its pin, or written at a host its certificate does not name, is
/// refused like every other plane's (`R_NOT_TRUSTED`) before any request byte reaches it. On a
/// plane that declares a checked kind, a configured registration is approved as a destination
/// only: its items still need the operator's approval, so one never approved is refused. One node
/// per plane, so one plane's grammar cannot hide another's answer (DESIGN-REVIEW E11-C1). The
/// streaming plane's anonymous mint is refused before Verify by design (no credential is issued to
/// an anonymous caller), so there no destination is dialled at all.
#[test]
fn verify_every_plane() {
    let base = Scripted::start(200, &chat_answer(1, 1));
    let mut failures = Vec::new();
    for plane in PLANES {
        let ca = Ca::new();
        let (approved, renewed_to, moved_to) = (Leaf::new(), Leaf::new(), Leaf::new());
        let good = TlsServer::start(&ca, &approved);
        let renewed = TlsServer::start(&ca, &renewed_to);
        let moved = TlsServer::start(&ca, &moved_to);
        let elsewhere = TlsServer::start(&ca, &approved);
        let unapproved = TlsServer::start(&ca, &approved);
        let checked = matches!(plane, "mcp" | "a2a");
        let mut destinations = vec![
            // Pinned to the key it presents.
            good.destination("good", &approved, &ca),
            // Anchored by the CA only, presenting a renewed leaf: the identity is the configured
            // anchor, never a leaf observed earlier.
            renewed.anchored("renewed", "127.0.0.1", &ca),
            // Pinned to a key it no longer presents.
            moved.destination("moved", &approved, &ca),
            // Written at a host its certificate does not name.
            elsewhere.anchored("elsewhere", "localhost", &ca),
        ];
        if checked {
            // A plane that declares a checked kind: configured, identity right, never approved.
            destinations.push(unapproved.destination(UNAPPROVED, &approved, &ca));
        }
        let destinations = destinations.as_slice();
        let (providers, tools, agents): (&[Destination], &[Destination], &[Destination]) =
            match plane {
                "mcp" => (&[], destinations, &[]),
                "a2a" => (&[], &[], destinations),
                _ => (destinations, &[], &[]),
            };
        let shape = Shape {
            chain: "[anonymous]",
            binding: FULL_BINDING,
            provider_plane: plane,
            providers,
            tools,
            agents,
        };
        let node = match boot(&format!("verify-{plane}"), &base, &shape) {
            Ok(node) => node,
            Err(log) => {
                failures.push(format!(
                    "{plane}: a destination written with its TLS identity does not load:\n{log}"
                ));
                continue;
            }
        };
        if plane == "streaming" {
            // RULED (PM, D-ENGINE-OWNER-Q): under `chain: [anonymous]` the streaming mint asks core
            // to issue the caller a credential, and core issues none to an anonymous caller, by
            // design: every destination's mint is refused before Verify is reached, and no
            // destination, verified or not, is ever dialled.
            for (name, far) in [
                ("good", &good),
                ("renewed", &renewed),
                ("moved", &moved),
                ("elsewhere", &elsewhere),
            ] {
                let refused = request(&node, plane, name);
                if succeeded(&refused) || !far.seen().is_empty() {
                    failures.push(format!(
                        "streaming: the anonymous mint for `{name}` is not refused before any dial: \
                         {} {} (it saw {:?})",
                        refused.status,
                        refused.text(),
                        far.seen()
                    ));
                }
            }
            continue;
        }
        for (name, far, why) in [
            ("good", &good, "pinned to the key it presents"),
            (
                "renewed",
                &renewed,
                "presenting a renewed leaf under its configured anchor",
            ),
        ] {
            let served = request(&node, plane, name);
            if admission_refused(&served) || far.seen().is_empty() {
                failures.push(format!(
                    "{plane}: a destination {why} is not served: {} {} (it saw {:?})",
                    served.status,
                    served.text(),
                    far.seen()
                ));
            }
        }
        for (name, far, why) in [
            ("moved", &moved, "whose key moved from its pin"),
            (
                "elsewhere",
                &elsewhere,
                "at a host its certificate does not name",
            ),
        ] {
            let refused = request(&node, plane, name);
            if !far.seen().is_empty() {
                failures.push(format!(
                    "{plane}: a destination {why} was sent {:?}",
                    far.seen()
                ));
            }
            if succeeded(&refused) {
                failures.push(format!(
                    "{plane}: a destination {why} is served: {} {}",
                    refused.status,
                    refused.text()
                ));
            }
            if !checked && refused.status != NOT_TRUSTED {
                failures.push(format!(
                    "{plane}: a destination {why} is not refused {NOT_TRUSTED} as an untrusted \
                     counterparty: {} {}",
                    refused.status,
                    refused.text()
                ));
            }
        }
        if checked {
            // Origin config approves the destination only; the plane's items still need the
            // operator's approval in the trust book (DISTRUST_UNSIGHTED until then). A sighting
            // may fetch the published listing; no caller's call reaches it.
            let refused = request(&node, plane, UNAPPROVED);
            let calls: Vec<String> = unapproved
                .seen()
                .into_iter()
                .filter(|seen| seen.ends_with("tools/call") || seen.ends_with("SendMessage"))
                .collect();
            if succeeded(&refused) || !calls.is_empty() {
                failures.push(format!(
                    "{plane}: a configured registration the operator never approved is served: \
                     {} {} (it was sent {calls:?})",
                    refused.status,
                    refused.text()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The items a plane's grant names in the standard node, as the list an operator writes. The
/// decisions and streaming planes name their own item (a model entry of their own section), so
/// the whole kind is granted; the others name the one target of the standard node.
fn grant_items(plane: &str) -> &'static str {
    match plane {
        "a2a" => "[conformance-agent]",
        "mcp" => "[probe]",
        "llm" => "[e2e]",
        _ => "[\"*\"]",
    }
}

/// The root term each plane declares, read from the running node's `describe` (the admin API's
/// `/kinds` rows of the plane category: one per registered plane, naming its `root_term`). The
/// grant of a plane is `allowed_<root term>`; this test writes no term of its own.
fn root_terms(node: &Node) -> Vec<(&'static str, String)> {
    let reply = node.operator("GET", "/api/v1/admin/kinds?category=plane");
    assert_eq!(reply.status, 200, "the kinds: {}", reply.text());
    let page: Value =
        busbar_contract::json::parse_value(reply.text().as_bytes()).expect("the kinds are JSON");
    let rows = page["items"].as_array().cloned().unwrap_or_default();
    PLANES
        .iter()
        .map(|plane| {
            let term = rows
                .iter()
                .find(|row| row["kind"].as_str() == Some(*plane))
                .and_then(|row| row["root_term"].as_str())
                .unwrap_or_else(|| panic!("plane `{plane}` declares no root term: {page}"));
            (*plane, term.to_owned())
        })
        .collect()
}

/// APPROVE: one grant grammar. Each plane is granted by `allowed_<root term>` of the term it
/// declares (read from its describe) and by nothing else: a binding that leaves one term out
/// refuses exactly the planes of that term and serves the others, the same way for every plane.
#[test]
fn approve_same_grammar_every_plane() {
    let base = Scripted::start(200, &chat_answer(1, 1));
    let (probe, _far) = standard("approve-describe", &base, FULL_BINDING);
    let terms = root_terms(&probe);
    drop(probe);
    // One row per distinct term, in plane order: the grant it states and the planes it grants.
    let mut rows: Vec<(String, Vec<&'static str>)> = Vec::new();
    for (plane, term) in &terms {
        match rows.iter_mut().find(|(known, _)| known == term) {
            Some((_, planes)) => planes.push(*plane),
            None => rows.push((term.clone(), vec![*plane])),
        }
    }
    assert!(
        rows.len() >= 2,
        "the planes declare one term between them: {terms:?}"
    );
    let grant = |term: &str, planes: &[&str]| {
        let items: Vec<&str> = planes.iter().map(|plane| grant_items(plane)).collect();
        // The planes of one term share one list; each names its own target in it.
        let names: Vec<&str> = items
            .iter()
            .flat_map(|list| list.trim_matches(['[', ']']).split(", "))
            .collect();
        let names = if names.contains(&"\"*\"") {
            "[\"*\"]".to_owned()
        } else {
            format!("[{}]", names.join(", "))
        };
        format!("allowed_{term}: {names}")
    };
    let mut failures = Vec::new();
    for (left_out, planes_of_term) in &rows {
        let binding = format!(
            "{{ {} }}",
            rows.iter()
                .filter(|(term, _)| term != left_out)
                .map(|(term, planes)| grant(term, planes))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let (node, _far) = standard(&format!("approve-no-{left_out}"), &base, &binding);
        for plane in PLANES {
            let reply = request(&node, plane, target(plane));
            let of_term = planes_of_term.contains(&plane);
            if of_term && succeeded(&reply) {
                failures.push(format!(
                    "{plane}: served with no `allowed_{left_out}` grant ({binding}): {} {}",
                    reply.status,
                    reply.text()
                ));
            }
            // The anonymous streaming mint is refused whatever the grant (RULED, `streaming_refused`):
            // a refusal there says nothing about the grammar; being served without its grant still does.
            if !of_term && plane != "streaming" && admission_refused(&reply) {
                failures.push(format!(
                    "{plane}: refused when only `allowed_{left_out}` is left out ({binding}): {} {}",
                    reply.status,
                    reply.text()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The unit records sealed so far, once every plane in `planes` has at least one (by `instance`).
fn records(node: &Node, planes: &[&str]) -> Result<Vec<Value>, String> {
    records_where(node, planes, |_, _| true)
}

/// [`records`], waiting until each of `planes` has a record `sealed` holds for (`sealed(plane, record)`):
/// a plane's units seal one by one, so its first record is not its last (an MCP `initialize`, which the
/// plane answers alone, seals before the `tools/call` that walks a member).
fn records_where(
    node: &Node,
    planes: &[&str],
    sealed: impl Fn(&str, &Value) -> bool,
) -> Result<Vec<Value>, String> {
    let deadline = Instant::now() + e2e_support::WAIT;
    loop {
        let reply = node.operator("GET", "/api/v1/admin/records?limit=1000");
        let page: Value =
            busbar_contract::json::parse_value(reply.text().as_bytes()).unwrap_or_default();
        let items = page["items"]
            .as_array()
            .map(|items| items.to_vec())
            .unwrap_or_default();
        let missing: Vec<&str> = planes
            .iter()
            .copied()
            .filter(|plane| {
                !items
                    .iter()
                    .any(|r| r["instance"].as_str() == Some(*plane) && sealed(plane, r))
            })
            .collect();
        if missing.is_empty() {
            return Ok(items);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "no unit record of {missing:?} was sealed: {} {}",
                reply.status,
                reply.text()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The member-level keys a unit record states, sorted.
fn keys(record: &Value) -> BTreeSet<String> {
    record
        .as_object()
        .map(|map| map.iter().map(|(key, _)| key.to_owned()).collect())
        .unwrap_or_default()
}

/// The planes that seal a unit for an anonymous caller. Streaming is not one of them: its mint asks
/// core to issue the caller a credential, and core never issues one to an anonymous caller
/// (`port_intents` `issues()`), so the anonymous mint is refused before any unit opens (RULED by
/// design, integrator PM).
const SEALING: [&str; 4] = ["llm", "decisions", "a2a", "mcp"];

/// The anonymous streaming mint is refused, by design: core issues no credential to an anonymous
/// caller. `None` when it was; else the failure line.
fn streaming_refused(reply: &Reply) -> Option<String> {
    (succeeded(reply)).then(|| {
        format!(
            "streaming: the anonymous mint was served, yet core issues no credential to an \
             anonymous caller: {} {}",
            reply.status,
            reply.text()
        )
    })
}

/// Whether `value` is an exact whole count as the record states one: decimal text.
fn decimal(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
}

/// ADMIT and AUDIT: one served request per plane leaves one unit record per plane, every record
/// of one shape: the plane instance, its usage as the product states it (`UnitUsage`: `classes`,
/// the plane-declared class -> exact decimal count, and `fee_count`), and no column of one plane's
/// vocabulary (`model`, token counts).
#[test]
fn admit_audit_same_row_every_plane() {
    let base = Scripted::start(200, &chat_answer(1, 1));
    let (node, _far) = standard("admit", &base, FULL_BINDING);
    let mut failures = Vec::new();
    for plane in PLANES {
        let reply = request(&node, plane, target(plane));
        if plane == "streaming" {
            failures.extend(streaming_refused(&reply));
        }
    }
    let items = records(&node, &SEALING).unwrap_or_else(|why| panic!("{why}"));
    let mut shapes = BTreeSet::new();
    for plane in SEALING {
        for record in items
            .iter()
            .filter(|r| r["instance"].as_str() == Some(plane))
        {
            shapes.insert(keys(record).into_iter().collect::<Vec<_>>().join(","));
            if record.get("model").is_some() {
                failures.push(format!(
                    "{plane}: the record has a `model` column: {record}"
                ));
            }
            let usage = &record["usage"];
            let shaped = usage.as_object().is_some_and(|m| {
                m.len() == 2
                    && m.get(&"classes")
                        .and_then(Value::as_object)
                        .is_some_and(|classes| classes.iter().all(|(_, count)| decimal(count)))
                    && m.get(&"fee_count").is_some_and(Value::is_u64)
            });
            if !shaped {
                failures.push(format!(
                    "{plane}: the record's usage is not {{classes: {{class: count}}, fee_count}}: {usage}"
                ));
            }
        }
    }
    if shapes.len() != 1 {
        failures.push(format!(
            "the planes' records have {} shapes: {shapes:?}",
            shapes.len()
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// ROUTE: one member walk. Every plane's record names its lane `<plane>\u{1f}<member>` (the
/// product's target: plane and member joined by the unit separator); on the plane that walks member
/// groups, a request naming the member directly and one naming its group walk to the same lane.
#[test]
fn route_one_walk_every_plane() {
    let base = Scripted::start(200, &chat_answer(1, 1));
    let (node, _far) = standard("route", &base, FULL_BINDING);
    let mut failures = Vec::new();
    for plane in PLANES {
        let reply = request(&node, plane, target(plane));
        if plane == "streaming" {
            failures.extend(streaming_refused(&reply));
        }
    }
    let direct = request(&node, "llm", "test-model");
    // Each plane's walked unit, not only its first record: on mcp the `initialize` the plane answers
    // alone seals first, and reading the page then found no walked member (pipeline 52811 macos-root
    // 217255, "mcp: no record names a walked member").
    let items = records_where(&node, &SEALING, |plane, record| {
        record["target"]
            .as_str()
            .and_then(|lane| lane.strip_prefix(&format!("{plane}\u{1f}")))
            .is_some_and(|member| !member.is_empty())
    })
    .unwrap_or_else(|why| panic!("{why}"));
    for plane in SEALING {
        let mut walked = 0usize;
        for record in items
            .iter()
            .filter(|r| r["instance"].as_str() == Some(plane))
        {
            let lane = record["target"].as_str().unwrap_or("");
            let member = lane.strip_prefix(&format!("{plane}\u{1f}")).unwrap_or("");
            if !member.is_empty() {
                walked += 1;
                continue;
            }
            // A unit the plane answered alone (an MCP `initialize`) walked no member, so its lane
            // is the bare `<plane>\u{1f}` by design. It is marked as such by the record itself: the
            // lane is exactly the plane's own, and the unit carries no dial fact (no attempt, none
            // beyond the first four, nothing failed). A unit that dialled a member can therefore
            // never pass as plane-answered: its record states an attempt.
            let answered_alone = lane == format!("{plane}\u{1f}")
                && record["attempts_total"].as_u64() == Some(0)
                && record["attempts"]
                    .as_array()
                    .is_some_and(|attempts| attempts.is_empty())
                && record["outcome"].as_str() == Some("completed");
            if !answered_alone {
                failures.push(format!(
                    "{plane}: the lane is not `{plane}\\u{{1f}}<member>`, and the record is not a \
                     plane-answered unit (bare plane lane, no attempt, completed): {record}"
                ));
            }
        }
        if walked == 0 {
            failures.push(format!("{plane}: no record names a walked member"));
        }
    }
    let llm_lanes: BTreeSet<&str> = items
        .iter()
        .filter(|r| r["instance"].as_str() == Some("llm"))
        .filter_map(|r| r["target"].as_str())
        .collect();
    if admission_refused(&direct) || llm_lanes.len() != 1 {
        failures.push(format!(
            "llm: a direct member request and a group request walk to one lane: {} {}; lanes {llm_lanes:?}",
            direct.status,
            direct.text()
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `auth.chain: []` is refused at load with one text, whichever planes are configured: the same
/// refusal with every plane's destinations written as with none.
#[test]
fn empty_chain_same_refusal_every_plane() {
    let base = Scripted::start(200, &chat_answer(1, 1));
    let ca = Ca::new();
    let leaf = Leaf::new();
    let far = TlsServer::start(&ca, &leaf);
    let written = [far.destination("probe", &leaf, &ca)];
    let none: &[Destination] = &[];
    // No anonymous binding: the empty chain is the only thing refused, and the variants differ
    // only in which planes have registrations written.
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    let shapes: [(&str, &[Destination], &[Destination], &[Destination]); 3] = [
        ("base", none, none, none),
        ("tools", none, &written, none),
        ("agents", none, none, &written),
    ];
    let mut refusals = BTreeSet::new();
    let mut failures = Vec::new();
    for (tag, providers, tools, agents) in shapes {
        let shape = Shape {
            chain: "[]",
            binding: "",
            provider_plane: "llm",
            providers,
            tools,
            agents,
        };
        // The node itself, not `--validate`: the refusal is the one a boot gives, whatever else
        // `--validate` would judge first.
        let text = match boot(&format!("empty-{tag}"), &base, &shape) {
            Ok(node) => {
                failures.push(format!(
                    "{tag}: an empty chain loads and serves:\n{}",
                    node.log()
                ));
                String::new()
            }
            Err(log) => log,
        };
        // The refusal lines only: log lines carry a timestamp of their own.
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("chain"))
            .filter(|line| line.starts_with("[error]") || line.starts_with("  - "))
            .collect();
        if lines.is_empty() {
            failures.push(format!(
                "{tag}: the refusal does not name the chain:\n{text}"
            ));
        }
        refusals.insert(lines.join("\n"));
    }
    if refusals.len() != 1 {
        failures.push(format!(
            "the empty chain is refused {} ways: {refusals:?}",
            refusals.len()
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
