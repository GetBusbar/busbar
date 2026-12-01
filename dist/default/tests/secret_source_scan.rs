// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A SECRET'S SOURCE NEVER REACHES A CALLER (the root's secret-source scan, coordinator ruling
//! 2026-10-07; P095-16, OWED G:57): for every plane image this build links, a member whose secret
//! reference fails answers the caller with nothing matching the linked secret sources' own scan
//! needles (`SOURCE_SCAN_NEEDLES`, each source's `tests/source_scan_needles.json`), its path or its
//! file name. One driver per linked plane section, chosen by where that plane's member credential
//! can fail (the plane docs):
//!
//! - `agents` (A2A): an agent's credential (core's `auth: { bearer: <reference> }`, held at most
//!   its `cache_max_s`) is renewed off the request path; a source that answers not-found twice drops it (BUSBAR-8027
//!   revoked-at-source) and the hop is refused. Driven live: served, source removed, the refused
//!   hop's whole answer scanned.
//! - `pools`, `decisions`, `streams` (a provider's `api_key`) and `tools` (a server registration's
//!   core `auth: { bearer: <reference> }`): resolved when the registration loads and fail-closed, so a reference that does not
//!   resolve refuses boot and no caller is ever answered. Driven as a pair: the same deployment
//!   serves with the source present (so the refusal is the secret's), and with it absent the node
//!   exits before its data listener answers anything.
//!
//! A linked plane section with no driver here fails the test.

#![cfg(unix)]
#![cfg(feature = "test-harness")]

use crate::common;
use crate::e2e_support;

use std::io::Read as _;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonValueTrait as _, Value};
use e2e_support::{post_json, Deployment, Node, Reply};

/// Each linked secret source owner's `tests/source_scan_needles.json`, as the build script found
/// them (a platform path list, read at run time).
const SOURCE_SCAN_NEEDLES: &str = env!("BUSBAR_SOURCE_SCAN_NEEDLES");

/// How long a node may take to serve or to refuse.
const DEADLINE: Duration = Duration::from_secs(60);

/// The linked secret sources' own needles, plus `extra` (the reference's path and file name).
fn needles(extra: &[&str]) -> Vec<String> {
    let mut all: Vec<String> = std::env::split_paths(SOURCE_SCAN_NEEDLES)
        .filter(|file| !file.as_os_str().is_empty())
        .flat_map(|file| {
            let json = std::fs::read_to_string(&file)
                .unwrap_or_else(|error| panic!("{}: {error}", file.display()));
            let words: Vec<String> = busbar_contract::json::parse_str(&json)
                .expect("a source owner's scan needles are a JSON list of strings");
            assert!(
                !words.is_empty() && words.iter().all(|word| !word.trim().is_empty()),
                "a source owner's scan needles must not be empty"
            );
            words
        })
        .collect();
    assert!(
        !all.is_empty(),
        "the build links secret sources whose scan needles are published"
    );
    all.extend(extra.iter().map(|word| (*word).to_owned()));
    all
}

/// The whole answer a caller was handed: status, every header and the body.
fn render(reply: &Reply) -> String {
    let mut out = format!("{}\n", reply.status);
    for (name, value) in &reply.headers {
        out.push_str(&format!("{name}: {value}\n"));
    }
    out.push('\n');
    out.push_str(&reply.text());
    out
}

fn assert_clean(case: &str, render: &str, needles: &[String]) {
    let lower = render.to_ascii_lowercase();
    let found: Vec<&String> = needles
        .iter()
        .filter(|needle| lower.contains(&needle.to_ascii_lowercase()))
        .collect();
    assert!(
        found.is_empty(),
        "{case}: the caller was handed the secret's source {found:?}:\n{render}"
    );
}

#[test]
fn every_linked_door_plane_is_driven() {
    let linked: Vec<&str> = env!("BUSBAR_LINKED_SECTIONS").split_whitespace().collect();
    assert!(!linked.is_empty(), "the build links plane images");
    for section in linked {
        match section {
            "agents" => agents_lease_lapse(),
            "pools" | "decisions" | "streams" | "tools" => refused_at_load(section),
            other => panic!(
                "the linked plane section `{other}` is not driven by the secret-source scan: add its \
                 driver here (a failing secret reference on one of its members, the caller-facing \
                 answer scanned)"
            ),
        }
    }
}

// ---- agents: the leased upstream credential lapses at its source -------------------------------

const AGENT: &str = "scan-agent";
/// The agent's own credential, as the secret file holds it.
const AGENT_SECRET: &str = "agent-own-token-5c0e";
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the pin key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn signed_card(signer: &SigningKey) -> Value {
    let mut card = json!({
        "name": "scan agent",
        "description": "answers",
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
    let protected = URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "scan-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

/// The fronted agent: its card, a JSON-RPC answer to every POST, the calls it took and whether
/// each carried the agent's own credential.
struct Agent {
    port: u16,
    calls: Arc<AtomicUsize>,
    credentialed: Arc<AtomicUsize>,
}

impl Agent {
    fn start(card: Value) -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let card = Arc::new(Mutex::new(card));
        let calls = Arc::new(AtomicUsize::new(0));
        let credentialed = Arc::new(AtomicUsize::new(0));
        let (served, posts, keyed) = (
            Arc::clone(&card),
            Arc::clone(&calls),
            Arc::clone(&credentialed),
        );
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (served, posts, keyed) =
                    (Arc::clone(&served), Arc::clone(&posts), Arc::clone(&keyed));
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
                        let card = served.lock().expect("the card").clone();
                        common::upstream::respond(&mut conn, 200, &card);
                    } else if line.starts_with("POST ") {
                        posts.fetch_add(1, Ordering::SeqCst);
                        if head.lines().any(|line| {
                            line.split_once(':').is_some_and(|(name, value)| {
                                name.eq_ignore_ascii_case("authorization")
                                    && value.trim() == format!("Bearer {AGENT_SECRET}")
                            })
                        }) {
                            keyed.fetch_add(1, Ordering::SeqCst);
                        }
                        let id = busbar_contract::json::parse_value(&body)
                            .map(|request| request["id"].clone())
                            .unwrap_or_default();
                        let answer = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "message": {
                                "messageId": "agent-reply-1",
                                "role": "ROLE_AGENT",
                                "parts": [{ "text": "answered" }],
                            }},
                        });
                        common::upstream::respond(&mut conn, 200, &answer);
                    } else {
                        common::upstream::respond(&mut conn, 404, &json!({}));
                    }
                });
            }
        });
        Agent {
            port,
            calls,
            credentialed,
        }
    }
}

fn operator_json(node: &Node, path: &str, body: Option<&Value>) -> Value {
    let reply = node.operator("POST", path, body);
    assert_eq!(reply.status, 200, "{path}: {}", reply.text());
    reply.json()
}

fn send_message(node: &Node, token: &str) -> Reply {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "SendMessage",
        "params": { "message": {
            "messageId": "caller-1",
            "role": "ROLE_USER",
            "parts": [{ "text": "hello" }],
        }},
    });
    post_json(
        node.data,
        &format!("/a2a/agents/{AGENT}"),
        token,
        body.to_string().as_bytes(),
    )
}

fn refused(reply: &Reply) -> bool {
    !(200..300).contains(&reply.status) || reply.text().contains("\"error\"")
}

fn agents_lease_lapse() {
    let root = SigningKey::from_seed(&[7; 32]).expect("an Ed25519 seed");
    let pin = STANDARD.encode([&SPKI_HEAD[..], &root.verifying_key().to_bytes()[..]].concat());
    let agent = Agent::start(signed_card(&root));
    let holder = scratch("agents");
    let secret = holder.join("agent-credential.secret");
    std::fs::write(&secret, AGENT_SECRET).expect("write the agent's credential");
    let path = secret.to_str().expect("a UTF-8 path").to_owned();
    // The current (`format: 2`) section: the agent's credential is core's outbound `auth` bearer,
    // held at most two seconds (what the plane's `open` converts a 1.5 `upstream_credential` with
    // `lease_ttl_ms: 2000` to), and its pinned root is core's trust approval. The plane declares no
    // secret position of its own, so a 1.5 `upstream_credential.secret` reference is refused at
    // bind before `open` could convert it.
    let node = Deployment::new("secret-scan-agents")
        .section(&format!(
            "agents:\n  format: 2\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
             allow_private: true\n      pin: jws_issuer_key\n      \
             auth: {{ bearer: {{ file: \"{path}\" }}, cache_max_s: 2 }}\n\
             trust:\n  agents:\n    {AGENT}:\n      \
             root: {{ mechanism: jws_issuer_key, key: \"{pin}\" }}\n",
            port = agent.port,
        ))
        .boot();
    let report = operator_json(
        &node,
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        None,
    );
    let fingerprint = report["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("connect states the card's fingerprint: {report}"))
        .to_owned();
    operator_json(
        &node,
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    let token = node
        .mint(&json!({
            "name": "secret-scan-agents",
            "audience": format!("http://127.0.0.1:{}/a2a", node.data),
            // The a2a plane's own grant, `allowed_<root term>`: the admin mint takes no raw scope list.
            "allowed_agents": [AGENT],
        }))
        .token;

    let served = send_message(&node, &token);
    assert!(
        !refused(&served),
        "the agent is served while its credential resolves: {} {}",
        served.status,
        served.text()
    );
    assert_eq!(
        agent.credentialed.load(Ordering::SeqCst),
        agent.calls.load(Ordering::SeqCst),
        "every hop carried the agent's own credential"
    );
    assert!(
        agent.calls.load(Ordering::SeqCst) >= 1,
        "the hop reached the agent"
    );

    // The source goes away: the next renewal reads not-found twice and the credential is dropped.
    std::fs::remove_file(&secret).expect("remove the agent's credential");
    let deadline = Instant::now() + DEADLINE;
    let refused_reply = loop {
        let before = agent.calls.load(Ordering::SeqCst);
        let reply = send_message(&node, &token);
        if refused(&reply) {
            assert_eq!(
                agent.calls.load(Ordering::SeqCst),
                before,
                "the refused hop never reached the agent"
            );
            break reply;
        }
        assert!(
            Instant::now() < deadline,
            "a credential whose source is gone is still presented after {DEADLINE:?}; log:\n{}",
            node.log()
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    let name = secret
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a file name");
    assert_clean(
        "agents: an agent whose credential's source is gone",
        &render(&refused_reply),
        &needles(&[&path, name]),
    );
    // The refusal is observable the moment the value is dropped; the node writes its BUSBAR-8027 line
    // just after, so wait for it within the same deadline (the guard still requires the line).
    while !node.log().contains("8027") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(250));
    }
    assert!(
        node.log().contains("8027"),
        "the operator is told the credential lapsed at its source (BUSBAR-8027); log:\n{}",
        node.log()
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&holder);
}

// ---- pools, decisions, streams, tools: the reference is resolved when the member loads ---------

fn scratch(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-secret-scan-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    dir
}

/// The SHA-256 of [`e2e_support::ADMIN_TOKEN`]: the operator credential is the admin-tokens
/// plugin's `settings: {sha256}`, as the e2e deployments write it.
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The catalog and the plane part of one deployment whose member's credential is `{file: <path>}`.
fn member_of(section: &str, path: &str, data: u16, admin: u16) -> (String, String) {
    // A keyed provider states its egress style (`auth: bearer`): the 1.6 shape the line refuses
    // without (BUSBAR-9007 "states no `auth:`"), as the other dist fixtures write it.
    let openai = "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n  auth: bearer\n";
    let keyed = format!("providers:\n  mock:\n    api_key: {{ file: \"{path}\" }}\n");
    match section {
        "pools" => (
            openai.to_owned(),
            format!("{keyed}pools:\n  models:\n    test-model:\n      provider: mock\n  e2e:\n    members:\n      - {{ model: test-model }}\n"),
        ),
        // The streaming plane's member is on a provider of its own word (openai_realtime): `openai` is
        // the llm plane's, and a member on it is refused (A3 F2). No `error_map`: no image reaching it
        // owns that key.
        "streams" => (
            "mock:\n  protocol: openai_realtime\n  base_url: \"http://127.0.0.1:9\"\n  auth: bearer\n"
                .to_owned(),
            format!(
                "{keyed}streams:\n  models:\n    test-model:\n      provider: mock\n  session:\n    model: test-model\n  context_window_tokens: 16384\n"
            ),
        ),
        "decisions" => (
            "typesafe:\n  protocol: jev\n  base_url: \"http://127.0.0.1:9\"\n".to_owned(),
            format!(
                "providers:\n  typesafe:\n    api_key: {{ file: \"{path}\" }}\n    auth: bearer\n\
                 decisions:\n  ingress: {{ listen: \"127.0.0.1:{ingress}\" }}\n  \
                 insecure_transport: {{ accept: plaintext, reason: \"loopback test upstream\" }}\n  \
                 catalog:\n    jev-1:\n      description: \"secret-source scan fixture\"\n      \
                 release_date: \"2026-11-09\"\n  models:\n    jev-1:\n      provider: typesafe\n  \
                 rate_card:\n    jev-1: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}\n",
                ingress = common::boot::free_port(),
            ),
        ),
        "tools" => {
            // A tool server's credential is core's `auth: { bearer: <reference> }` on its
            // registration (the mcp plane declares no secret path of its own; e2e_mcp_upstream_auth
            // writes it so): an https server pinned to a CA and SPKI made here. Nothing listens on
            // its port, and nothing needs to: the reference resolves when the registration loads.
            let (ca_pem, pin) = tool_server_trust();
            (
                "{}\n".to_owned(),
                format!(
                    "providers: {{}}\ntools:\n  format: 2\n  \
                     canonical_uri: \"http://127.0.0.1:{data}/mcp\"\n  \
                     resource: {{ authorization_servers: [\"http://127.0.0.1:{admin}\"] }}\n  \
                     servers:\n    s1:\n      url: \"https://127.0.0.1:9/mcp\"\n      \
                     tls:\n        trust: {ca_pem}\n        pin_spki: [\"{pin}\"]\n      \
                     auth:\n        bearer: {{ module: file, settings: {{ path: \"{path}\" }} }}\n      \
                     core_upstream: true\n      allow_private: true\n      \
                     pin:\n        mechanism: cert_spki\n",
                    ca_pem = busbar_contract::json::to_string(&ca_pem)
                        .expect("a YAML-compatible PEM string"),
                ),
            )
        }
        other => unreachable!("no member fixture for `{other}`"),
    }
}

/// A CA certificate (PEM) and the hex SHA-256 SPKI pin of a leaf key it would sign: the trust a
/// tool server's https registration states.
fn tool_server_trust() -> (String, String) {
    use busbar_contract::crypto::testing::rcgen::{self, PublicKeyData as _};
    let ca_key = rcgen::KeyPair::generate().expect("a CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("CA parameters");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).expect("the CA certificate");
    let leaf_key = rcgen::KeyPair::generate().expect("a tool server key");
    let mut h = busbar_contract::crypto::Sha256::new();
    h.update(&leaf_key.subject_public_key_info());
    (ca.pem(), hex::encode(h.finish()))
}

enum Outcome {
    Served(Child),
    Refused(String),
}

/// Write the deployment and start the real binary on it: it serves (its data listener answers
/// `/healthz`) or it exits first.
fn start(dir: &Path, section: &str, path: &str) -> (Outcome, u16) {
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let (catalog, members) = member_of(section, path, data, admin);
    std::fs::write(dir.join("providers.yaml"), catalog).expect("write providers.yaml");
    let signing = common::chat_spend::signing_key(dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "config_version: 1\nlisten: \"127.0.0.1:{data}\"\nadmin_listen: \"127.0.0.1:{admin}\"\n\
             listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
             admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}\n\
             admin_require_mtls: false\nstore: {{module: memory}}\npublic_url: \"http://127.0.0.1:{data}\"\n\
             identity-providers:\n  admin-tokens:\n    module: admin-tokens\n    \
             settings: {{ sha256: \"{ADMIN_TOKEN_SHA256}\" }}\n\
             auth:\n  chain: [keys]\n  signing_key: {{ file: \"{signing}\" }}\n  admin_auth: [admin-tokens]\n\
             {members}",
            signing = signing.display(),
        ),
    )
    .expect("write config.yaml");
    let log = dir.join("node.log");
    let out = std::fs::File::create(&log).expect("the node's log");
    let mut child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", &config)
        .env_remove("BUSBAR_PROVIDERS")
        .env("BUSBAR_ADMIN_TOKEN", e2e_support::ADMIN_TOKEN)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(out.try_clone().expect("the node's log, twice"))
        .stderr(out)
        .spawn()
        .expect("spawn busbar");
    let deadline = Instant::now() + DEADLINE;
    loop {
        if child.try_wait().expect("poll busbar").is_some() {
            let mut text = String::new();
            let _ = std::fs::File::open(&log).and_then(|mut f| f.read_to_string(&mut text));
            return (Outcome::Refused(text), data);
        }
        if common::boot::healthz_answers(data) {
            return (Outcome::Served(child), data);
        }
        assert!(
            Instant::now() < deadline,
            "{section}: busbar neither served nor refused in {DEADLINE:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn refused_at_load(section: &str) {
    // The control: the same deployment with its member's source present serves, so what refuses
    // below is the secret reference and nothing else.
    let present = scratch(section);
    let secret = present.join("member-credential.secret");
    std::fs::write(&secret, "member-own-credential-9d41").expect("write the member's credential");
    match start(&present, section, secret.to_str().expect("a UTF-8 path")) {
        (Outcome::Served(mut child), _) => {
            let _ = child.kill();
            let _ = child.wait();
        }
        (Outcome::Refused(log), _) => {
            panic!("{section}: the control deployment (its source present) must serve; log:\n{log}")
        }
    }
    let _ = std::fs::remove_dir_all(&present);

    let absent = scratch(section);
    let missing = absent.join("member-credential.secret");
    let path = missing.to_str().expect("a UTF-8 path").to_owned();
    let (outcome, data) = start(&absent, section, &path);
    let log = match outcome {
        Outcome::Refused(log) => log,
        Outcome::Served(mut child) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{section}: a member whose secret reference does not resolve was served")
        }
    };
    // The operator (not a caller) is told the boot refused on the member's secret: the control above
    // served, so this refusal is the reference's, and it names the secret source module.
    assert!(
        log.contains("secret module 'file'") && log.contains("did not resolve"),
        "{section}: the operator is told the member's secret reference did not resolve; log:\n{log}"
    );
    // No caller is answered: the data listener never took a connection, so nothing a caller could
    // read carries the source.
    assert!(
        TcpStream::connect(("127.0.0.1", data)).is_err(),
        "{section}: the refused node's data listener answers"
    );
    let name = missing
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a file name");
    assert_clean(section, "", &needles(&[&path, name]));
    let _ = std::fs::remove_dir_all(&absent);
}
