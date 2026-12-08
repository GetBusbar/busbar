// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `inbound_table`: every route the product serves, asked by four callers, against the real
//! binary with every plane linked. One row of `inbound_table/routes.tsv` per route; one cell per
//! caller: no credential, a credential nobody issued, a good unrestricted key, and a good key
//! whose grant names nothing the route reaches. The table is the proof of inbound admission:
//!
//! - every v1.5.5 route answers something other than 401 to a valid key;
//! - an unverified caller receives the same answer on every route and on none (status, body
//!   bytes; only `WWW-Authenticate` is a route's own, where the table says `+challenge`), save
//!   where the route's plane states a refusal envelope: there the refusal wears that dialect's
//!   documented 4xx (Bedrock 403), still decided before any dial;
//! - a verified caller on an unknown path is told 404, on a wrong method (a plane route's or a core
//!   route's, `POST /healthz`) 405 with `Allow`;
//! - a restricted key is refused 403 where the route judges a grant, and only there;
//! - no "is not served" line in the boot log gives the engine's own reason.
//!
//! A cell that expects 200 is checked as ADMITTED: the status is none of the statuses admission
//! answers (401, 403, 404, 405, 413). What the plane then makes of a generic mock upstream is
//! the plane's own suite's subject, not this table's.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
/// The operator's root and the card it signs, shared with the A2A end-to-end tests.
#[path = "e2e_support/signed_card.rs"]
mod signed_card;

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

const ROUTES: &str = include_str!("inbound_table/routes.tsv");
const PLANE_SECTIONS: &str = include_str!("fixtures/law7_plane_sections.yaml");
const ADMIN_TOKEN: &str = "inbound-table-admin";

/// The planes that state D_REFUSAL_ENVELOPE on every route they serve (plane-decisions
/// `src/plane.rs` describe, pinned in dist/default/Cargo.toml): core's unverified 401 is rendered
/// in the route's dialect, so those rows answer one body per route, not core's (D311).
const ENVELOPE_PLANES: [&str; 1] = ["decisions"];

/// An unverified 401 as the caller read it: its body, challenge and content type.
type Unverified = (Vec<u8>, Option<String>, Option<String>);

/// The statuses admission answers: a cell that expects to be served must be none of them.
const ADMISSION_STATUSES: [u16; 5] = [401, 403, 404, 405, 413];

/// What one cell of the table expects.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Expect {
    status: u16,
    /// `+challenge`: the 401 carries a `WWW-Authenticate` naming `resource_metadata`.
    challenge: bool,
    /// `+Allow`: the 405 carries an `Allow` header.
    allow: bool,
}

impl Expect {
    fn parse(cell: &str) -> Expect {
        let (status, extra) = cell.split_once('+').unwrap_or((cell, ""));
        Expect {
            status: status
                .parse()
                .unwrap_or_else(|_| panic!("routes.tsv: `{cell}` is not a status")),
            challenge: extra == "challenge",
            allow: extra == "Allow",
        }
    }
}

/// One row of the table.
#[derive(Debug, Clone)]
struct Row {
    id: String,
    method: String,
    path: String,
    /// The plane that serves the row (`core`, `llm`, `mcp`, ...).
    plane: String,
    /// The admission the row names (`walk:pool`, `upgrade:streaming`, `public`, ...).
    admission: String,
    body: String,
    /// In caller order: no credential, bad credential, good key, key without the grant.
    cells: [Expect; 4],
}

const CALLERS: [&str; 4] = [
    "no credential",
    "bad credential",
    "good key",
    "key without the grant",
];

fn rows() -> Vec<Row> {
    let mut lines = ROUTES
        .split("\n\n")
        .next()
        .expect("the first table")
        .lines();
    let header: Vec<&str> = lines.next().expect("a header").split('\t').collect();
    let at = |name: &str| {
        header
            .iter()
            .position(|column| *column == name)
            .unwrap_or_else(|| panic!("routes.tsv has no `{name}` column"))
    };
    let (id, method, path, plane, admission, body) = (
        at("row"),
        at("method"),
        at("path"),
        at("plane"),
        at("admission"),
        at("body"),
    );
    let cells = [
        at("no_credential"),
        at("bad_credential"),
        at("good_key"),
        at("key_without_the_grant"),
    ];
    lines
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), header.len(), "routes.tsv: `{line}`");
            Row {
                id: fields[id].to_owned(),
                method: fields[method].to_owned(),
                path: fields[path].to_owned(),
                plane: fields[plane].to_owned(),
                admission: fields[admission].to_owned(),
                body: fields[body].to_owned(),
                cells: cells.map(|cell| Expect::parse(fields[cell])),
            }
        })
        .collect()
}

/// The request a row's `body` word stands for: its content type and bytes (and, for the
/// trailers word, that the request ends in a trailer section). A chat body names `test-model`
/// (an Anthropic member, which speaks chat and count_tokens only); a one-shot body names the
/// model whose member speaks that operation, as a v1.5.5 operator configured it: `oai-model`
/// (OpenAI: embeddings, moderation, images, audio), `co-model` (Cohere: embed, rerank) and
/// `gem-model` (Gemini).
fn body_of(word: &str, cap: usize) -> (Option<&'static str>, Vec<u8>, bool) {
    const JSON: Option<&str> = Some("application/json");
    let text = |s: &str| s.as_bytes().to_vec();
    match word {
        "-" => (None, Vec::new(), false),
        "json-empty" => (JSON, text("{}"), false),
        "form" => (
            Some("application/x-www-form-urlencoded"),
            text("grant_type=client_credentials"),
            false,
        ),
        "anthropic-chat" | "bedrock-chat" | "bedrock-invoke" => (
            JSON,
            text(
                r#"{"model":"test-model","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#,
            ),
            false,
        ),
        // Anthropic's count_tokens takes the Messages body without `max_tokens`.
        "openai-chat" | "cohere-chat" | "anthropic-count" => (
            JSON,
            text(r#"{"model":"test-model","messages":[{"role":"user","content":"hi"}]}"#),
            false,
        ),
        "openai-responses" => (JSON, text(r#"{"model":"test-model","input":"hi"}"#), false),
        "gemini-interaction" => (JSON, text(r#"{"model":"gem-model","input":"hi"}"#), false),
        "openai-embeddings" => (JSON, text(r#"{"model":"oai-model","input":"hi"}"#), false),
        "openai-moderation" => (JSON, text(r#"{"model":"oai-model","input":"hi"}"#), false),
        "openai-image" => (
            JSON,
            text(r#"{"model":"oai-model","prompt":"a dot"}"#),
            false,
        ),
        "openai-speech" => (
            JSON,
            text(r#"{"model":"oai-model","input":"hi","voice":"alloy"}"#),
            false,
        ),
        "multipart-audio" => (
            Some("multipart/form-data; boundary=inb"),
            text(
                "--inb\r\ncontent-disposition: form-data; name=\"model\"\r\n\r\noai-model\r\n\
                 --inb\r\ncontent-disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\n\
                 content-type: audio/wav\r\n\r\nRIFF\r\n--inb--\r\n",
            ),
            false,
        ),
        "cohere-embed" => (
            JSON,
            text(r#"{"model":"co-model","texts":["hi"],"input_type":"search_document"}"#),
            false,
        ),
        "cohere-rerank" => (
            JSON,
            text(r#"{"model":"co-model","query":"hi","documents":["a","b"]}"#),
            false,
        ),
        "gemini-chat" | "gemini-image" => (
            JSON,
            text(r#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#),
            false,
        ),
        "gemini-embed" => (
            JSON,
            text(r#"{"content":{"parts":[{"text":"hi"}]}}"#),
            false,
        ),
        "gemini-batch-embed" => (
            JSON,
            text(
                r#"{"requests":[{"model":"models/gem-model","content":{"parts":[{"text":"hi"}]}}]}"#,
            ),
            false,
        ),
        "gemini-predict" => (JSON, text(r#"{"instances":[{"prompt":"a dot"}]}"#), false),
        "bedrock-converse" => (
            JSON,
            text(r#"{"messages":[{"role":"user","content":[{"text":"hi"}]}]}"#),
            false,
        ),
        "mcp-initialize" => (
            JSON,
            text(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"inbound-table","version":"1"}}}"#,
            ),
            false,
        ),
        "a2a-send" => (
            JSON,
            text(
                r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hi"}],"messageId":"m1"}}}"#,
            ),
            false,
        ),
        // The decisions plane's models (law7_plane_sections.yaml): `jev-1` on a jev member, and
        // `nano-1` on a nanojev one (a legacy ingress reaches a member of its own dialect only).
        "jev" => (
            JSON,
            text(
                r#"{"model":"jev-1","questions":{"q":{"type":"choice","instructions":"pick one","criteria":{"a":"first","b":"second"}}},"state":[{"role":"user","text":"hi"}]}"#,
            ),
            false,
        ),
        "nanojev" => (
            JSON,
            text(
                r#"{"model":"nano-1","states":[{"id":"q","questions":{"q":{"type":"choice","instructions":"pick one","criteria":{"a":"first","b":"second"}}},"state":"hi"}]}"#,
            ),
            false,
        ),
        "classify" => (
            JSON,
            text(
                r#"{"version":1,"model":"jev-1","messages":[{"role":"user","text":"hi"}],"tiers":[{"label":"easy","description":"simple"},{"label":"hard","description":"complex"}]}"#,
            ),
            false,
        ),
        "realtime-mint" => (
            JSON,
            text(r#"{"session":{"type":"realtime","model":"voice-model"}}"#),
            false,
        ),
        // One byte past the configured cap, with its length declared.
        "oversized" => (JSON, vec![b' '; cap + 1], false),
        "trailers" => (
            JSON,
            text(r#"{"model":"test-model","messages":[{"role":"user","content":"hi"}]}"#),
            true,
        ),
        other => panic!("routes.tsv: unknown body word `{other}`"),
    }
}

struct Booted {
    child: Child,
    dir: PathBuf,
    data: String,
    admin: String,
    log: PathBuf,
}

impl Drop for Booted {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The fronted agent the fixture registers (law7_plane_sections.yaml `agents:`), as the rows name it.
const AGENT: &str = "billing";

/// The seed of the operator's root key that pins [`AGENT`].
const AGENT_ROOT_SEED: u8 = 1;

/// The fronted agent: its card, signed by the operator's root, at the well-known path, and a
/// JSON-RPC answer to every POST. Only an approved agent serves, and only a rooted pin is
/// approvable (plane-a2a docs/a2a.md "What Busbar verifies"), so a caller the grant admits meets a
/// serving agent and the grant is the one judgement that refuses the others. Its port.
fn start_fronted_agent() -> u16 {
    use busbar_contract::json::json;
    let card = signed_card::sign_card(
        json!({
            "name": "billing agent",
            "description": "the inbound table's fronted agent",
            "version": "1",
            "protocolVersion": "1.0",
            "capabilities": {},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [],
            "supportedInterfaces": [
                { "url": "http://agent.invalid/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0" }
            ],
        }),
        &signed_card::key(AGENT_ROOT_SEED),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the fronted agent");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let card = card.clone();
            std::thread::spawn(move || {
                let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                let line = head.lines().next().unwrap_or_default();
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
                            "parts": [{ "text": "done" }],
                        }},
                    });
                    common::upstream::respond(&mut conn, 200, &answer);
                } else {
                    common::upstream::respond(&mut conn, 404, &json!({}));
                }
            });
        }
    });
    port
}

/// The operator connects [`AGENT`] and approves the fingerprint connect reported (plane-a2a
/// docs/a2a.md "Admin"): without it the registration stays pending and serves no one.
fn approve_fronted_agent(rt: &tokio::runtime::Runtime, booted: &Booted) {
    let connected = send(
        rt,
        &booted.admin,
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        Some(ADMIN_TOKEN),
        (None, Vec::new(), false),
    );
    let report = String::from_utf8_lossy(&connected.body).into_owned();
    assert_eq!(connected.status, 200, "connect reports: {report}");
    let fingerprint = busbar_contract::json::parse_value(&connected.body)
        .ok()
        .and_then(|report| report["fingerprint"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {report}"));
    let approved = send(
        rt,
        &booted.admin,
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(ADMIN_TOKEN),
        (
            Some("application/json"),
            format!(r#"{{"fingerprint":"{fingerprint}"}}"#).into_bytes(),
            false,
        ),
    );
    assert_eq!(
        approved.status,
        200,
        "the operator approves the fingerprint connect reported: {}",
        String::from_utf8_lossy(&approved.body)
    );
}

/// The body cap the fixture configures (`limits.request_body_max_bytes`).
const BODY_CAP: usize = 64 * 1024;

fn boot(upstream: &str, with_planes: bool) -> Booted {
    let dir = std::env::temp_dir().join(format!(
        "busbar-inbound-table-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (data_port, admin_port) = (common::boot::free_port(), common::boot::free_port());
    let key = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("generate a signing key");
    assert!(key.status.success(), "--generate-signing-key");
    std::fs::write(dir.join("signing.key"), &key.stdout).unwrap();
    let planes = if with_planes {
        let agent_port = start_fronted_agent();
        let mut planes = PLANE_SECTIONS
            .replace("{data_port}", &data_port.to_string())
            .replace("{admin_port}", &admin_port.to_string())
            .replace("{agent_port}", &agent_port.to_string());
        planes.push_str(&signed_card::trust_section(
            AGENT,
            &signed_card::root_of(&signed_card::key(AGENT_ROOT_SEED)),
        ));
        planes
    } else {
        String::new()
    };
    let plugins = stage_plugins(&dir, with_planes);
    // A resolved provider entry needs `error_map` (the llm plane's provider schema). One provider
    // per dialect whose one-shot operations a v1.5.5 route reaches (an Anthropic member speaks
    // chat and count_tokens only). The decisions plane speaks only decisions dialects, so its
    // models name a jev provider (`decide`) and a nanojev one (`nano`) at the same mock upstream; the
    // streaming plane's members name a provider of its own word (`rt`, openai_realtime; no `error_map`,
    // which no image reaching it owns).
    std::fs::write(
        dir.join("providers.yaml"),
        format!(
            "mock:\n  protocol: anthropic\n  base_url: \"{upstream}\"\n  error_map: {{}}\n\
             oai:\n  protocol: openai\n  base_url: \"{upstream}\"\n  error_map: {{}}\n\
             co:\n  protocol: cohere\n  base_url: \"{upstream}\"\n  error_map: {{}}\n\
             gem:\n  protocol: gemini\n  base_url: \"{upstream}\"\n  error_map: {{}}\n\
             decide:\n  protocol: jev\n  base_url: \"{upstream}\"\n\
             nano:\n  protocol: nanojev\n  base_url: \"{upstream}\"\n\
             rt:\n  protocol: openai_realtime\n  base_url: \"{upstream}\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data_port}"
admin_listen: "127.0.0.1:{admin_port}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test node" }}
admin_require_mtls: false
store: {{module: memory}}
public_url: "http://127.0.0.1:{data_port}"
limits:
  request_body_max_bytes: {BODY_CAP}
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{admin_sha}" }}
  # The Bedrock routes run `auth.chain` like every route (1.6.0: a route's credential header
  # chooses no verifier): `aws` verifies SigV4 there, and `keys` before it reads a Busbar key
  # from `authorization` as a Bearer (bedrock_bearer_keys_chain.rs).
  aws: {{ module: sigv4, issued_kinds: [sigv4] }}
auth:
  chain: [keys, aws]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
    allow_private: true
  oai:
    api_key: {{ env: MOCK_KEY }}
    allow_private: true
  co:
    api_key: {{ env: MOCK_KEY }}
    allow_private: true
  gem:
    api_key: {{ env: MOCK_KEY }}
    allow_private: true
  decide:
    api_key: {{ env: MOCK_KEY }}
    auth: bearer
    allow_private: true
  nano:
    api_key: {{ env: MOCK_KEY }}
    auth: bearer
    allow_private: true
  rt:
    api_key: {{ env: MOCK_KEY }}
    auth: bearer
    allow_private: true
pools:
  models:
    test-model:
      provider: mock
    oai-model:
      provider: oai
    co-model:
      provider: co
    gem-model:
      provider: gem
  pool-a:
    members:
      - {{ model: test-model }}
  insecure_transport: {{ accept: plaintext, reason: "loopback mock upstream" }}
{plugins}{planes}"#,
            signing = dir.join("signing.key").display(),
            admin_sha = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes())
        ),
    )
    .unwrap();
    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN)
        .stdout(log.try_clone().unwrap())
        .stderr(log);
    if !plugins.is_empty() {
        command.env(
            common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
            common::credentials::harness_release_key_hex(),
        );
    }
    let child = command.spawn().expect("spawn busbar");
    let mut booted = Booted {
        child,
        dir,
        data: format!("127.0.0.1:{data_port}"),
        admin: format!("127.0.0.1:{admin_port}"),
        log: log_path,
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let log = read_to_string(&booted.log);
        if log.matches("busbar listening").count() >= 2 {
            break;
        }
        if let Some(status) = booted.child.try_wait().expect("try_wait") {
            panic!("busbar exited before listening ({status:?}):\n{log}");
        }
        assert!(Instant::now() < deadline, "busbar did not listen:\n{log}");
        std::thread::sleep(Duration::from_millis(50));
    }
    booted
}

fn read_to_string(path: &Path) -> String {
    let mut s = String::new();
    if let Ok(mut f) = std::fs::File::open(path) {
        let _ = f.read_to_string(&mut s);
    }
    s
}

/// The variable a runner names the Prometheus export image by (as `metrics_scrape.rs` reads it).
/// 1.6.0 links no Prometheus exporter: it is the separately installed `busbar-export-prometheus`
/// plugin, and the data listener's `/metrics` exists only when one is configured (operations.md,
/// "Health & readiness"; in v1.5.5 too). Unset, no exporter is configured here.
const PROMETHEUS_IMAGE: &str = "BUSBAR_TEST_EXPORT_PROMETHEUS_CDYLIB";

/// The variable a runner names the websocket transport image by (as `e2e_websocket_upgrade.rs`
/// reads it, `e2e_support::WS_TRANSPORT_IMAGE`). 1.6.0 links no websocket transport: without one
/// the data listener cannot carry an upgrade and answers every upgrade request 501 before its
/// grant is judged, so the upgrade row (N08b) is staged one.
const WS_TRANSPORT_IMAGE: &str = "BUSBAR_TEST_TRANSPORT_WS_CDYLIB";

/// Stage the Prometheus export image (and, with the planes, the websocket transport image) under
/// `dir/plugins` as harness-signed archives, as `e2e_support::Deployment::staged_image` does, and
/// return the `plugins:` line that admits them and the `export:` section that configures the
/// exporter (empty when the runner names no image).
fn stage_plugins(dir: &Path, with_planes: bool) -> String {
    let transport = if with_planes {
        Some(("transport", WS_TRANSPORT_IMAGE))
    } else {
        None
    };
    let mut staged = false;
    let mut export = String::new();
    for (kind, variable) in [("export", PROMETHEUS_IMAGE)].into_iter().chain(transport) {
        let Some(path) = std::env::var_os(variable)
            .filter(|_| busbar_plugin_loader::admit::LOADS_DROPPED_IN_PLUGINS)
        else {
            continue;
        };
        let library = PathBuf::from(path);
        assert!(
            library.is_absolute() && library.is_file(),
            "{variable} names an existing absolute image: {}",
            library.display()
        );
        let plugins = dir.join("plugins");
        std::fs::create_dir_all(&plugins).expect("the plugins directory");
        let manifest =
            common::plugins::native_manifest(kind, &library, common::plugins::FIXTURE_PUBLISHER);
        let name = manifest.name.clone();
        let image = std::fs::read(&library).expect("the image reads");
        let archive = common::plugins::signed(
            &common::credentials::harness_release_key(),
            manifest,
            &image,
        );
        std::fs::write(plugins.join(format!("{name}.tar.gz")), archive)
            .expect("stage the signed archive");
        staged = true;
        if kind == "export" {
            export =
                "export:\n  metrics: { module: prometheus, settings: { buffer_seconds: 60 } }\n"
                    .to_owned();
        }
    }
    if !staged {
        return String::new();
    }
    format!(
        "plugins: {}\n{export}",
        common::plugins::trusted_config_document(&dir.join("plugins"))
    )
}

/// What one request was answered with.
#[derive(Debug, Clone)]
struct Answered {
    status: u16,
    body: Vec<u8>,
    challenge: Option<String>,
    allow: Option<String>,
    content_type: Option<String>,
}

fn send(
    rt: &tokio::runtime::Runtime,
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: (Option<&'static str>, Vec<u8>, bool),
) -> Answered {
    try_send(rt, addr, method, path, token, body).expect("the request is answered, not cut")
}

fn try_send(
    rt: &tokio::runtime::Runtime,
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: (Option<&'static str>, Vec<u8>, bool),
) -> Result<Answered, reqwest::Error> {
    let (content_type, bytes, trailers) = body;
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("client");
        let method = reqwest::Method::from_bytes(method.as_bytes()).expect("method");
        let mut req = client.request(method, format!("http://{addr}{path}"));
        if let Some(token) = token {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(content_type) = content_type {
            req = req.header(reqwest::header::CONTENT_TYPE, content_type);
        }
        // A client library sends no trailer section: that request is written by hand.
        assert!(
            !trailers,
            "a trailer section is written by send_with_trailers"
        );
        let resp = req.body(bytes).send().await?;
        let header = |name: reqwest::header::HeaderName| {
            resp.headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        Ok(Answered {
            status: resp.status().as_u16(),
            challenge: header(reqwest::header::WWW_AUTHENTICATE),
            allow: header(reqwest::header::ALLOW),
            content_type: header(reqwest::header::CONTENT_TYPE),
            body: resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default(),
        })
    })
}

/// A request whose chunked body ends in a trailer section (RFC 9112 section 7.1.2), written by
/// hand: a client library sends no trailers. The listener refuses it 400 to a verified caller
/// (refusal row 8, read with the body, after the caller is verified).
fn send_with_trailers(addr: &str, method: &str, path: &str, token: Option<&str>) -> Answered {
    let (content_type, body, _) = body_of("trailers", BODY_CAP);
    let mut request = request_head(addr, method, path, token);
    if let Some(content_type) = content_type {
        request.push_str(&format!("content-type: {content_type}\r\n"));
    }
    request.push_str("transfer-encoding: chunked\r\ntrailer: x-checksum\r\n\r\n");
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
    bytes.extend_from_slice(&body);
    bytes.extend_from_slice(b"\r\n0\r\nx-checksum: 1\r\n\r\n");
    send_raw(addr, &bytes)
}

/// A request that asks to switch to websocket (RFC 6455 section 4.1), written by hand so its
/// answer's head is read whatever it is (a 101 has no body): an upgrade route's admission judges
/// exactly this request.
fn send_upgrade(addr: &str, method: &str, path: &str, token: Option<&str>) -> Answered {
    let mut request = request_head(addr, method, path, token);
    request.push_str(
        "connection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\n\
         sec-websocket-key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n",
    );
    send_raw(addr, request.as_bytes())
}

/// The request line and the fields every hand-written request carries, unterminated.
fn request_head(addr: &str, method: &str, path: &str, token: Option<&str>) -> String {
    let mut head = format!("{method} {path} HTTP/1.1\r\nhost: {addr}\r\n");
    if let Some(token) = token {
        head.push_str(&format!("authorization: Bearer {token}\r\n"));
    }
    head
}

/// Write `request` on a fresh connection and read the answer: its head, then its body by its
/// stated length or its chunks (a 101 has none).
fn send_raw(addr: &str, request: &[u8]) -> Answered {
    use std::io::Write as _;
    let mut conn = std::net::TcpStream::connect(addr).expect("connect to the data listener");
    conn.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    conn.write_all(request).expect("write the request");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut more = |buf: &mut Vec<u8>| -> bool {
        match conn.read(&mut chunk) {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                true
            }
        }
    };
    let head_end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        assert!(more(&mut buf), "the listener closed before it answered");
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("a status line: {head}"));
    let fields: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let field = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
    };
    let mut body = buf[head_end..].to_vec();
    if status != 101 {
        if let Some(length) = field("content-length").and_then(|v| v.parse::<usize>().ok()) {
            while body.len() < length && more(&mut body) {}
            body.truncate(length);
        } else if field("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            while !body.windows(5).any(|w| w == b"0\r\n\r\n") && more(&mut body) {}
            body = dechunked(&body);
        }
    }
    Answered {
        status,
        body,
        challenge: field("www-authenticate"),
        allow: field("allow"),
        content_type: field("content-type"),
    }
}

/// A chunked body's data, its chunk sizes and terminator removed.
fn dechunked(mut wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(at) = wire.windows(2).position(|w| w == b"\r\n") {
        let size = String::from_utf8_lossy(&wire[..at]);
        let size = size.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size, 16) else {
            break;
        };
        let start = at + 2;
        if size == 0 || wire.len() < start + size {
            break;
        }
        out.extend_from_slice(&wire[start..start + size]);
        wire = &wire[(start + size + 2).min(wire.len())..];
    }
    out
}

/// The root term each linked plane declares, read from the running node (the admin API's `/kinds`
/// rows of the plane category): the grant of a plane is `allowed_<root term>`, so the table writes
/// no term of its own.
fn root_terms(rt: &tokio::runtime::Runtime, booted: &Booted) -> Vec<String> {
    let kinds = send(
        rt,
        &booted.admin,
        "GET",
        "/api/v1/admin/kinds?category=plane",
        Some(ADMIN_TOKEN),
        (None, Vec::new(), false),
    );
    let text = String::from_utf8_lossy(&kinds.body).into_owned();
    assert_eq!(kinds.status, 200, "the kinds: {text}");
    let page = busbar_contract::json::parse_value(text.as_bytes()).expect("the kinds are JSON");
    let terms: Vec<String> = page["items"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row["root_term"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        terms.len() >= 5,
        "every linked plane declares a root term: {text}"
    );
    terms
}

/// Mint a key through the admin API: granted every item of every plane's one grant
/// (`allowed_<root term>: ["*"]`, the terms read from the node), or restricted to one pool that no
/// route of the table reaches (so the grant it holds names nothing a row asks for, and it holds no
/// other plane's grant at all: deny by default). A plane that binds an
/// audience (MCP, its `canonical_uri`) admits only a key minted for exactly that audience, so a
/// key meant for its rows names it.
fn mint(
    rt: &tokio::runtime::Runtime,
    booted: &Booted,
    name: &str,
    restricted: bool,
    audience: Option<&str>,
) -> String {
    let pools = if restricted {
        r#","allowed_pools":["a-pool-no-row-names"]"#.to_owned()
    } else {
        root_terms(rt, booted)
            .iter()
            .map(|term| format!(r#","allowed_{term}":["*"]"#))
            .collect()
    };
    mint_with_grants(rt, booted, name, &pools, audience)
}

/// Mint a key whose grant members are exactly `grants` (JSON members, each led by a comma, or
/// none at all: a key with no `allowed_` member).
fn mint_with_grants(
    rt: &tokio::runtime::Runtime,
    booted: &Booted,
    name: &str,
    grants: &str,
    audience: Option<&str>,
) -> String {
    let audience = audience
        .map(|uri| format!(r#","audience":"{uri}""#))
        .unwrap_or_default();
    let body = format!(r#"{{"name":"{name}"{grants}{audience}}}"#);
    let minted = send(
        rt,
        &booted.admin,
        "POST",
        "/api/v1/admin/keys",
        Some(ADMIN_TOKEN),
        (Some("application/json"), body.into_bytes(), false),
    );
    let text = String::from_utf8_lossy(&minted.body).into_owned();
    text.split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API must mint a key: {text}"))
        .to_owned()
}

/// Why a cell failed, or `None`.
fn judge(expect: &Expect, got: &Answered) -> Option<String> {
    if expect.status == 200 || expect.status == 101 {
        if ADMISSION_STATUSES.contains(&got.status) {
            return Some(format!(
                "expected to be admitted, was answered {}",
                got.status
            ));
        }
        return None;
    }
    if got.status != expect.status {
        return Some(format!(
            "expected {}, was answered {}",
            expect.status, got.status
        ));
    }
    if expect.status == 401 && got.challenge.is_none() {
        return Some("a 401 without WWW-Authenticate".into());
    }
    if expect.challenge
        && !got
            .challenge
            .as_deref()
            .is_some_and(|challenge| challenge.contains("resource_metadata=\"http"))
    {
        return Some(format!(
            "expected the route's challenge, got {:?}",
            got.challenge
        ));
    }
    // A 405 carries `Allow` exactly where the table says `+Allow` (RFC 9110 §15.5.6).
    if expect.status == 405 && expect.allow != got.allow.is_some() {
        return Some(format!(
            "expected Allow: {}, got {:?}",
            expect.allow, got.allow
        ));
    }
    None
}

/// ERR-CORE-method_not_allowed: a wrong method on a route core itself serves on the data listener
/// (`POST /healthz`; the route serves GET, and HEAD with it) is a wrong method, not an unknown
/// path. A verified caller is told 405 with `Allow` (RFC 9110 §15.5.6) and core's
/// `method_not_allowed` body; a caller nobody verified still receives the one 401
/// (EDG-unknown_path_and_method), so the route table is told to nobody without a credential.
#[test]
fn a_wrong_method_on_a_core_route_is_405_to_a_verified_caller_only() {
    let upstream = common::upstream::Responder::start(BTreeMap::new());
    let booted = boot(&upstream.url(), true);
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let good = mint(&rt, &booted, "core-wrong-method", false, None);
    let none = || (None, Vec::new(), false);
    for path in ["/healthz", "/livez", "/readyz"] {
        let got = send(&rt, &booted.data, "POST", path, Some(&good), none());
        assert_eq!(got.status, 405, "a verified POST {path}: {got:?}");
        assert_eq!(
            got.allow.as_deref(),
            Some("GET, HEAD"),
            "POST {path}: {got:?}"
        );
        let body: busbar_contract::json::Value =
            busbar_contract::json::parse_value(&got.body).expect("a JSON body");
        assert_eq!(body["error"]["code"], "method_not_allowed", "{body}");
        let anonymous = send(&rt, &booted.data, "POST", path, None, none());
        assert_eq!(
            anonymous.status, 401,
            "an unverified POST {path}: {anonymous:?}"
        );
    }
    let unknown = send(
        &rt,
        &booted.data,
        "POST",
        "/no/such/path",
        Some(&good),
        none(),
    );
    assert_eq!(unknown.status, 404, "{unknown:?}");
    assert_eq!(unknown.allow, None, "{unknown:?}");
}

#[test]
fn inbound_table_every_route_answers_every_caller_as_the_table_says() {
    let upstream = common::upstream::Responder::start(BTreeMap::new());
    let booted = boot(&upstream.url(), true);
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    approve_fronted_agent(&rt, &booted);
    let good = mint(&rt, &booted, "inbound-table-good", false, None);
    let narrow = mint(&rt, &booted, "inbound-table-narrow", true, None);
    // The fixture's MCP section (law7_plane_sections.yaml): canonical_uri on the data listener.
    let mcp_audience = format!("http://{}/mcp", booted.data);
    let mcp_good = mint(
        &rt,
        &booted,
        "inbound-table-mcp-good",
        false,
        Some(&mcp_audience),
    );
    let mcp_narrow = mint(
        &rt,
        &booted,
        "inbound-table-mcp-narrow",
        true,
        Some(&mcp_audience),
    );
    // The A2A plane's resource indicator is `<public_url>/a2a` (plane-a2a docs/a2a.md "The
    // audience"): its mount refuses a credential bound to any other audience.
    let a2a_audience = format!("http://{}/a2a", booted.data);
    let a2a_good = mint(
        &rt,
        &booted,
        "inbound-table-a2a-good",
        false,
        Some(&a2a_audience),
    );
    let a2a_narrow = mint(
        &rt,
        &booted,
        "inbound-table-a2a-narrow",
        true,
        Some(&a2a_audience),
    );
    let mut failures: Vec<String> = Vec::new();
    // The one unverified answer: every 401 with no declared challenge has these exact bytes, one
    // set for a caller that presented no credential and one for a caller whose presented
    // credential was rejected (RFC 6750 §3.1: only the challenge's `error` tells them apart).
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    let mut unverified: [Option<(Vec<u8>, Option<String>, Option<String>)>; 2] = [None, None];
    // The unverified 401s of routes whose plane renders them (ENVELOPE_PLANES): row, caller,
    // (body, challenge, content type).
    let mut enveloped: Vec<(String, usize, Unverified)> = Vec::new();
    let rows = rows();
    assert!(rows.len() >= 40, "routes.tsv lost rows: {}", rows.len());
    for row in &rows {
        let (good, narrow) = if row.plane == "mcp" {
            (&mcp_good, &mcp_narrow)
        } else if row.plane == "a2a" {
            (&a2a_good, &a2a_narrow)
        } else {
            (&good, &narrow)
        };
        let tokens: [Option<&str>; 4] = [
            None,
            Some("bb_not_a_key_anyone_issued"),
            Some(good),
            Some(narrow),
        ];
        for (caller, (token, expect)) in tokens.iter().zip(&row.cells).enumerate() {
            let got = if row.body == "trailers" {
                send_with_trailers(&booted.data, &row.method, &row.path, *token)
            } else if row.admission.starts_with("upgrade:") {
                send_upgrade(&booted.data, &row.method, &row.path, *token)
            } else {
                send(
                    &rt,
                    &booted.data,
                    &row.method,
                    &row.path,
                    *token,
                    body_of(&row.body, BODY_CAP),
                )
            };
            if let Some(why) = judge(expect, &got) {
                let said = String::from_utf8_lossy(&got.body);
                failures.push(format!(
                    "{} {} {} [{}]: {why}: {}",
                    row.id,
                    row.method,
                    row.path,
                    CALLERS[caller],
                    said.chars().take(240).collect::<String>()
                ));
                continue;
            }
            if got.status == 401
                && !expect.challenge
                && ENVELOPE_PLANES.contains(&row.plane.as_str())
            {
                // D311: the route's plane renders core's 401 in its dialect (D_REFUSAL_ENVELOPE,
                // spec/arch/E01-NAMES.md): judged after the loop against core's challenge, and the
                // body byte-identical for both unverified callers of this route.
                enveloped.push((
                    row.id.clone(),
                    caller,
                    (
                        got.body.clone(),
                        got.challenge.clone(),
                        got.content_type.clone(),
                    ),
                ));
            } else if got.status == 401 && !expect.challenge {
                let this = (
                    got.body.clone(),
                    got.challenge.clone(),
                    got.content_type.clone(),
                );
                let presented = usize::from(token.is_some());
                match &unverified[presented] {
                    None => unverified[presented] = Some(this),
                    Some(first) if *first == this => {}
                    Some((body, challenge, content_type)) => failures.push(format!(
                        "{} {} {} [{}]: its 401 is not the one unverified answer: {:?} {:?} {} (the one: {:?} {:?} {})",
                        row.id,
                        row.method,
                        row.path,
                        CALLERS[caller],
                        this.2,
                        this.1,
                        String::from_utf8_lossy(&this.0),
                        content_type,
                        challenge,
                        String::from_utf8_lossy(body)
                    )),
                }
            }
        }
    }
    // D311: an enveloped route's 401 carries core's challenge and content type, and its body is
    // the plane's one rendering of the route: the same bytes for no credential and a rejected one.
    let core_challenge = ["Bearer", "Bearer error=\"invalid_token\""];
    for (id, caller, (body, challenge, content_type)) in &enveloped {
        let presented = usize::from(*caller != 0);
        if content_type.as_deref() != Some("application/json")
            || challenge.as_deref() != Some(core_challenge[presented])
        {
            failures.push(format!(
                "{id} [{}]: its enveloped 401 is not core's challenge and content type: {challenge:?} {content_type:?}",
                CALLERS[*caller]
            ));
        }
        let same_route: Vec<&Vec<u8>> = enveloped
            .iter()
            .filter(|(other, _, _)| other == id)
            .map(|(_, _, (other_body, _, _))| other_body)
            .collect();
        if same_route.len() != 2 || same_route.iter().any(|other| *other != body) {
            failures.push(format!(
                "{id} [{}]: its enveloped 401 is not the route's one unverified answer: {}",
                CALLERS[*caller],
                String::from_utf8_lossy(body)
            ));
        }
    }
    let [Some(absent), Some(rejected)] = unverified else {
        panic!("the table has unverified cells with and without a presented credential")
    };
    for ((body, challenge, content_type), expected) in [
        (absent, "Bearer"),
        (rejected, "Bearer error=\"invalid_token\""),
    ] {
        assert_eq!(content_type.as_deref(), Some("application/json"));
        assert_eq!(challenge.as_deref(), Some(expected));
        assert_eq!(
            body,
            br#"{"error":{"code":"authentication_required","message":"authentication required"}}"#
        );
    }
    // No route is left unserved for a reason that is the engine's: the only lines permitted
    // name the operator's configuration (a ticket or signature verifier this fixture has none of).
    let log = read_to_string(&booted.log);
    for line in log.lines().filter(|line| line.contains("is not served")) {
        let operators = [
            "no configured auth instance reads",
            "no signature verifier is configured",
            "no transport on this listener can carry an upgrade",
            "the chain admits the shared anonymous caller",
            "none is configured",
        ];
        if !operators.iter().any(|reason| line.contains(reason)) {
            failures.push(format!(
                "an unserved route gives the engine's own reason: {line}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cells failed:\n{}",
        failures.len(),
        rows.len() * 4,
        failures.join("\n")
    );
}

/// One row of the second table: a route v1.5.5 served and what 1.6.0 does with it.
#[derive(Debug, Clone)]
struct V155 {
    id: String,
    route: String,
    admin: bool,
    method: String,
    path: String,
    body: String,
    /// `answers` (served) or `refused` (removed on purpose, with `reason` naming the doc line).
    outcome: String,
    reason: String,
}

/// The second table of `routes.tsv` (after the blank line): one row per v1.5.5 route.
fn v155_rows() -> Vec<V155> {
    let second = ROUTES.split("\n\n").nth(1).expect("the v1.5.5 table");
    let mut lines = second.lines().filter(|line| !line.trim().is_empty());
    let header: Vec<&str> = lines.next().expect("a header").split('\t').collect();
    assert_eq!(
        header,
        [
            "v155_row",
            "v155_route",
            "listener",
            "probe",
            "body",
            "outcome",
            "reason"
        ]
    );
    lines
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), header.len(), "routes.tsv: `{line}`");
            let (method, path) = f[3].split_once(' ').expect("probe is `METHOD path`");
            V155 {
                id: f[0].to_owned(),
                route: f[1].to_owned(),
                admin: f[2] == "admin",
                method: method.to_owned(),
                path: path.to_owned(),
                body: f[4].to_owned(),
                outcome: f[5].to_owned(),
                reason: f[6].to_owned(),
            }
        })
        .collect()
}

/// The third table of `routes.tsv`: the grant callers (ARCH-DECISIONS section 7, deny by default).
/// Each key holds a pool list; the first holds no `allowed_` member at all, the second also
/// `allowed_agents: ["*"]`, the third `allowed_agents: []`. A route of the agent kind reaches
/// only the second: one judgement at Approve, before the plane sees the request.
#[test]
fn inbound_table_a_key_reaches_only_the_kinds_it_is_granted() {
    let upstream = common::upstream::Responder::start(BTreeMap::new());
    let booted = boot(&upstream.url(), true);
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    approve_fronted_agent(&rt, &booted);
    let pool_list = r#","allowed_pools":["a-pool-no-row-names"]"#;
    let callers = [
        ("no allowed_ member", String::new()),
        (
            "allowed_agents [\"*\"]",
            format!(r#"{pool_list},"allowed_agents":["*"]"#),
        ),
        (
            "allowed_agents []",
            format!(r#"{pool_list},"allowed_agents":[]"#),
        ),
    ];
    // Every grant row is a route of the a2a plane, whose mount admits only a key minted for its
    // resource indicator `<public_url>/a2a` (plane-a2a docs/a2a.md "The audience"), as the a2a
    // rows of the first table: the grant is then the one thing that tells the callers apart.
    let a2a_audience = format!("http://{}/a2a", booted.data);
    let keys: Vec<String> = callers
        .iter()
        .enumerate()
        .map(|(at, (_, grants))| {
            mint_with_grants(
                &rt,
                &booted,
                &format!("grant-caller-{at}"),
                grants,
                Some(&a2a_audience),
            )
        })
        .collect();
    let third = ROUTES.split("\n\n").nth(2).expect("the grant table");
    let mut lines = third.lines().filter(|line| !line.trim().is_empty());
    let header: Vec<&str> = lines.next().expect("a header").split('\t').collect();
    assert_eq!(
        header,
        [
            "grant_row",
            "method",
            "path",
            "body",
            "no_allowed_member",
            "agents_star",
            "agents_empty",
            "note"
        ]
    );
    let mut failures: Vec<String> = Vec::new();
    let mut seen = 0;
    for line in lines {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), header.len(), "routes.tsv: `{line}`");
        seen += 1;
        for (at, (caller, _)) in callers.iter().enumerate() {
            let got = send(
                &rt,
                &booted.data,
                fields[1],
                fields[2],
                Some(&keys[at]),
                body_of(fields[3], BODY_CAP),
            );
            if let Some(why) = judge(&Expect::parse(fields[4 + at]), &got) {
                failures.push(format!(
                    "{} {} {} [{caller}]: {why}",
                    fields[0], fields[1], fields[2]
                ));
            }
        }
    }
    assert!(seen >= 2, "the grant table lost rows: {seen}");
    assert!(
        failures.is_empty(),
        "{} grant cells are not as the table says:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The far end of every member the v1.5.5 rows reach: it answers each provider's own path with that
/// provider's own success shape (JSON, or its event stream when the request asks to stream), so a
/// served route is answered by its handler with what the member said, as v1.5.5 answered it. Any
/// other POST (the decisions plane's jev member) is a JSON-RPC error, as `common::upstream` answers.
fn dialect_upstream() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the dialect upstream");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut conn = conn;
                let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                let line = head.lines().next().unwrap_or("");
                // The llm plane writes a Gemini method's `:` percent-encoded on the wire
                // (`/v1beta/models/gem-model%3AstreamGenerateContent`, RFC 3986 path bytes): the
                // far end reads its method decoded, as Google's does.
                let path = line
                    .split(' ')
                    .nth(1)
                    .unwrap_or("")
                    .replace("%3A", ":")
                    .replace("%3a", ":");
                let path = path.as_str();
                let streams = path.contains(":streamGenerateContent")
                    || String::from_utf8_lossy(&body).contains(r#""stream":true"#);
                let (content_type, answer) = dialect_answer(path, streams);
                use std::io::Write as _;
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n",
                    answer.len()
                );
                let _ = conn.write_all(&answer);
                let _ = conn.flush();
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// What the far end answers on `path`: its content type and bytes.
fn dialect_answer(path: &str, streams: bool) -> (&'static str, Vec<u8>) {
    const JSON: &str = "application/json";
    const SSE: &str = "text/event-stream";
    let path = path.split('?').next().unwrap_or(path);
    let json = |s: &str| (JSON, s.as_bytes().to_vec());
    if path.ends_with("/v1/messages/count_tokens") {
        json(r#"{"input_tokens":1}"#)
    } else if path.ends_with("/v1/messages") && streams {
        let events = [
            (
                "message_start",
                r#"{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"test-model","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":0}}}"#,
            ),
            (
                "content_block_start",
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}"#,
            ),
            (
                "content_block_stop",
                r#"{"type":"content_block_stop","index":0}"#,
            ),
            (
                "message_delta",
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":1}}"#,
            ),
            ("message_stop", r#"{"type":"message_stop"}"#),
        ];
        let stream: String = events
            .iter()
            .map(|(event, data)| format!("event: {event}\ndata: {data}\n\n"))
            .collect();
        (SSE, stream.into_bytes())
    } else if path.ends_with("/v1/messages") {
        json(
            r#"{"id":"msg_1","type":"message","role":"assistant","model":"test-model","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
    } else if path.ends_with("/v1/chat/completions") {
        json(
            r#"{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"oai-model","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
    } else if path.ends_with("/v1/embeddings") {
        json(
            r#"{"object":"list","model":"oai-model","data":[{"object":"embedding","index":0,"embedding":[0.25,-0.5]}],"usage":{"prompt_tokens":1,"total_tokens":1}}"#,
        )
    } else if path.ends_with("/v1/moderations") {
        json(
            r#"{"id":"modr-1","model":"oai-model","results":[{"flagged":false,"categories":{"violence":false},"category_scores":{"violence":0.01}}]}"#,
        )
    } else if path.ends_with("/v1/images/generations") {
        json(r#"{"created":1,"data":[{"b64_json":"aGk="}]}"#)
    } else if path.ends_with("/v1/audio/transcriptions") || path.ends_with("/v1/audio/translations")
    {
        json(r#"{"text":"hi"}"#)
    } else if path.ends_with("/v1/audio/speech") {
        ("audio/mpeg", b"ID3\x03\x00\x00\x00\x00\x00\x00".to_vec())
    } else if path.ends_with("/v2/chat") {
        json(
            r#"{"id":"c1","finish_reason":"COMPLETE","message":{"role":"assistant","content":[{"type":"text","text":"ok"}]},"usage":{"billed_units":{"input_tokens":1,"output_tokens":1},"tokens":{"input_tokens":1,"output_tokens":1}}}"#,
        )
    } else if path.ends_with("/v2/embed") {
        json(
            r#"{"id":"e1","response_type":"embeddings_by_type","texts":["hi"],"embeddings":{"float":[[0.5,0.25]]},"meta":{"billed_units":{"input_tokens":1}}}"#,
        )
    } else if path.ends_with("/v2/rerank") {
        json(
            r#"{"id":"r1","results":[{"index":0,"relevance_score":0.9},{"index":1,"relevance_score":0.1}],"meta":{"billed_units":{"search_units":1}}}"#,
        )
    } else if path.ends_with(":streamGenerateContent") {
        let chunk = r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2}}"#;
        (SSE, format!("data: {chunk}\r\n\r\n").into_bytes())
    } else if path.ends_with(":generateContent") {
        json(
            r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2}}"#,
        )
    } else if path.ends_with(":embedContent") {
        json(r#"{"embedding":{"values":[0.5,0.25]}}"#)
    } else if path.ends_with(":batchEmbedContents") {
        json(r#"{"embeddings":[{"values":[0.5,0.25]}]}"#)
    } else if path.ends_with(":predict") {
        json(r#"{"predictions":[{"bytesBase64Encoded":"aGk=","mimeType":"image/png"}]}"#)
    } else {
        json(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"not scripted"}}"#)
    }
}

/// The migration guide that states which admin paths 1.6.0 removed on purpose and why.
const MIGRATION_DOC: &str = include_str!("../../../docs/migration-1.6.md");

/// Every route v1.5.5 served is served by 1.6.0, or refused with a reason the migration guide states.
/// A served route is answered by its own handler: not by admission (401/403), not 405, not the
/// router's not-found, and not a 5xx. A refused route is the router's not-found, byte for byte.
#[test]
fn inbound_table_every_v155_route_is_served_or_refused_with_a_stated_reason() {
    let booted = boot(&dialect_upstream(), false);
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let good = mint(&rt, &booted, "v155-good", false, None);
    let not_found = send(
        &rt,
        &booted.admin,
        "GET",
        "/api/v1/admin/a-path-no-release-served",
        Some(ADMIN_TOKEN),
        (None, Vec::new(), false),
    );
    assert_eq!(not_found.status, 404, "the admin router's not-found");
    let mut rows = v155_rows();
    assert_eq!(rows.len(), 98, "routes.tsv lost a v1.5.5 route");
    // The restart route ends the process it is asked of; it goes last.
    rows.sort_by_key(|row| row.path.ends_with("/restart"));
    let (mut answered, mut refused) = (0, 0);
    let mut failures: Vec<String> = Vec::new();
    let mut budget = ConfigBudget::default();
    for row in &rows {
        let (addr, token) = if row.admin {
            budget.spend(&row.method, &row.path);
            (&booted.admin, ADMIN_TOKEN)
        } else {
            (&booted.data, good.as_str())
        };
        let label = format!("{} {} ({} {})", row.id, row.route, row.method, row.path);
        let got = match try_send(
            &rt,
            addr,
            &row.method,
            &row.path,
            Some(token),
            body_of(&row.body, BODY_CAP),
        ) {
            Ok(got) => got,
            Err(cut) => {
                failures.push(format!(
                    "{label}: the request was cut, not answered: {cut:?}"
                ));
                continue;
            }
        };
        match row.outcome.as_str() {
            "answers" if row.admin => {
                if matches!(got.status, 401 | 403 | 405 | 500 | 501)
                    || (got.status == 404 && same_refusal(&got.body, &not_found.body))
                {
                    failures.push(format!(
                        "{label}: not served, answered {} {}",
                        got.status,
                        String::from_utf8_lossy(&got.body)
                    ));
                } else {
                    answered += 1;
                }
            }
            "answers" => {
                if ADMISSION_STATUSES.contains(&got.status) || got.status >= 500 {
                    failures.push(format!(
                        "{label}: not served, answered {} {}",
                        got.status,
                        String::from_utf8_lossy(&got.body)
                    ));
                } else {
                    answered += 1;
                }
            }
            "refused" => {
                if !MIGRATION_DOC.contains(row.reason.as_str()) {
                    failures.push(format!(
                        "{label}: the reason `{}` is not in docs/migration-1.6.md",
                        row.reason
                    ));
                } else if got.status != 404 || !same_refusal(&got.body, &not_found.body) {
                    failures.push(format!(
                        "{label}: refused on purpose but answered {} {} (the router replies {} {})",
                        got.status,
                        String::from_utf8_lossy(&got.body),
                        not_found.status,
                        String::from_utf8_lossy(&not_found.body)
                    ));
                } else {
                    refused += 1;
                }
            }
            other => failures.push(format!("{label}: unknown outcome `{other}`")),
        }
    }
    eprintln!(
        "v1.5.5 routes: {} answer, {} refused with a stated reason, {} findings",
        answered,
        refused,
        failures.len()
    );
    let log = read_to_string(&booted.log);
    let tail: Vec<&str> = log.lines().rev().take(15).collect();
    assert!(
        failures.is_empty(),
        "{}\n--- the node's log, last lines (newest first):\n{}",
        failures.join("\n"),
        tail.join("\n")
    );
}

/// The table itself is well formed without a binary: every row parses, ids are unique, every
/// body word is known, and an unverified cell is 401 on every row that is not public.
#[test]
fn inbound_table_parses() {
    let rows = rows();
    let mut ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), rows.len(), "a row id is repeated");
    for row in &rows {
        let _ = body_of(&row.body, BODY_CAP);
        assert!(row.path.starts_with('/'), "{}", row.id);
        let [none, bad, good, _] = &row.cells;
        assert_eq!(
            none.status, bad.status,
            "{}: a credential nobody issued",
            row.id
        );
        if none.status != 401 {
            // D160: SIGV4-REFUSE-STATUS renders an unverified Bedrock caller as the dialect's
            // 403; any other non-401 unverified cell must be the public answer.
            let bedrock_refusal = none.status == 403 && row.body.starts_with("bedrock-");
            if !bedrock_refusal {
                assert_eq!(none.status, good.status, "{}: a public route", row.id);
            }
        }
    }
}

/// The operator's config-class mutation budget, as the table spends it (admin-api.md, "Mutation
/// rate limits": budgeted per principal in fixed one-minute windows, failed attempts included; the
/// static admin token is one principal). The v1.5.5 table holds more config-class mutations than
/// one window admits, so a row past the budget waits for the next window: its answer then judges
/// the route, never the limiter. The class, the budget and the window are the engine's own.
#[derive(Default)]
struct ConfigBudget {
    window: u64,
    spent: u32,
}

impl ConfigBudget {
    fn spend(&mut self, method: &str, path: &str) {
        use busbar_kernel::ratelimit::{
            classify_mutation, MutationClass, MUTATION_RATE_WINDOW_SECS,
        };
        if matches!(method, "GET" | "HEAD") {
            return;
        }
        let rel = path
            .strip_prefix(busbar_contract::surface::ADMIN_PREFIX)
            .unwrap_or(path);
        if classify_mutation(rel) != MutationClass::Config {
            return;
        }
        let window = busbar_kernel::store::now() / MUTATION_RATE_WINDOW_SECS;
        if window != self.window {
            *self = ConfigBudget { window, spent: 0 };
        }
        if self.spent >= MutationClass::Config.limit() {
            let next = (window + 1) * MUTATION_RATE_WINDOW_SECS;
            while busbar_kernel::store::now() < next {
                std::thread::sleep(Duration::from_millis(200));
            }
            *self = ConfigBudget {
                window: window + 1,
                spent: 0,
            };
        }
        self.spent += 1;
    }
}

/// Two admin error bodies are the same refusal when they differ only in `request_id`.
fn same_refusal(a: &[u8], b: &[u8]) -> bool {
    fn without_request_id(body: &[u8]) -> String {
        let text = String::from_utf8_lossy(body).into_owned();
        match text.split_once("\"request_id\":\"") {
            Some((head, rest)) => format!("{head}{}", rest.split_once('"').map_or("", |r| r.1)),
            None => text,
        }
    }
    without_request_id(a) == without_request_id(b)
}
