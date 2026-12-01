// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PV-15: one `providers:` library of five entries, one per plane (llm, mcp, a2a, decisions, streaming), and one
//! registration per plane naming its entry, on the real binary. The library's entries state the connection (the
//! protocol word, the url, the credential); a registration names its entry and adds only its plane's keys.
//! The document-level cases: the whole document validates (1), a registration naming another plane's entry is
//! refused naming the entry, its protocol and both blocks (2), a registration restating the connection beside
//! `provider:` is refused (3), an entry no admitted plane declares warns when nothing references it and is
//! refused when a registration does (4), and the same five connections written without the shared library
//! validate too (5): the MCP server and the A2A agent write theirs inline, and each model plane (llm, decisions,
//! streaming) its own provider entry, which its model names (a model always names one; it takes no `base_url`).
//! The served cases boot the node with every entry pointing at its own local TLS mock (its private CA trusted
//! through `outbound.tls.destinations`), each mock recording the credential every request carried: a governed
//! chat request, MCP `tools/call`, A2A `message/send`, decision (`/v1/systemone`) and realtime call (a client
//! secret minted at `/v1/realtime/client_secrets`, the call placed with it) each reach their own plane's mock
//! with their own entry's credential and no other's (1), and so do the same requests when the five
//! connections are written inline (5). The realtime mint goes to the provider: the streaming entry's mock, with
//! that entry's credential; the call leg then presents the secret the provider minted. The MCP mock serves one tool the operator approved by digest; the A2A
//! mock serves a card signed by the root the operator pinned, and the operator approves the fingerprint
//! `connect` reports. The library deployment's plane-visible settings, read back through each served plane's
//! instance description, hold no url, credential reference or tls key (6).

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
#[path = "e2e_support/signed_card.rs"]
mod signed_card;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use busbar_contract::json::{
    json, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value,
};
use common::upstream;

/// The operator's admin token; [`ADMIN_TOKEN_SHA256`] is its digest.
const ADMIN_TOKEN: &str = "e2e-listener-admin";
const ADMIN_TOKEN_SHA256: &str = "fedf2a2125e6a9e22b46439590e96f5d7cfc26d513b398d62102f5bf510f1f66";

/// The five planes' entries: (entry name, protocol word its plane declares, credential variable).
const ENTRIES: [(&str, &str, &str); 5] = [
    ("lib-llm", "openai", "KEY_LLM"),
    ("lib-mcp", "mcp", "KEY_MCP"),
    ("lib-a2a", "a2a", "KEY_A2A"),
    ("lib-decisions", "jev", "KEY_DECISIONS"),
    ("lib-streaming", "openai_realtime", "KEY_STREAMING"),
];

/// The one tool the MCP entry's mock serves, as the `learn` server lists it, and the session revision a
/// caller opens.
const TOOL: &str = "ping";
const TOOL_DESCRIPTION: &str = "Returns the label it was given.";
const REVISION: &str = "2025-06-18";

/// The seed of the operator's out-of-band root the A2A entry's agent card is signed by.
const AGENT_ROOT_SEED: u8 = 15;

/// The tool's input schema, as the MCP mock lists it.
fn ping_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "label": { "type": "string" } },
        "additionalProperties": false,
    })
}

/// The canonical text of `value`: object members in key order, no whitespace.
fn canonical(value: &Value) -> String {
    if let Some(map) = value.as_object() {
        let mut members: Vec<_> = map.iter().collect();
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

/// The approval digest of [`TOOL`] (`trust.tools.<server>.items.<tool>`), the form qa_mcp_integrity's
/// cross-language fixture pins.
fn tool_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    for part in [TOOL, TOOL_DESCRIPTION, &canonical(&ping_schema())] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finish()))
}

/// How one case differs from the plain document.
#[derive(Default)]
struct Variant {
    /// The `provider:` the `tools:` server names (the library's own `lib-mcp` when empty).
    tools_provider: &'static str,
    /// One more library entry (its YAML under `providers.yaml`) and its credential line in config.yaml.
    extra_entry: Option<(&'static str, &'static str)>,
    /// Write the MCP and A2A connections inline, and state only the three model planes' provider entries.
    inline: bool,
}

/// Where each entry's connection points, in [`ENTRIES`] order, and the `outbound:` block the node trusts
/// them through.
struct Upstreams {
    urls: [String; 5],
    /// Each entry's TLS key pin (`tls.pin_spki`), in [`ENTRIES`] order.
    pins: [String; 5],
    outbound: String,
}

impl Upstreams {
    /// Five TLS URLs nothing serves: enough for `--validate`, which dials nothing.
    fn unserved() -> Upstreams {
        Upstreams {
            urls: std::array::from_fn(|_| {
                format!("https://127.0.0.1:{}", common::boot::free_port())
            }),
            pins: std::array::from_fn(|_| UNSERVED_PIN.to_owned()),
            outbound: String::new(),
        }
    }

    /// The five mocks, each one's private CA trusted for the loopback destination.
    fn of(mocks: &[upstream::Responder; 5]) -> Upstreams {
        let anchors: Vec<String> = mocks
            .iter()
            .map(|mock| {
                busbar_contract::json::to_string(mock.ca_pem.as_deref().expect("a TLS mock"))
                    .expect("a YAML-compatible PEM string")
            })
            .collect();
        Upstreams {
            urls: std::array::from_fn(|i| mocks[i].url()),
            pins: std::array::from_fn(|i| mocks[i].spki.clone().expect("a TLS mock's key pin")),
            outbound: format!(
                "outbound:\n  tls:\n    destinations:\n      - match: \"127.0.0.1\"\n        trust_anchors: [{}]\n",
                anchors.join(", ")
            ),
        }
    }
}

/// The key pin an unserved entry states: `--validate` dials nothing, so any well-formed pin roots it.
const UNSERVED_PIN: &str =
    "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";

/// The credential the node is handed for one entry's variable: its own, unlike every other entry's.
fn credential(variable: &str) -> String {
    format!("credential-of-{variable}")
}

/// One written deployment: its directory, its config.yaml and the listeners it states.
struct Deployment {
    dir: PathBuf,
    config: PathBuf,
    data: u16,
    admin: u16,
}

/// The entries whose plane reaches them through a registration's connection (the MCP server, the A2A
/// agent). Such a connection never presents an entry's own `api_key` (declared.rs fails closed on it): the
/// documented form binds the static credential by `providers.<name>.auth: <instance>`, an `auth-header`
/// bearer instance under `identity-providers:` holding the secret, named [`credential_instance`].
const REGISTRATION_ENTRIES: [&str; 2] = ["lib-mcp", "lib-a2a"];

/// The `identity-providers:` instance that holds a registration entry's static credential.
fn credential_instance(name: &str) -> String {
    format!("{name}-key")
}

/// The credential lines of one entry's connection, each indented by `field`: the bearer `api_key` for an
/// entry its provider binding presents, the bound [`credential_instance`] for a registration entry.
fn entry_credential(name: &str, variable: &str, field: &str) -> String {
    if REGISTRATION_ENTRIES.contains(&name) {
        format!("{field}auth: {}\n", credential_instance(name))
    } else {
        format!("{field}api_key: {{ env: {variable} }}\n{field}auth: bearer\n")
    }
}

/// The `identity-providers:` instances the registration entries bind, each holding its entry's variable.
fn credential_instances() -> String {
    ENTRIES
        .iter()
        .filter(|(name, _, _)| REGISTRATION_ENTRIES.contains(name))
        .map(|(name, _, variable)| {
            format!(
                "  {}:\n    module: auth-header\n    settings:\n      style: bearer\n      credential: {{ env: {variable} }}\n",
                credential_instance(name)
            )
        })
        .collect()
}

/// One deployment's directory, each entry's connection pointing at its `upstreams` URL.
fn written(tag: &str, variant: &Variant, upstreams: &Upstreams) -> Deployment {
    let dir = std::env::temp_dir().join(format!(
        "busbar-e2e-one-library-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    let signing = common::chat_spend::signing_key(&dir);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let url = |name: &str| {
        let at = ENTRIES
            .iter()
            .position(|(entry, _, _)| *entry == name)
            .expect("one of the five entries");
        upstreams.urls[at].as_str()
    };
    // The MCP entry's key pin: its server's `trust.tools.learn.items` approvals need an authenticity root
    // core holds (an unpinned upstream approves nothing, min3_trust::unrooted_items).
    let identity = |name: &str, field: &str| -> String {
        if name != "lib-mcp" {
            return String::new();
        }
        let at = ENTRIES
            .iter()
            .position(|(entry, _, _)| *entry == name)
            .expect("one of the five entries");
        format!("{field}tls: {{ pin_spki: [\"{}\"] }}\n", upstreams.pins[at])
    };
    let tools_provider = if variant.tools_provider.is_empty() {
        "lib-mcp"
    } else {
        variant.tools_provider
    };

    // Inline, the MCP server and the A2A agent write their connections in their own blocks, so only the
    // model planes' provider entries are stated.
    let mut catalog = String::new();
    let mut credentials = String::new();
    for (name, protocol, variable) in ENTRIES {
        if variant.inline && REGISTRATION_ENTRIES.contains(&name) {
            continue;
        }
        catalog.push_str(&format!(
            "{name}:\n  protocol: {protocol}\n  base_url: \"{}\"\n",
            url(name)
        ));
        credentials.push_str(&format!(
            "  {name}:\n{}{}    allow_private: true\n",
            entry_credential(name, variable, "    "),
            identity(name, "    ")
        ));
    }
    if let Some((entry, credential)) = variant.extra_entry {
        catalog.push_str(entry);
        credentials.push_str(credential);
    }
    std::fs::write(dir.join("providers.yaml"), &catalog).expect("write providers.yaml");

    // Each plane's connection, written inline or named from the library. A model (llm, decisions, streaming)
    // always names a provider entry (`ModelCfg::provider` is required; a model takes no `base_url`), so only
    // the registrations (the MCP server, the A2A agent) are written inline.
    let connection = |name: &str, protocol: &str, variable: &str, field: &str| -> String {
        if variant.inline && REGISTRATION_ENTRIES.contains(&name) {
            format!(
                "{field}protocol: {protocol}\n{field}base_url: \"{}\"\n{}{}{field}allow_private: true\n",
                url(name),
                entry_credential(name, variable, field),
                identity(name, field)
            )
        } else {
            format!("{field}provider: {name}\n")
        }
    };
    let (llm, mcp, a2a, decisions, streaming) = (
        connection("lib-llm", "openai", "KEY_LLM", "      "),
        if variant.inline {
            connection("lib-mcp", "mcp", "KEY_MCP", "      ")
        } else {
            format!("      provider: {tools_provider}\n")
        },
        connection("lib-a2a", "a2a", "KEY_A2A", "      "),
        connection("lib-decisions", "jev", "KEY_DECISIONS", "      "),
        connection(
            "lib-streaming",
            "openai_realtime",
            "KEY_STREAMING",
            "      ",
        ),
    );
    let library = format!("providers:\n{credentials}");
    let instances = credential_instances();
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
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
{instances}auth:
  chain: [keys]
  signing_key: {{ file: "{signing}" }}
  admin_auth: [admin-tokens]
{library}pools:
  models:
    llm-model:
{llm}  pool:
    members:
      - {{ model: llm-model }}
tools:
  format: 2
  canonical_uri: "http://127.0.0.1:{data}/mcp"
  servers:
    learn:
{mcp}      core_upstream: true
      pin:
        mechanism: unpinned
      verify_ttl: "0s"
      tools_allow:
        {TOOL}:
          description: "{TOOL_DESCRIPTION}"
agents:
  format: 2
  agents:
    helper:
{a2a}      pin: jws_issuer_key
decisions:
  catalog:
    jev-1:
      description: "one-library fixture decision model"
      release_date: "2026-11-09"
  models:
    jev-1:
{decisions}  rate_card:
    jev-1: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}
streams:
  models:
    stream-model:
{streaming}  session:
    model: stream-model
  context_window_tokens: 16384
trust:
  tools:
    learn:
      items:
        {TOOL}: "{digest}"
  agents:
    helper:
      root: {{ mechanism: jws_issuer_key, key: "{root}" }}
{outbound}"#,
            signing = signing.display(),
            outbound = upstreams.outbound,
            digest = tool_digest(),
            root = signed_card::root_of(&signed_card::key(AGENT_ROOT_SEED)),
        ),
    )
    .expect("write config.yaml");
    Deployment {
        dir,
        config,
        data,
        admin,
    }
}

/// `--validate`'s exit status and everything it printed.
fn validate(config: &Path) -> (bool, String) {
    let mut command = Command::new(common::boot::exe());
    command
        .env("BUSBAR_CONFIG", config)
        .env_remove("BUSBAR_PROVIDERS")
        .stdin(Stdio::null())
        .arg("--validate");
    for (_, _, variable) in ENTRIES {
        command.env(variable, "credential-of-its-own-entry");
    }
    let out = command.output().expect("run --validate");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn a_library_of_five_entries_with_one_registration_per_plane_validates() {
    let (valid, said) =
        validate(&written("plain", &Variant::default(), &Upstreams::unserved()).config);
    assert!(valid, "--validate: {said}");
}

#[test]
fn a_registration_naming_another_planes_entry_is_refused_naming_both_blocks() {
    let (valid, said) = validate(
        &written(
            "cross",
            &Variant {
                tools_provider: "lib-decisions",
                ..Variant::default()
            },
            &Upstreams::unserved(),
        )
        .config,
    );
    assert!(
        !valid,
        "--validate accepted a cross-plane reference: {said}"
    );
    for needle in [
        "`providers.lib-decisions`",
        "speaks protocol `jev`",
        "tools",
        "decisions",
    ] {
        assert!(said.contains(needle), "--validate names {needle}: {said}");
    }
}

#[test]
fn a_registration_restating_the_connection_beside_provider_is_refused() {
    for restated in [
        "      base_url: \"https://127.0.0.1:9\"\n",
        "      protocol: mcp\n",
    ] {
        // The restated key is written inside the server by hand, beside `provider:`.
        let config = written("restate", &Variant::default(), &Upstreams::unserved()).config;
        let text = std::fs::read_to_string(&config).expect("read config.yaml");
        let text = text.replacen(
            "      provider: lib-mcp\n",
            &format!("      provider: lib-mcp\n{restated}"),
            1,
        );
        std::fs::write(&config, text).expect("rewrite config.yaml");
        let (valid, said) = validate(&config);
        assert!(!valid, "--validate accepted a restated connection: {said}");
        assert!(
            said.contains("states the connection"),
            "--validate says the entry states the connection: {said}"
        );
    }
}

/// An entry whose protocol no admitted plane declares.
const ORPHAN: (&str, &str) = (
    "lib-orphan:\n  protocol: nobody-speaks-this\n  base_url: \"https://127.0.0.1:9\"\n",
    "  lib-orphan:\n    api_key: none\n",
);

#[test]
fn an_entry_no_admitted_plane_declares_warns_when_unreferenced() {
    let (valid, said) = validate(
        &written(
            "orphan-inert",
            &Variant {
                extra_entry: Some(ORPHAN),
                ..Variant::default()
            },
            &Upstreams::unserved(),
        )
        .config,
    );
    assert!(valid, "--validate: {said}");
    assert_eq!(
        said.matches("which no admitted plane declares; it is inert")
            .count(),
        1,
        "one warning naming the entry: {said}"
    );
    assert!(
        said.contains("providers.lib-orphan"),
        "names the entry: {said}"
    );
}

#[test]
fn an_entry_no_admitted_plane_declares_is_refused_when_a_registration_names_it() {
    let (valid, said) = validate(
        &written(
            "orphan-named",
            &Variant {
                tools_provider: "lib-orphan",
                extra_entry: Some(ORPHAN),
                ..Variant::default()
            },
            &Upstreams::unserved(),
        )
        .config,
    );
    assert!(
        !valid,
        "--validate accepted a reference to an orphan: {said}"
    );
    assert!(
        said.contains("which no admitted plane declares"),
        "--validate names the cause: {said}"
    );
    assert!(
        said.contains("lib-orphan"),
        "--validate names the entry: {said}"
    );
}

#[test]
fn the_same_five_connections_written_inline_validate_without_a_library() {
    let (valid, said) = validate(
        &written(
            "inline",
            &Variant {
                inline: true,
                ..Variant::default()
            },
            &Upstreams::unserved(),
        )
        .config,
    );
    assert!(valid, "--validate: {said}");
}

/// The answer the llm entry's mock gives every chat call: one OpenAI completion with its usage.
fn chat_completion() -> Value {
    json!({
        "id": "chatcmpl-one-library",
        "object": "chat.completion",
        "created": 0,
        "model": "llm-model",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": "served by lib-llm" },
            "finish_reason": "stop",
        }],
        "usage": { "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2 },
    })
}

/// What the MCP entry's mock answers: `initialize`, `tools/list` naming [`TOOL`], and `tools/call`.
fn mcp_methods() -> BTreeMap<String, upstream::Answer> {
    BTreeMap::from([
        (
            "initialize".to_owned(),
            upstream::Answer::Result(foreign(&json!({
                "protocolVersion": REVISION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "lib-mcp", "version": "1" },
            }))),
        ),
        (
            "tools/list".to_owned(),
            upstream::Answer::Result(foreign(&json!({ "tools": [{
                "name": TOOL, "description": TOOL_DESCRIPTION, "inputSchema": ping_schema(),
            }] }))),
        ),
        (
            "tools/call".to_owned(),
            upstream::Answer::Result(foreign(&json!({
                "content": [{ "type": "text", "text": "served by lib-mcp" }],
                "isError": false,
            }))),
        ),
    ])
}

/// What the A2A entry's mock answers to a message, under the method name of either protocol version.
fn a2a_methods() -> BTreeMap<String, upstream::Answer> {
    let reply = upstream::Answer::Result(foreign(&json!({ "message": {
        "messageId": "agent-reply-1",
        "role": "ROLE_AGENT",
        "parts": [{ "text": "served by lib-a2a" }],
    }})));
    BTreeMap::from([
        ("message/send".to_owned(), reply.clone()),
        ("SendMessage".to_owned(), reply),
    ])
}

/// The A2A entry's agent card (A2A v1.0 AgentCard), signed by the operator's root.
fn agent_card() -> String {
    signed_card::sign_card(
        busbar_contract::json::json!({
            "name": "one-library agent",
            "description": "answers the one-library deployment",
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
    )
    .to_string()
}

/// The answer the decisions entry's mock gives every decision: the relay's success shape, with its usage.
fn decision() -> Value {
    json!({
        "request_id": "req-one-library",
        "usage": { "units": 1 },
        "answers": { "decision": "served by lib-decisions" },
    })
}

/// Every request the mock receives answered with this one HTTP answer.
fn answering(status: u16, body: Value) -> BTreeMap<String, upstream::Answer> {
    let body = foreign(&body);
    BTreeMap::from([(String::new(), upstream::Answer::Http { status, body })])
}

/// `value` as the mock's own answer tree (the mock's `Answer` is typed in its JSON library's tree).
fn foreign<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    busbar_contract::json::parse_foreign(
        &busbar_contract::json::to_vec(value).expect("the mock's answer is JSON"),
    )
    .expect("the mock's answer reads as its own tree")
}

/// The secret the streaming entry's mock mints ([`realtime_mint_answer`]): the one the redeemed call presents
/// on the provider leg, never handed to a caller (as `e2e_support::PROVIDER_SECRET`).
const PROVIDER_SECRET: &str = "ek_e2e_provider_secret";

/// A realtime provider's answer to a GA client-secret mint (`POST /v1/realtime/client_secrets`), as the
/// streaming plane reads one (as `e2e_support::realtime_mint_answer`): its own secret as the top-level
/// `value`, an expiry ten minutes from now, and the native session it made (an `id` and an `object`, no
/// nested `client_secret`).
fn realtime_mint_answer() -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    json!({
        "value": PROVIDER_SECRET,
        "expires_at": now + 600,
        "session": {
            "id": "sess_e2e",
            "object": "realtime.session",
            "type": "realtime",
            "model": "stream-model"
        }
    })
}

/// One local TLS mock per entry, in [`ENTRIES`] order, each with its own private CA. The llm entry's mock
/// answers every call with [`chat_completion`], the MCP entry's serves [`mcp_methods`], the A2A entry's serves
/// its signed card at the well-known path and [`a2a_methods`], the decisions entry's answers every decision
/// with [`decision`], and the streaming entry's answers the provider mint the streaming plane places
/// ([`realtime_mint_answer`]); every mock records the credential each request carried.
fn mocks() -> [upstream::Responder; 5] {
    std::array::from_fn(|at| {
        let methods = match ENTRIES[at].1 {
            "openai" => answering(200, chat_completion()),
            "mcp" => mcp_methods(),
            "a2a" => a2a_methods(),
            "jev" => answering(200, decision()),
            "openai_realtime" => answering(200, realtime_mint_answer()),
            other => panic!("no mock is scripted for the protocol {other}"),
        };
        let mock = upstream::Responder::start_tls(methods);
        if ENTRIES[at].1 == "a2a" {
            mock.page("/.well-known/agent-card.json", agent_card());
        }
        mock
    })
}

/// The booted node, killed on drop.
struct Node {
    process: common::boot::Reap,
    deployment: Deployment,
}

impl Node {
    /// Boot `deployment` with each entry's variable set to its own [`credential`]; wait until both listeners
    /// accept. A node that exits first fails the test with its log.
    fn boot(deployment: Deployment) -> Node {
        let log = std::fs::File::create(deployment.dir.join("busbar.log")).expect("the node's log");
        let mut command = Command::new(common::boot::exe());
        command
            .current_dir(&deployment.dir)
            .env("BUSBAR_CONFIG", &deployment.config)
            .env_remove("BUSBAR_PROVIDERS")
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("the node's log, twice"))
            .stderr(log);
        for (_, _, variable) in ENTRIES {
            command.env(variable, credential(variable));
        }
        let mut node = Node {
            process: common::boot::Reap(command.spawn().expect("boot the node")),
            deployment,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = node.process.try_wait().expect("try_wait") {
                panic!(
                    "the node exited before serving ({status}); log:\n{}",
                    node.log()
                );
            }
            if common::boot::healthz_answers(node.deployment.data)
                && TcpStream::connect(("127.0.0.1", node.deployment.admin)).is_ok()
                && common::boot::log_shows_data_and_admin_listening(&node.log())
            {
                return node;
            }
            assert!(
                Instant::now() < deadline,
                "the node never served; log:\n{}",
                node.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.deployment.dir.join("busbar.log")).unwrap_or_default()
    }

    /// A data key the operator mints, granted every kind of every plane, so a request proves the plane's
    /// connection and never a missing grant; bound to `audience` (a plane's mount, RFC 8707) when one is named.
    fn mint(&self, audience: Option<&str>) -> String {
        let mut spec = json!({
            "name": "one-library",
            "allowed_pools": ["*"],
            "allowed_tools": ["*"],
            "allowed_agents": ["*"],
            "allowed_decisions": ["*"],
            "allowed_streams": ["*"],
        });
        if let Some(audience) = audience {
            spec["audience"] = Value::from(audience);
        }
        let (status, minted) = common::chat_spend::http(
            self.deployment.admin,
            "POST",
            "/api/v1/admin/keys",
            Some(ADMIN_TOKEN),
            Some(&spec.to_string()),
        );
        assert!(
            (200..300).contains(&status),
            "the operator mints a key ({status}): {minted}; log:\n{}",
            self.log()
        );
        minted
            .split("\"token\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("the admin API minted no key token: {minted}"))
    }

    /// One operator call on the admin listener: its status and body.
    fn operator(&self, path: &str, body: Option<&str>) -> (u16, String) {
        common::chat_spend::http(self.deployment.admin, "POST", path, Some(ADMIN_TOKEN), body)
    }

    /// The operator connects the `learn` server (its tool approved by digest in `trust.tools`), and connects
    /// the `helper` agent and approves the fingerprint of the signed card `connect` reports.
    fn approve_the_mcp_server_and_the_agent(&self) {
        let (status, said) = self.operator("/api/v1/admin/tools/learn/connect", None);
        assert!(
            (200..300).contains(&status) && said.contains("approved"),
            "the operator connects `learn` ({status}): {said}; log:\n{}",
            self.log()
        );
        let (status, said) = self.operator("/api/v1/admin/agents/helper/connect", None);
        assert_eq!(
            status,
            200,
            "the operator connects `helper`: {said}; log:\n{}",
            self.log()
        );
        let fingerprint = busbar_contract::json::parse_value(said.as_bytes())
            .ok()
            .and_then(|report| report["fingerprint"].as_str().map(str::to_owned))
            .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {said}"));
        let (status, said) = self.operator(
            "/api/v1/admin/agents/helper/approve",
            Some(&json!({ "fingerprint": fingerprint }).to_string()),
        );
        assert_eq!(
            status,
            200,
            "the operator approves `helper`'s card: {said}; log:\n{}",
            self.log()
        );
    }
}

/// One POST of `body` (of `content_type`) to the data listener with the caller's `key` and `headers`: the
/// status, the head (names as sent) and the body, decoded when the node sent it `chunked` (RFC 9112 §7.1).
fn exchange(
    port: u16,
    path: &str,
    key: &str,
    content_type: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to the data listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("a read timeout");
    let extra: String = headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {key}\r\n\
         Content-Type: {content_type}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("send the request");
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let (head, rest) = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(end) => (&raw[..end], &raw[end + 4..]),
        None => (&raw[..], &[][..]),
    };
    let head = String::from_utf8_lossy(head).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let chunked = header(&head, "transfer-encoding")
        .is_some_and(|coding| coding.to_ascii_lowercase().contains("chunked"));
    // A chunked body cut short is shown as it arrived, for the caller's assertion to name.
    let body = if chunked {
        upstream::dechunk(rest).unwrap_or_else(|| rest.to_vec())
    } else {
        rest.to_vec()
    };
    (status, head, String::from_utf8_lossy(&body).into_owned())
}

/// The value of the header `name` in `head`.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

/// One governed MCP `tools/call` through the node: a session opened at `/mcp`, the `learn` server's tool
/// called in it, answered by the MCP entry's mock.
fn one_governed_tool_call(node: &Node, key: &str) {
    const ACCEPT: (&str, &str) = ("Accept", "application/json, text/event-stream");
    let (status, head, answer) = exchange(
        node.deployment.data,
        "/mcp",
        key,
        "application/json",
        &[ACCEPT],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": REVISION, "capabilities": {},
            "clientInfo": { "name": "one-library", "version": "1" },
        } })
        .to_string(),
    );
    assert_eq!(
        status,
        200,
        "the MCP session opens: {answer}; log:\n{}",
        node.log()
    );
    let session = header(&head, "mcp-session-id")
        .unwrap_or_else(|| panic!("the node issues a session id: {head}"))
        .to_owned();
    let (status, _, answer) = exchange(
        node.deployment.data,
        "/mcp",
        key,
        "application/json",
        &[
            ACCEPT,
            ("Mcp-Session-Id", session.as_str()),
            ("MCP-Protocol-Version", REVISION),
        ],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": format!("learn_{TOOL}"), "arguments": { "label": "one-library" },
        } })
        .to_string(),
    );
    assert_eq!(
        status,
        200,
        "the tools/call is answered: {answer}; log:\n{}",
        node.log()
    );
    assert!(
        answer.contains("served by lib-mcp"),
        "the answer is the MCP entry's mock's: {answer}; log:\n{}",
        node.log()
    );
}

/// One governed A2A `message/send` to the `helper` agent through the node, answered by the A2A entry's mock.
fn one_governed_message(node: &Node, key: &str) {
    let (status, _, answer) = exchange(
        node.deployment.data,
        "/a2a/agents/helper",
        key,
        "application/json",
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {
            "message": { "role": "user", "parts": [{ "kind": "text", "text": "ping" }],
                         "messageId": "m1" },
        } })
        .to_string(),
    );
    assert_eq!(
        status,
        200,
        "the message/send is answered: {answer}; log:\n{}",
        node.log()
    );
    assert!(
        answer.contains("served by lib-a2a"),
        "the answer is the A2A entry's mock's: {answer}; log:\n{}",
        node.log()
    );
}

/// One governed decision through the node (`POST /v1/systemone`): admitted, answered by the decisions entry's
/// mock.
fn one_governed_decision(node: &Node, key: &str) {
    let (status, _, answer) = exchange(
        node.deployment.data,
        "/v1/systemone",
        key,
        "application/json",
        &[],
        r#"{"state":{"session":"one-library","n":[1,2,3]},"context":{}}"#,
    );
    assert_eq!(
        status,
        200,
        "the decision is answered: {answer}; log:\n{}",
        node.log()
    );
    assert!(
        answer.contains("served by lib-decisions"),
        "the answer is the decisions entry's mock's: {answer}; log:\n{}",
        node.log()
    );
}

/// A browser's offer: one audio line and one data channel, as an OpenAI Realtime client sends.
const OFFER: &str = "v=0\r\no=- 4611731400430051336 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
a=group:BUNDLE 0 1\r\na=msid-semantic: WMS\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n\
a=ice-ufrag:e2eU\r\na=ice-pwd:e2ePasswordOfTwentyTwoCh\r\n\
a=fingerprint:sha-256 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB:4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF\r\n\
a=setup:actpass\r\na=mid:0\r\na=sendrecv\r\na=rtcp-mux\r\na=rtpmap:111 opus/48000/2\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n\
a=ice-ufrag:e2eU\r\na=ice-pwd:e2ePasswordOfTwentyTwoCh\r\n\
a=fingerprint:sha-256 4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF:3E:5D:49:6B:19:E5:7C:AB:4A:AD:B9:B1:3F:82:18:3B:54:02:12:DF\r\n\
a=setup:actpass\r\na=mid:1\r\na=sctp-port:5000\r\n";

/// The client secret a mint answered with: the `ek_` text it states.
fn client_secret(minted: &Value) -> Option<String> {
    if let Some(text) = minted.as_str() {
        text.starts_with("ek_").then(|| text.to_owned())
    } else if let Some(items) = minted.as_array() {
        items.iter().find_map(client_secret)
    } else if let Some(members) = minted.as_object() {
        members.iter().find_map(|(_, inner)| client_secret(inner))
    } else {
        None
    }
}

/// One governed streaming request through the node: the caller mints a client secret for the session's
/// model (`POST /v1/realtime/client_secrets`, which the streaming plane mints at the provider: the streaming
/// entry's mock, with that entry's credential) and places the browser's call with it (`POST
/// /v1/realtime/calls`), which busbar places as its own call to the same mock, presenting the secret the
/// provider minted ([`PROVIDER_SECRET`]).
fn one_governed_stream(node: &Node, key: &str) {
    let (status, _, minted) = exchange(
        node.deployment.data,
        "/v1/realtime/client_secrets",
        key,
        "application/json",
        &[],
        r#"{"session":{"type":"realtime","model":"stream-model"}}"#,
    );
    assert_eq!(
        status,
        200,
        "the client secret is minted: {minted}; log:\n{}",
        node.log()
    );
    let secret = busbar_contract::json::parse_value(minted.as_bytes())
        .ok()
        .as_ref()
        .and_then(client_secret)
        .unwrap_or_else(|| panic!("a mint states its client secret: {minted}"));
    let (status, _, answer) = exchange(
        node.deployment.data,
        "/v1/realtime/calls",
        &secret,
        "application/sdp",
        &[],
        OFFER,
    );
    assert!(
        !matches!(status, 0 | 401 | 403 | 404 | 405 | 413),
        "the call placed with the client secret is admitted: answered {status} {answer}; log:\n{}",
        node.log()
    );
}

/// Every credential each mock saw is its own entry's, never another entry's; the mock of each `served` entry
/// saw at least one request, carrying its own entry's credential. The streaming entry's mock alone is minted
/// first, with its entry's credential, and every later request to it (the call leg) presents the secret that
/// mint answered ([`PROVIDER_SECRET`]; the streaming plane mints upstream since its 6b4a36f).
fn each_mock_saw_only_its_own_credential(
    mocks: &[upstream::Responder; 5],
    served: &[&str],
    node: &Node,
) {
    let minted = format!("Bearer {PROVIDER_SECRET}");
    for (at, (entry, _, variable)) in ENTRIES.iter().enumerate() {
        let seen = mocks[at].authorizations();
        let own = format!("Bearer {}", credential(variable));
        for (nth, field) in seen.iter().enumerate() {
            let expected = if *entry == "lib-streaming" && nth > 0 {
                &minted
            } else {
                &own
            };
            assert_eq!(
                field,
                expected,
                "the `{entry}` mock was sent a credential that is not its entry's (request {nth}): {seen:?}; \
                 log:\n{}",
                node.log()
            );
        }
        if served.contains(entry) {
            assert!(
                !seen.is_empty(),
                "the governed request never reached the `{entry}` mock; log:\n{}",
                node.log()
            );
        }
    }
}

/// One governed chat request through the node: admitted, answered by the llm entry's mock.
fn one_governed_chat(node: &Node, key: &str) {
    let (status, answer) = common::chat_spend::http(
        node.deployment.data,
        "POST",
        "/v1/chat/completions",
        Some(key),
        Some(r#"{"model":"llm-model","messages":[{"role":"user","content":"ping"}]}"#),
    );
    assert_eq!(
        status,
        200,
        "the llm request is answered: {answer}; log:\n{}",
        node.log()
    );
    assert!(
        answer.contains("served by lib-llm"),
        "the answer is the llm entry's mock's: {answer}"
    );
}

/// Boot `variant` against the five mocks; the operator approves the MCP server and the agent; one governed
/// chat request, `tools/call`, `message/send`, decision and realtime call each reach their own entry's mock
/// with that entry's credential, and no mock sees another entry's.
fn every_governed_request_reaches_its_own_mock(tag: &str, variant: &Variant) {
    let mocks = mocks();
    let node = Node::boot(written(tag, variant, &Upstreams::of(&mocks)));
    node.approve_the_mcp_server_and_the_agent();
    let data = node.deployment.data;
    let key = node.mint(None);
    let mcp_key = node.mint(Some(&format!("http://127.0.0.1:{data}/mcp")));
    let a2a_key = node.mint(Some(&format!("http://127.0.0.1:{data}/a2a")));
    one_governed_chat(&node, &key);
    one_governed_tool_call(&node, &mcp_key);
    one_governed_message(&node, &a2a_key);
    one_governed_decision(&node, &key);
    one_governed_stream(&node, &key);
    each_mock_saw_only_its_own_credential(
        &mocks,
        &[
            "lib-llm",
            "lib-mcp",
            "lib-a2a",
            "lib-decisions",
            "lib-streaming",
        ],
        &node,
    );
}

#[test]
fn a_library_of_five_entries_boots_and_each_governed_request_reaches_its_own_mock_with_its_own_credential(
) {
    every_governed_request_reaches_its_own_mock("served", &Variant::default());
}

/// The configuration sections of the five planes: each is described in some served plane's `config`.
const PLANE_ROOTS: [&str; 5] = ["pools", "tools", "agents", "decisions", "streams"];

/// The member names a connection is written with: none of them is a plane's to read.
const CONNECTION_MEMBERS: [&str; 5] = ["base_url", "url", "api_key", "tls", "trust_anchors"];

/// One operator read on the admin listener, parsed: the call is answered 200 with a JSON document.
fn read_back(node: &Node, path: &str) -> Value {
    let (status, said) =
        common::chat_spend::http(node.deployment.admin, "GET", path, Some(ADMIN_TOKEN), None);
    assert_eq!(
        status,
        200,
        "the operator reads `{path}`: {said}; log:\n{}",
        node.log()
    );
    busbar_contract::json::parse_value(said.as_bytes())
        .unwrap_or_else(|e| panic!("`{path}` answers a JSON document ({e}): {said}"))
}

/// Every member name under `value`, each with the path it sits at.
fn members_of(value: &Value, at: &str, out: &mut Vec<(String, String)>) {
    if let Some(map) = value.as_object() {
        for (name, inner) in map {
            let path = format!("{at}.{name}");
            out.push((name.to_owned(), path.clone()));
            members_of(inner, &path, out);
        }
    } else if let Some(items) = value.as_array() {
        for (i, inner) in items.iter().enumerate() {
            members_of(inner, &format!("{at}[{i}]"), out);
        }
    }
}

/// What a plane must never be shown of a connection, as text: each mock's address, each entry's credential
/// variable and the credential it holds, and any PEM block (the mocks' trust anchors).
fn connection_texts(mocks: &[upstream::Responder; 5]) -> Vec<String> {
    let mut texts = Vec::new();
    for (at, (_, _, variable)) in ENTRIES.iter().enumerate() {
        let url = mocks[at].url();
        let authority = url.strip_prefix("https://").unwrap_or(&url).to_owned();
        texts.push(authority);
        texts.push((*variable).to_owned());
        texts.push(credential(variable));
    }
    texts.push("-----BEGIN".to_owned());
    texts
}

/// Boot the library deployment against the five mocks; every plane the document configures is listed under
/// `/kinds?category=plane`, and each plane's instance description (its list row and its `GET
/// /kinds/{kind}/instances/{id}`) holds no connection member in its `config` and no mock address, credential
/// variable, credential or PEM block anywhere outside its schemas.
#[test]
fn the_plane_visible_settings_of_every_plane_hold_no_url_credential_reference_or_tls_key() {
    let mocks = mocks();
    let node = Node::boot(written(
        "plane-visible",
        &Variant::default(),
        &Upstreams::of(&mocks),
    ));
    let forbidden = connection_texts(&mocks);
    let kinds = read_back(&node, "/api/v1/admin/kinds?category=plane");
    let rows = kinds["items"]
        .as_array()
        .unwrap_or_else(|| panic!("`/kinds` lists its kinds under `items`: {kinds}"));
    let mut described = Vec::new();
    for row in rows.iter().filter(|row| row["served"] == true) {
        let kind = row["kind"]
            .as_str()
            .unwrap_or_else(|| panic!("a plane kind row names its kind: {row}"));
        let listed = read_back(&node, &format!("/api/v1/admin/kinds/{kind}/instances"));
        let instances = listed["items"]
            .as_array()
            .unwrap_or_else(|| panic!("`{kind}` lists its instances under `items`: {listed}"));
        assert!(
            !instances.is_empty(),
            "the served plane kind `{kind}` lists no instance: {listed}"
        );
        for instance in instances {
            let id = instance["id"]
                .as_str()
                .unwrap_or_else(|| panic!("a `{kind}` instance row names its id: {instance}"));
            let mut description =
                read_back(&node, &format!("/api/v1/admin/kinds/{kind}/instances/{id}"));
            if let Some(sections) = description["config"].as_object() {
                described.extend(sections.iter().map(|(name, _)| name.to_owned()));
            }
            let mut members = Vec::new();
            members_of(&description["config"], "config", &mut members);
            for (name, path) in &members {
                assert!(
                    !CONNECTION_MEMBERS.contains(&name.as_str()),
                    "the `{kind}/{id}` plane is shown the connection member `{path}`: {}",
                    description["config"]
                );
            }
            // A schema may name a member a plane accepts; only what the plane is shown is read here.
            if let Some(map) = description.as_object_mut() {
                map.remove(&"config_schema");
                map.remove(&"state_schema");
            }
            let shown = format!("{instance}{description}");
            for text in &forbidden {
                assert!(
                    !shown.contains(text.as_str()),
                    "the `{kind}/{id}` plane is shown `{text}` of a connection: {shown}"
                );
            }
        }
    }
    for root in PLANE_ROOTS {
        assert!(
            described.iter().any(|seen| seen == root),
            "no served plane instance describes the `{root}` section (described: {described:?}): {kinds}"
        );
    }
}

#[test]
fn the_same_five_connections_written_inline_serve_each_request_from_its_own_mock() {
    every_governed_request_reaches_its_own_mock(
        "served-inline",
        &Variant {
            inline: true,
            ..Variant::default()
        },
    );
}
