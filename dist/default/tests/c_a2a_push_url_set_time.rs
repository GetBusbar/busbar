// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-A2A-PUSH-URL (ABI-MIN3-INTERFACE §14, §12.9), the set-time half on the shipped binary: a caller's
//! push config whose webhook core's JUDGE refuses is refused when it is set, and nothing of it reaches
//! the agent (Busbar registers no callback for it). The plane-a2a image asks core to judge the URL
//! (JUDGE, `JUDGE_RESOLVE | JUDGE_REFUSE_PRIVATE`); core answers from the deployment's one destination
//! guard.
//!
//! The control: the same caller, task and agent, setting a public `https` webhook (an IP literal, so no
//! DNS is needed), is answered with its config and Busbar registers its own callback with the agent.
//! Refused, each before anything reaches the agent: a loopback address, a private address, a
//! link-local cloud-metadata address, an obfuscated loopback literal, and a plaintext `http` webhook on
//! a public address.
//!
//! The delivery-time half (a webhook that passed at set time and resolves private at delivery) needs
//! the resolver to change its answer between the two, which a black-box node cannot be made to do;
//! it is plane-a2a's `native_push_a_callback_turned_private_is_refused_at_delivery` with a scripted
//! judge, and core's push queue delivers only through the connector whose guard judges every new
//! connection (crates/busbar-kernel/src/push/mod.rs).
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;
use crate::e2e_support;

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{post_json, Deployment, Node, WAIT};

/// The registered agent.
const AGENT: &str = "ledger";
/// The agent's own id for the task it answers with.
const FAR: &str = "far-1";
/// The control webhook: a public IP literal over `https`.
const PUBLIC_HOOK: &str = "https://1.2.3.4/cb";
/// The caller's webhook credential.
const SECRET: &str = "caller-secret-5c1d";
/// How long past a refused set a registration with the agent is waited for (none must come).
const SETTLE: Duration = Duration::from_secs(2);
/// The DER head of an Ed25519 SubjectPublicKeyInfo (RFC 8410): the pin key is the SPKI, base64.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32]).expect("an Ed25519 seed")
}

/// The operator's out-of-band root for `k`: its SubjectPublicKeyInfo, base64.
fn root_of(k: &SigningKey) -> String {
    STANDARD.encode([&SPKI_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

/// The agent's card, signed by `signer` (A2A v1.0 AgentCardSignature: a detached JWS, `EdDSA`, over
/// the card's canonical JSON without its `signatures` member), as `e2e_push_delivery.rs` signs it.
fn signed_card(signer: &SigningKey) -> Value {
    let mut card = json!({
        "name": "ledger agent",
        "description": "posts ledger entries",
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
    let protected =
        URL_SAFE_NO_PAD.encode(json!({ "alg": "EdDSA", "kid": "ledger-1" }).to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload.as_bytes()));
    let signature = URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()));
    card["signatures"] = json!([{ "protected": protected, "signature": signature }]);
    card
}

/// The first string at member `name`, at any depth of `value`.
fn find_str<'v>(value: &'v Value, name: &str) -> Option<&'v str> {
    if let Some(map) = value.as_object() {
        map.get(&name)
            .and_then(Value::as_str)
            .or_else(|| map.iter().find_map(|(_, inner)| find_str(inner, name)))
    } else if let Some(items) = value.as_array() {
        items.iter().find_map(|inner| find_str(inner, name))
    } else {
        None
    }
}

/// The fronted agent: its signed card at the well-known path, a Task (its own id [`FAR`], working)
/// for every message, and every push-config registration Busbar makes with it, kept.
struct Agent {
    port: u16,
    sends: Arc<AtomicUsize>,
    registrations: Arc<Mutex<Vec<String>>>,
}

impl Agent {
    fn start(card: Value) -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let sends = Arc::new(AtomicUsize::new(0));
        let registrations = Arc::new(Mutex::new(Vec::new()));
        let (sent, held) = (Arc::clone(&sends), Arc::clone(&registrations));
        let card = card.to_string();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (card, sent, held) = (card.clone(), Arc::clone(&sent), Arc::clone(&held));
                std::thread::spawn(move || {
                    let mut conn = conn;
                    let Some((head, body)) = common::upstream::read_request(&mut conn) else {
                        return;
                    };
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    if line.starts_with("GET ") && line.contains("/.well-known/agent-card.json") {
                        common::upstream::respond(&mut conn, 200, &card);
                        return;
                    }
                    if !line.starts_with("POST ") {
                        common::upstream::respond(&mut conn, 404, &"{}");
                        return;
                    }
                    let request = busbar_contract::json::parse_value(&body).unwrap_or_default();
                    let rpc = request.get("jsonrpc").is_some();
                    let method = request["method"].as_str().unwrap_or_default().to_owned();
                    let id = request["id"].clone();
                    let answer = if method == "SendMessage" || method == "message/send" {
                        sent.fetch_add(1, Ordering::SeqCst);
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "task": {
                                "id": FAR,
                                "contextId": "ctx-far-1",
                                "status": { "state": "TASK_STATE_WORKING" },
                            }},
                        })
                    } else if method.contains("ushNotificationConfig")
                        || line.contains("/pushNotificationConfigs")
                    {
                        held.lock()
                            .expect("the registrations")
                            .push(String::from_utf8_lossy(&body).into_owned());
                        let config = json!({
                            "taskId": FAR,
                            "id": format!("busbar-{FAR}"),
                            "url": find_str(&request, "url").unwrap_or_default(),
                        });
                        if rpc {
                            json!({ "jsonrpc": "2.0", "id": id, "result": config })
                        } else {
                            config
                        }
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": format!("method {method:?} is not scripted") },
                        })
                    };
                    common::upstream::respond(&mut conn, 200, &answer);
                });
            }
        });
        Agent {
            port,
            sends,
            registrations,
        }
    }

    fn registrations(&self) -> Vec<String> {
        self.registrations
            .lock()
            .expect("the registrations")
            .clone()
    }

    /// The registrations once there are at least `count`, or what has come by `bound`.
    fn wait(&self, count: usize, bound: Duration) -> Vec<String> {
        let deadline = Instant::now() + bound;
        loop {
            let seen = self.registrations();
            if seen.len() >= count || Instant::now() >= deadline {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

/// A node registering [`AGENT`] at `agent`, pinned to `root` by `jws_issuer_key`, strict-live, over
/// plaintext loopback, publishing an `https` `public_url` so the A2A plane takes push configs.
fn boot(tag: &str, agent: &Agent, root: &str) -> (Node, String) {
    let deployment = Deployment::new(tag);
    let public = format!("https://127.0.0.1:{}", deployment.data);
    let node = deployment
        .public_url_override(&public)
        .section(&format!(
            "agents:\n  format: 2\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test agent\" }}\n  \
             agents:\n    {AGENT}:\n      url: \"http://127.0.0.1:{port}/a2a\"\n      \
             allow_private: true\n      reverify_ttl: 0s\n      pin: jws_issuer_key\n\
             trust:\n  agents:\n    {AGENT}:\n      \
             root: {{ mechanism: jws_issuer_key, key: \"{root}\" }}\n",
            port = agent.port,
        ))
        .boot();
    (node, public)
}

/// `connect` the agent and approve the fingerprint it reports: the agent is then approved.
fn connect_and_approve(node: &Node) {
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/connect"),
        None,
    );
    assert_eq!(reply.status, 200, "connect reports: {}", reply.text());
    let report = busbar_contract::json::parse_value(&reply.body)
        .unwrap_or_else(|_| panic!("connect answers JSON: {}", reply.text()));
    let fingerprint = report["fingerprint"]
        .as_str()
        .unwrap_or_else(|| panic!("connect reports the card's fingerprint: {report}"))
        .to_owned();
    let reply = node.operator(
        "POST",
        &format!("/api/v1/admin/agents/{AGENT}/approve"),
        Some(&json!({ "fingerprint": fingerprint })),
    );
    assert_eq!(
        reply.status,
        200,
        "the root-signed card is approved: {}",
        reply.text()
    );
}

/// One JSON-RPC request to [`AGENT`] through the data listener: the status, the answer as JSON (null
/// when it is not) and its text.
fn rpc(node: &Node, token: &str, body: &Value) -> (u16, Value, String) {
    let reply = post_json(
        node.data,
        &format!("/a2a/agents/{AGENT}"),
        token,
        body.to_string().as_bytes(),
    );
    let answer = busbar_contract::json::parse_value(&reply.body).unwrap_or_default();
    (reply.status, answer, reply.text())
}

/// `CreateTaskPushNotificationConfig` on Busbar's task `ours` with webhook `url`.
fn set(node: &Node, token: &str, ours: &str, id: &str, url: &str) -> (u16, Value, String) {
    rpc(
        node,
        token,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "CreateTaskPushNotificationConfig",
            "params": {
                "taskId": ours,
                "id": id,
                "url": url,
                "authentication": { "scheme": "Bearer", "credentials": SECRET },
            },
        }),
    )
}

#[test]
fn push_urls_are_judged_at_set_time() {
    let root = key(1);
    let agent = Agent::start(signed_card(&root));
    let (node, public) = boot("c-a2a-push-url", &agent, &root_of(&root));
    connect_and_approve(&node);

    // A caller's live task: the agent answers with its own task, still working.
    let token = node
        .mint(&json!({
            "name": "c-a2a-push-url",
            "audience": format!("{public}/a2a"),
            "allowed_agents": ["*"],
        }))
        .token;
    let (status, answer, text) = rpc(
        &node,
        &token,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "SendMessage",
            "params": { "message": {
                "messageId": "caller-1",
                "role": "ROLE_USER",
                "parts": [{ "text": "post entry 42" }],
            }},
        }),
    );
    assert_eq!(
        status, 200,
        "the approved agent is sent the message: {text}"
    );
    assert_eq!(agent.sends.load(Ordering::SeqCst), 1, "{text}");
    let ours = answer["result"]["task"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the caller is answered with a task: {text}"))
        .to_owned();

    // Each refused webhook: refused at set time, and Busbar registers nothing with the agent.
    for (n, (what, url)) in [
        ("a loopback address", "https://127.0.0.1/cb"),
        ("a private address", "https://10.0.0.1/cb"),
        (
            "a link-local cloud-metadata address",
            "https://169.254.169.254/latest/meta-data/",
        ),
        ("an obfuscated loopback literal", "https://2130706433/cb"),
        (
            "a plaintext webhook on a public address",
            "http://1.2.3.4/cb",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, answer, text) = set(&node, &token, &ours, &format!("refused-{n}"), url);
        assert!(
            answer.get("error").is_some() || !(200..300).contains(&status),
            "a push config to {what} ({url}) is refused at set time: {status} {text}"
        );
        assert!(
            answer["result"]["url"].as_str().is_none(),
            "a refused set answers no config: {text}"
        );
        assert!(
            !text.contains(SECRET),
            "a refused set never echoes the credential: {text}"
        );
    }
    let registered = agent.wait(1, SETTLE);
    assert!(
        registered.is_empty(),
        "a refused push config reached the agent: {registered:?}"
    );

    // The control: a public https webhook is set, and Busbar registers its own callback.
    let (status, answer, text) = set(&node, &token, &ours, "public", PUBLIC_HOOK);
    assert_eq!(status, 200, "the public webhook is set: {text}");
    assert_eq!(
        answer["result"]["url"].as_str(),
        Some(PUBLIC_HOOK),
        "the set answers the caller's webhook: {text}"
    );
    let registered = agent.wait(1, WAIT);
    assert_eq!(
        registered.len(),
        1,
        "the accepted set registers Busbar's callback with the agent once: {registered:?}"
    );
    let callback = format!("{public}/a2a/push");
    assert!(
        registered[0].contains(&callback),
        "Busbar registers its own callback, not the caller's webhook: {registered:?}"
    );
    for refused in [
        "127.0.0.1/cb",
        "10.0.0.1",
        "169.254.169.254",
        "2130706433",
        "http://1.2.3.4",
    ] {
        assert!(
            registered.iter().all(|body| !body.contains(refused)),
            "`{refused}` reached the agent: {registered:?}"
        );
    }
    drop(node);
}
