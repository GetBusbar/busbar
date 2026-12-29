// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A push notifications delivered end to end on the real binary (`docs/a2a.md` "Push
//! notifications"): a caller's task is held live, the caller sets a push config on Busbar's task id
//! with an `https` webhook and a credential, Busbar registers its OWN callback
//! (`<public_url>/a2a/push`, a per-task token in the push config's own `token` field) with the
//! agent, and the agent pushes an event to that callback (the token in `X-A2A-Notification-Token`). The push is queued (`202`), and core's push queue then delivers it: ONE POST to the
//! caller's webhook, carrying Busbar's task id and the caller's credential, never the agent's id.
//!
//! The webhook is judged with private reach refused (at set time and again for every delivery), so
//! it is a public IP literal ([`HOOK_IP`]). The node reaches it through an HTTP CONNECT proxy named by
//! `HTTPS_PROXY` (`docs/configuration.md` "outbound": with `proxy_resolution: local` the CONNECT
//! names the judged address); the proxy tunnels every CONNECT to a loopback TLS receiver presenting a
//! leaf for that IP, issued by a test CA the node trusts for exactly that destination
//! (`outbound.tls.destinations`). The proxy counts the CONNECTs it is asked for, so a failure tells
//! whether a dial was even attempted.
//!
//! Delivery follows the site's retry bound (`docs/a2a.md` "Delivery"): a `4xx` is the receiver's
//! refusal and is never retried; a `5xx` is retried, at most three attempts in all, 250 ms then
//! 500 ms apart with up to 20% jitter.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;
use crate::e2e_support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_crypto::ed25519::SigningKey;
use busbar_plugin_sdk::json::{json, Value};
use e2e_support::{post_json, send, Deployment, Node, WAIT};

/// The registered agent.
const AGENT: &str = "ledger";
/// The agent's own id for the task it answers with: it must never reach the caller's webhook.
const FAR: &str = "far-1";
/// The caller's webhook host: a public IP literal, so the destination guard (private reach refused)
/// lets it through; the egress proxy carries the dial to the loopback receiver.
const HOOK_IP: &str = "1.2.3.4";
/// The caller's webhook.
const HOOK: &str = "https://1.2.3.4/cb";
/// The caller's webhook credential: it rides the delivery and never reaches the agent.
const SECRET: &str = "caller-secret-7f3a";
/// How long the caller's webhook is given to be told after the push was queued.
const DELIVERY_BOUND: Duration = Duration::from_secs(15);
/// How long past the last expected attempt a further one is waited for: well past the retry
/// window (250 ms then 500 ms, up to 20% jitter).
const SETTLE: Duration = Duration::from_secs(3);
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
/// the card's canonical JSON without its `signatures` member), as `e2e_a2a_card_trust.rs` signs it.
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
        map.get(name)
            .and_then(Value::as_str)
            .or_else(|| map.iter().find_map(|(_, inner)| find_str(inner, name)))
    } else if let Some(items) = value.as_array() {
        items.iter().find_map(|inner| find_str(inner, name))
    } else {
        None
    }
}

/// The value of header `name` in a request head, if sent.
fn header_of(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

/// One HTTP/1.1 request read off `conn`: the head and the body (Content-Length or chunked).
fn read_http(conn: &mut impl Read) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = conn.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut body = buf[end..].to_vec();
    let chunked = header_of(&head, "transfer-encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case("chunked"));
    if chunked {
        while !body.ends_with(b"0\r\n\r\n") {
            let n = conn.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body = e2e_support::dechunk(&body).ok()?;
    } else {
        let len = header_of(&head, "content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        while body.len() < len {
            let n = conn.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }
    Some((head, body))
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
                    let request = busbar_plugin_sdk::json::parse_value(&body).unwrap_or_default();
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

    fn sends(&self) -> usize {
        self.sends.load(Ordering::SeqCst)
    }

    /// The first push-config registration Busbar made with the agent, waited for.
    fn registration(&self) -> String {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(first) = self
                .registrations
                .lock()
                .expect("the registrations")
                .first()
            {
                return first.clone();
            }
            assert!(
                Instant::now() < deadline,
                "Busbar never registered its own push callback with the agent within {WAIT:?}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The caller's webhook: a loopback TLS receiver presenting a leaf for [`HOOK_IP`] issued by a test
/// CA; it answers every POST with one status and keeps every request it read.
struct Webhook {
    port: u16,
    ca_pem: String,
    #[allow(clippy::type_complexity)] // shape of a one-off test fixture; a named type adds nothing
    posts: Arc<Mutex<Vec<(String, Vec<u8>)>>>,
}

impl Webhook {
    fn start(status: u16) -> Webhook {
        use busbar_crypto::testing::cert;
        let ca_key = cert::KeyPair::generate().expect("the webhook CA key");
        let mut ca_params = cert::CertificateParams::new(Vec::new()).expect("CA parameters");
        ca_params.is_ca = cert::IsCa::Ca(cert::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("the webhook CA");
        let issuer = cert::Issuer::new(ca_params, ca_key);
        let leaf_key = cert::KeyPair::generate().expect("the webhook leaf key");
        let leaf = cert::CertificateParams::new(vec![HOOK_IP.to_owned()])
            .expect("the webhook's IP SAN")
            .signed_by(&leaf_key, &issuer)
            .expect("the webhook leaf");
        let config = busbar_crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                    .expect("the webhook leaf key DER"),
            )
        })
        .expect("the webhook's TLS configuration");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the webhook");
        let port = listener.local_addr().expect("its address").port();
        let posts = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&posts);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (config, kept) = (Arc::clone(&config), Arc::clone(&kept));
                std::thread::spawn(move || {
                    let mut conn = conn;
                    if conn
                        .set_read_timeout(Some(Duration::from_secs(20)))
                        .is_err()
                        || conn
                            .set_write_timeout(Some(Duration::from_secs(20)))
                            .is_err()
                    {
                        return;
                    }
                    let Ok(mut session) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    if session.complete_io(&mut conn).is_err() {
                        return;
                    }
                    let mut tls = rustls::StreamOwned::new(session, conn);
                    let Some(request) = read_http(&mut tls) else {
                        return;
                    };
                    kept.lock().expect("the posts").push(request);
                    common::upstream::respond(&mut tls, status, &"{}");
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        Webhook {
            port,
            ca_pem: ca.pem(),
            posts,
        }
    }

    /// Every POST received so far.
    fn posts(&self) -> Vec<(String, Vec<u8>)> {
        self.posts
            .lock()
            .expect("the posts")
            .iter()
            .filter(|(head, _)| head.starts_with("POST "))
            .cloned()
            .collect()
    }

    /// The POSTs received once there are at least `count`, or what has come by `bound`.
    fn wait(&self, count: usize, bound: Duration) -> Vec<(String, Vec<u8>)> {
        let deadline = Instant::now() + bound;
        loop {
            let posts = self.posts();
            if posts.len() >= count || Instant::now() >= deadline {
                return posts;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

/// The egress proxy the node is pointed at (`HTTPS_PROXY`): it keeps every CONNECT target it is
/// asked for and tunnels each to the webhook's loopback port.
struct Proxy {
    port: u16,
    connects: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    fn start(to: u16) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
        let port = listener.local_addr().expect("its address").port();
        let connects = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&connects);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || tunnel(conn, to, &seen));
            }
        });
        Proxy { port, connects }
    }

    fn connects(&self) -> Vec<String> {
        self.connects.lock().expect("the connects").clone()
    }
}

/// One CONNECT: read the head byte by byte (nothing of the tunnel is read ahead), keep its target,
/// answer 200 and splice the two sockets until either side closes.
fn tunnel(mut client: TcpStream, to: u16, seen: &Mutex<Vec<String>>) {
    if client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .is_err()
    {
        return;
    }
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match client.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
        if head.len() > 8192 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let mut words = head.lines().next().unwrap_or_default().split_whitespace();
    let (Some("CONNECT"), Some(target)) = (words.next(), words.next()) else {
        let _ = client.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        );
        return;
    };
    seen.lock().expect("the connects").push(target.to_owned());
    let Ok(upstream) = TcpStream::connect(("127.0.0.1", to)) else {
        let _ = client.write_all(
            b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        );
        return;
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(None);
    let (Ok(mut from_client), Ok(mut to_upstream)) = (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let (mut from_upstream, mut to_client) = (upstream, client);
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_upstream);
        let _ = to_upstream.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut from_upstream, &mut to_client);
    let _ = to_client.shutdown(Shutdown::Write);
    let _ = up.join();
}

/// A node registering [`AGENT`] at `agent`, pinned to `root` by `jws_issuer_key`, strict-live, over
/// plaintext loopback, in the documented format-2 form (`docs/configuration.md` "trust": the pin
/// word in the plane section, the root under `trust.agents`); publishing an `https` `public_url`
/// so Busbar registers its own callback; dialling out through `proxy`; trusting the webhook's CA for
/// [`HOOK_IP`] alone. Answers the node and its `public_url`.
fn boot(tag: &str, agent: &Agent, root: &str, proxy: &Proxy, hook: &Webhook) -> (Node, String) {
    let deployment = Deployment::new(tag);
    let public = format!("https://127.0.0.1:{}", deployment.data);
    let ca =
        busbar_plugin_sdk::json::to_string(&hook.ca_pem).expect("a YAML-compatible PEM string");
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
        .section(&format!(
            "outbound:\n  tls:\n    destinations:\n      - match: \"{HOOK_IP}\"\n        \
             trust_anchors: [{ca}]\n"
        ))
        .env("HTTPS_PROXY", &format!("http://127.0.0.1:{}", proxy.port))
        .env("NO_PROXY", "localhost,127.0.0.1")
        .boot();
    (node, public)
}

/// `connect` the agent and approve the fingerprint it reports: the agent is then approved.
fn connect_and_approve(node: &Node) {
    let connect = || {
        let reply = node.operator(
            "POST",
            &format!("/api/v1/admin/agents/{AGENT}/connect"),
            None,
        );
        assert_eq!(reply.status, 200, "connect reports: {}", reply.text());
        busbar_plugin_sdk::json::parse_value(&reply.body)
            .unwrap_or_else(|_| panic!("connect answers JSON: {}", reply.text()))
    };
    let report = connect();
    assert_eq!(
        report["state"].as_str(),
        Some("pending"),
        "a card signed by the root is pending until approved: {report}"
    );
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
    let report = connect();
    assert_eq!(
        report["state"].as_str(),
        Some("approved"),
        "the approved card reads approved: {report}"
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
    let answer = busbar_plugin_sdk::json::parse_value(&reply.body).unwrap_or_default();
    (reply.status, answer, reply.text())
}

/// Steps 1-5, done: the agent approved, the caller's live task, its push config, Busbar's callback
/// registered with the agent, and the agent's event queued at Busbar's callback (`202`).
struct Queued {
    node: Node,
    hook: Webhook,
    proxy: Proxy,
    /// Busbar's id for the caller's task.
    ours: String,
}

/// A node whose caller's webhook answers every delivery `status`, taken through steps 1-5.
fn queued_push(tag: &str, status: u16) -> Queued {
    let root = key(1);
    let agent = Agent::start(signed_card(&root));
    let hook = Webhook::start(status);
    let proxy = Proxy::start(hook.port);
    let (node, public) = boot(tag, &agent, &root_of(&root), &proxy, &hook);

    // 1. The operator connects the agent and approves its card.
    connect_and_approve(&node);

    // 2. The caller sends a message; the agent answers with its own task, still working; the caller
    // reads Busbar's id for it.
    let token = node
        .mint(&json!({
            "name": "e2e-push-delivery",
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
    assert_eq!(
        agent.sends(),
        1,
        "the message reached the agent once: {text}"
    );
    let ours = answer["result"]["task"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the caller is answered with a task: {text}"))
        .to_owned();
    assert_ne!(
        ours, FAR,
        "the caller reads Busbar's task id, never the agent's: {text}"
    );

    // 3. The caller sets a push config on Busbar's task id: its https webhook and its credential.
    let (status, answer, text) = rpc(
        &node,
        &token,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "CreateTaskPushNotificationConfig",
            "params": {
                "taskId": ours,
                "id": "cb-1",
                "url": HOOK,
                "authentication": { "scheme": "Bearer", "credentials": SECRET },
            },
        }),
    );
    assert_eq!(status, 200, "the caller's push config is set: {text}");
    assert_eq!(
        answer["result"]["url"].as_str(),
        Some(HOOK),
        "the set answers the caller's webhook: {text}"
    );
    assert!(
        !text.contains(SECRET),
        "the set never echoes the credential: {text}"
    );

    // 4. Busbar registers its own callback with the agent, under the task's token; the agent never
    // sees the caller's webhook or credential.
    let registration = agent.registration();
    let registered = busbar_plugin_sdk::json::parse_value(registration.as_bytes())
        .unwrap_or_else(|_| panic!("the registration is JSON: {registration}"));
    let callback = format!("{public}/a2a/push");
    assert_eq!(
        find_str(&registered, "url"),
        Some(callback.as_str()),
        "Busbar registers its own callback with the agent: {registration}"
    );
    for canary in [HOOK_IP, SECRET] {
        assert!(
            !registration.contains(canary),
            "the agent received the caller's `{canary}`: {registration}"
        );
    }
    let push_token = find_str(&registered, "token")
        .unwrap_or_else(|| panic!("the registration carries the task's token: {registration}"))
        .to_owned();
    assert!(
        push_token.starts_with(&format!("{FAR}.")),
        "the token names the agent's own task id: {registration}"
    );

    // 5. The agent pushes an event to Busbar's callback: it is taken, and the push queued.
    let event = json!({ "task": {
        "id": FAR,
        "contextId": "ctx-far-1",
        "status": { "state": "TASK_STATE_INPUT_REQUIRED" },
    }});
    // PLANE-SIGN (1): the per-task token travels in the protocol's own token field, never in
    // Authorization (core never lends a client credential field to a plane).
    let reply = send(
        node.data,
        "POST",
        "/a2a/push",
        &[
            ("X-A2A-Notification-Token", push_token.as_str()),
            ("Content-Type", "application/json"),
        ],
        event.to_string().as_bytes(),
    );
    assert_eq!(
        reply.status,
        202,
        "the agent's push is taken at Busbar's callback: {}",
        reply.text()
    );
    Queued {
        node,
        hook,
        proxy,
        ours,
    }
}

impl Queued {
    /// The first `count` POSTs at the caller's webhook within [`DELIVERY_BOUND`]; fails if none came.
    fn delivered(&self, count: usize) -> Vec<(String, Vec<u8>)> {
        let posts = self.hook.wait(count, DELIVERY_BOUND);
        assert!(
            !posts.is_empty(),
            "the caller's webhook never received the push: no POST within {DELIVERY_BOUND:?} of the \
             queued push (CONNECTs the egress proxy was asked for: {:?})",
            self.proxy.connects()
        );
        posts
    }

    fn connects(&self) -> Vec<String> {
        self.proxy.connects()
    }
}

#[test]
fn e2e_push_delivery_an_agents_push_is_one_post_to_the_callers_webhook() {
    let queued = queued_push("push-delivery", 200);
    queued.delivered(1);
    std::thread::sleep(SETTLE);
    let posts = queued.hook.posts();
    assert_eq!(
        posts.len(),
        1,
        "one event is one delivery, and an accepted one is not sent again: {posts:?}"
    );
    let (head, body) = &posts[0];
    assert!(
        head.starts_with("POST /cb "),
        "the delivery is a POST to the webhook's path: {head}"
    );
    assert_eq!(
        header_of(head, "authorization").as_deref(),
        Some(format!("Bearer {SECRET}").as_str()),
        "the caller's credential rides the delivery: {head}"
    );
    let text = String::from_utf8_lossy(body).into_owned();
    let note = busbar_plugin_sdk::json::parse_value(body)
        .unwrap_or_else(|_| panic!("the notification is JSON: {text}"));
    assert_eq!(
        note["task"]["id"].as_str(),
        Some(queued.ours.as_str()),
        "the notification names Busbar's task id: {text}"
    );
    assert_eq!(
        note["task"]["status"]["state"].as_str(),
        Some("TASK_STATE_INPUT_REQUIRED"),
        "the notification states the reported state: {text}"
    );
    assert!(
        !head.contains(FAR) && !text.contains(FAR),
        "the agent's own task id reached the caller's webhook: {head}{text}"
    );
    let connects = queued.connects();
    assert!(
        connects.iter().any(|target| target == "1.2.3.4:443"),
        "the delivery's CONNECT names the judged address: {connects:?}"
    );
    drop(queued.node);
}

#[test]
fn e2e_push_delivery_a_refused_delivery_is_not_retried() {
    let queued = queued_push("push-refused", 410);
    queued.delivered(1);
    std::thread::sleep(SETTLE);
    let posts = queued.hook.posts();
    assert_eq!(
        posts.len(),
        1,
        "a webhook's 410 refuses the delivery and it is never sent again: {} POSTs (CONNECTs {:?})",
        posts.len(),
        queued.connects()
    );
    drop(queued.node);
}

/// A redirect is an answer: core follows none, and asking again would only bring the same one.
#[test]
fn e2e_push_delivery_a_redirected_delivery_is_not_retried() {
    let queued = queued_push("push-redirected", 302);
    queued.delivered(1);
    let posts = queued.hook.wait(2, SETTLE);
    assert_eq!(
        posts.len(),
        1,
        "the 302 ended it (CONNECTs {:?})",
        queued.connects()
    );
    drop(queued.node);
}

#[test]
fn e2e_push_delivery_a_503_is_retried_at_most_three_attempts_in_all() {
    let queued = queued_push("push-retried", 503);
    let posts = queued.delivered(3);
    assert_eq!(
        posts.len(),
        3,
        "a webhook's 503 is retried, three attempts in all: {} POSTs within {DELIVERY_BOUND:?} \
         (CONNECTs {:?})",
        posts.len(),
        queued.connects()
    );
    std::thread::sleep(SETTLE);
    let posts = queued.hook.posts();
    assert_eq!(
        posts.len(),
        3,
        "no attempt follows the third: {} POSTs (CONNECTs {:?})",
        posts.len(),
        queued.connects()
    );
    drop(queued.node);
}
