// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AG-UI on the A2A plane, served end to end on the real binary (`docs/a2a.md`, the browser lines): an
//! agent whose `providers:` entry states `protocol: ag-ui` is reached over its pinned TLS connection
//! (`pin: cert_spki`, the entry's `tls.pin_spki`) once the operator approved it in config
//! (`trust.agents.<name>.items`).
//!
//! - `POST /a2a/ag-ui/<agent>` from an allowed browser origin, with a RunAgentInput body, is answered
//!   `200 text/event-stream` with the agent's run, RUN_STARTED through RUN_FINISHED.
//! - `POST /a2a/ui-message-stream/<agent>` with a useChat body is answered as a UI message stream v1
//!   (`x-vercel-ai-ui-message-stream: v1`): the agent's text as a `text-delta`, ended by `[DONE]`.
//! - Each served call is sealed as one unit record whose request and response byte classes are the
//!   bytes the agent was sent and sent back: billed once, never twice.
//! - An origin the agent does not list and a caller not granted the agent are each 403; the same
//!   browser call to an A2A agent is 400; an ag-ui agent the operator never approved is refused 403
//!   by core's Verify step (not trusted, audited `destination_unverified`). None of these reaches an
//!   agent.
//! - An A2A route naming an ag-ui agent tells an ungranted caller nothing (403, the grant refusal) and
//!   a granted one that it speaks ag-ui (400); it is never dialled as A2A.
//! - A browser that leaves mid-stream is still billed once: the run it sent and what the agent
//!   streamed before it left.
//!
//! Every fact here crossed a socket of the real binary.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::common;
use crate::e2e_support;

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{bearer, send, Deployment, Key, Node, Reply};

/// The served AG-UI agent, approved by the operator.
const AGENT: &str = "copilot";
/// An AG-UI agent the operator never approved.
const UNAPPROVED: &str = "stranger";
/// An A2A agent: the browser lines do not call it.
const A2A_AGENT: &str = "ledger";

/// The one browser origin every agent here lists.
const ORIGIN: &str = "https://app.example";
/// An origin no agent lists.
const EVIL_ORIGIN: &str = "https://evil.example";

/// The operator's config approval of [`AGENT`] (`trust.agents.copilot.items.run`): one item digest,
/// `sha256:` and 64 hex digits. An AG-UI agent publishes no card, so the item is the operator's word.
const RUN_DIGEST: &str = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/// The AG-UI run a browser posts (RunAgentInput).
const RUN: &str = r#"{"threadId":"thread-1","runId":"run-1","messages":[{"id":"m1","role":"user","content":"Hi"}],"tools":[],"context":[],"state":{},"forwardedProps":{}}"#;

/// The useChat submission a browser posts (Vercel AI SDK UI message stream v1).
const USE_CHAT: &str = r#"{"id":"chat-1","trigger":"submit-message","messages":[{"id":"m1","role":"user","parts":[{"type":"text","text":"Hi"}]}]}"#;

/// The thread of a run the fake agent answers slowly: three events, a pause, then the rest, so a
/// browser can leave mid-stream.
const SLOW_THREAD: &str = "slow-thread";

/// A run on [`SLOW_THREAD`].
const SLOW_RUN: &str = r#"{"threadId":"slow-thread","runId":"run-2","messages":[{"id":"m1","role":"user","content":"Hi"}],"tools":[],"context":[],"state":{},"forwardedProps":{}}"#;

/// One POST the fake agent answered: the run it was asked for and the bytes each way.
#[derive(Debug, Clone)]
struct Posted {
    thread_id: String,
    run_id: String,
    /// The request body's length, as received.
    received: usize,
    /// The SSE body's length, as sent back.
    sent: usize,
    /// The bytes sent before a slow run's pause (all of them for any other run).
    first: usize,
}

/// A fake AG-UI agent on a loopback TLS socket: every POST is answered `text/event-stream` with one run
/// (RUN_STARTED, TEXT_MESSAGE_START, TEXT_MESSAGE_CONTENT "Hello", TEXT_MESSAGE_END, RUN_FINISHED) for
/// the posted `threadId` and `runId`, and counted. Anything else is 404 and not counted.
struct AgUiAgent {
    port: u16,
    /// The private CA its leaf is issued by, PEM.
    ca_pem: String,
    /// `tls.pin_spki`: the SHA-256 of its leaf's SubjectPublicKeyInfo, tagged.
    spki: String,
    posts: Arc<Mutex<Vec<Posted>>>,
}

impl AgUiAgent {
    fn start() -> AgUiAgent {
        use busbar_contract::crypto::testing::rcgen::PublicKeyData as _;
        let ca_key = busbar_contract::crypto::testing::rcgen::KeyPair::generate()
            .expect("the agent's CA key");
        let mut ca_params =
            busbar_contract::crypto::testing::rcgen::CertificateParams::new(Vec::new())
                .expect("CA parameters");
        ca_params.is_ca = busbar_contract::crypto::testing::rcgen::IsCa::Ca(
            busbar_contract::crypto::testing::rcgen::BasicConstraints::Unconstrained,
        );
        let ca = ca_params.self_signed(&ca_key).expect("the agent's CA");
        let issuer = busbar_contract::crypto::testing::rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = busbar_contract::crypto::testing::rcgen::KeyPair::generate()
            .expect("the agent's leaf key");
        let leaf = busbar_contract::crypto::testing::rcgen::CertificateParams::new(vec![
            "127.0.0.1".into(),
        ])
        .expect("the agent's IP SAN")
        .signed_by(&leaf_key, &issuer)
        .expect("the agent's leaf");
        let spki = busbar_contract::transport::trust::key_pin(&leaf_key.subject_public_key_info());
        let config = busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                    .expect("the agent's leaf key DER"),
            )
        })
        .expect("the agent's TLS configuration");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
        let port = listener.local_addr().expect("its address").port();
        let posts: Arc<Mutex<Vec<Posted>>> = Arc::default();
        let seen = Arc::clone(&posts);
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let (config, seen) = (Arc::clone(&config), Arc::clone(&seen));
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
                    let mut socket = rustls::StreamOwned::new(session, conn);
                    serve(&mut socket, &seen);
                });
            }
        });
        AgUiAgent {
            port,
            ca_pem: ca.pem(),
            spki,
            posts,
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/agent", self.port)
    }

    /// Every POST it answered, in arrival order.
    fn posts(&self) -> Vec<Posted> {
        self.posts.lock().expect("the agent's posts").clone()
    }

    fn calls(&self) -> usize {
        self.posts().len()
    }

    /// The operator's `providers.<entry>` TLS line: its CA trusted and its key pinned.
    fn tls_line(&self) -> String {
        format!(
            "tls: {{ trust: {}, pin_spki: [\"{}\"] }}",
            busbar_contract::json::to_string(&self.ca_pem).expect("a YAML-compatible PEM string"),
            self.spki
        )
    }
}

/// Answer one request on `conn`.
fn serve(conn: &mut (impl std::io::Read + std::io::Write), seen: &Mutex<Vec<Posted>>) {
    let Some((head, body)) = common::upstream::read_request_io(conn) else {
        return;
    };
    if !head.starts_with("POST ") {
        return common::upstream::respond(conn, 404, &json!({ "error": "only POST is served" }));
    }
    let input = busbar_contract::json::parse_value(&body).unwrap_or_default();
    let thread_id = input["threadId"].as_str().unwrap_or_default().to_owned();
    let run_id = input["runId"].as_str().unwrap_or_default().to_owned();
    let mut sse = String::new();
    for event in [
        json!({ "type": "RUN_STARTED", "threadId": thread_id.as_str(), "runId": run_id.as_str() }),
        json!({ "type": "TEXT_MESSAGE_START", "messageId": "assistant-1", "role": "assistant" }),
        json!({ "type": "TEXT_MESSAGE_CONTENT", "messageId": "assistant-1", "delta": "Hello" }),
        json!({ "type": "TEXT_MESSAGE_END", "messageId": "assistant-1" }),
        json!({ "type": "RUN_FINISHED", "threadId": thread_id.as_str(), "runId": run_id.as_str() }),
    ] {
        sse.push_str(&format!("data: {event}\n\n"));
    }
    if thread_id == SLOW_THREAD {
        // Three events, a pause long enough for the browser to leave, then the rest: the head has no
        // length, so the body runs to the connection's close.
        let first = sse
            .match_indices("\n\n")
            .nth(2)
            .map_or(sse.len(), |(at, _)| at + 2);
        seen.lock().expect("the agent's posts").push(Posted {
            thread_id,
            run_id,
            received: body.len(),
            sent: sse.len(),
            first,
        });
        let _ = write!(
            conn,
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\n\
             connection: close\r\n\r\n{}",
            &sse[..first]
        );
        let _ = conn.flush();
        std::thread::sleep(Duration::from_secs(5));
        let _ = conn.write_all(&sse.as_bytes()[first..]);
        let _ = conn.flush();
        return;
    }
    seen.lock().expect("the agent's posts").push(Posted {
        thread_id,
        run_id,
        received: body.len(),
        sent: sse.len(),
        first: sse.len(),
    });
    let _ = write!(
        conn,
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{sse}",
        sse.len()
    );
    let _ = conn.flush();
}

/// A node registering [`AGENT`] and [`UNAPPROVED`] (each an `ag-ui` providers entry at its own fake
/// agent, pinned `cert_spki` to the entry's `tls.pin_spki`) and [`A2A_AGENT`] (an A2A agent at a port
/// nothing serves), all listing [`ORIGIN`]. Only [`AGENT`] is approved, by one config item.
fn boot(agent: &AgUiAgent, unapproved: &AgUiAgent) -> Node {
    let closed = e2e_support::closed_port();
    Deployment::new("a2a-ag-ui")
        .keyless_non_llm_provider("copilot-agui", "ag-ui", &agent.url())
        .provider_key("copilot-agui", "allow_private: true")
        .provider_key("copilot-agui", &agent.tls_line())
        .keyless_non_llm_provider("stranger-agui", "ag-ui", &unapproved.url())
        .provider_key("stranger-agui", "allow_private: true")
        .provider_key("stranger-agui", &unapproved.tls_line())
        .section(&format!(
            "agents:\n  format: 2\n  agents:\n    \
             {AGENT}:\n      provider: copilot-agui\n      pin: cert_spki\n      \
             browser_origins: [\"{ORIGIN}\"]\n    \
             {UNAPPROVED}:\n      provider: stranger-agui\n      pin: cert_spki\n      \
             browser_origins: [\"{ORIGIN}\"]\n    \
             {A2A_AGENT}:\n      url: \"https://127.0.0.1:{closed}/a2a\"\n      allow_private: true\n      \
             pin: unpinned\n      browser_origins: [\"{ORIGIN}\"]\n\
             trust:\n  agents:\n    {AGENT}:\n      items:\n        run: \"{RUN_DIGEST}\"\n"
        ))
        .boot()
}

/// A key bound to the plane's audience, granted exactly `agents`.
fn key(node: &Node, name: &str, agents: &[&str]) -> Key {
    node.mint(&json!({
        "name": name,
        "audience": format!("http://127.0.0.1:{}/a2a", node.data),
        "allowed_agents": agents,
    }))
}

/// One browser POST of `body` to `line` (`ag-ui` or `ui-message-stream`) for `agent`, from `origin`.
fn browser(node: &Node, line: &str, agent: &str, key: &Key, origin: &str, body: &str) -> Reply {
    let authorization = bearer(&key.token);
    send(
        node.data,
        "POST",
        &format!("/a2a/{line}/{agent}"),
        &[
            ("Authorization", authorization.as_str()),
            ("Content-Type", "application/json"),
            ("Accept", "text/event-stream"),
            ("Origin", origin),
        ],
        body.as_bytes(),
    )
}

/// A browser POST of `body` on the AG-UI run line for `agent` that reads until the stream carries
/// `until`, then leaves: the connection is shut down mid-stream. What it read.
fn browser_leaving(node: &Node, agent: &str, key: &Key, body: &str, until: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", node.data)).expect("connect to the node");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("a read timeout");
    let head = format!(
        "POST /a2a/ag-ui/{agent} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {}\r\n\
         Content-Type: application/json\r\nAccept: text/event-stream\r\nOrigin: {ORIGIN}\r\n\
         Content-Length: {}\r\n\r\n",
        node.data,
        bearer(&key.token),
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("send the head");
    stream.write_all(body.as_bytes()).expect("send the body");
    let mut read = Vec::new();
    let mut chunk = [0u8; 4096];
    while !String::from_utf8_lossy(&read).contains(until) {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => read.extend_from_slice(&chunk[..n]),
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    String::from_utf8_lossy(&read).into_owned()
}

/// The operator's audit rows for `action` once one names `resource`, as their JSON text.
fn audited(node: &Node, action: &str, resource: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let reply = node.operator("GET", &format!("/api/v1/admin/audit?action={action}"), None);
        assert_eq!(
            reply.status,
            200,
            "the operator reads the audit log: {}",
            reply.text()
        );
        let rows = reply.text();
        if rows.contains(resource) {
            return rows;
        }
        assert!(
            Instant::now() < deadline,
            "no `{action}` audit row names `{resource}`: {rows}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The position of `needle` in `text`, failing with the whole body when it is absent.
fn at(text: &str, needle: &str) -> usize {
    text.find(needle)
        .unwrap_or_else(|| panic!("the stream carries {needle}: {text}"))
}

/// A class count as the ledger states it (a number or its decimal text).
fn count(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

/// The one class count of `record` whose class name ends in `suffix` (`request_bytes`, `response_bytes`).
fn class(record: &Value, suffix: &str) -> u64 {
    let classes = record["usage"]["classes"]
        .as_object()
        .unwrap_or_else(|| panic!("the unit record states its class counts: {record}"));
    let mut found = classes
        .iter()
        .filter(|(name, _)| name.ends_with(suffix))
        .map(|(_, value)| value);
    let (Some(value), None) = (found.next(), found.next()) else {
        panic!("the unit record states exactly one `{suffix}` class: {record}");
    };
    count(value).unwrap_or_else(|| panic!("`{suffix}` is a whole count: {record}"))
}

/// The key's one sealed unit record: it settles once and no second record follows it.
fn the_one_record(node: &Node, key: &Key) -> Value {
    node.settled(key, 1);
    std::thread::sleep(Duration::from_millis(500));
    let records = node.records_of(key);
    assert_eq!(
        records.len(),
        1,
        "one served call is one unit record: {records:?}"
    );
    records[0].clone()
}

#[test]
fn e2e_ag_ui_run_and_use_chat_are_served_and_billed() {
    let agent = AgUiAgent::start();
    let unapproved = AgUiAgent::start();
    let node = boot(&agent, &unapproved);
    let run_key = key(&node, "e2e-ag-ui-run", &[AGENT]);
    let chat_key = key(&node, "e2e-ag-ui-chat", &[AGENT]);
    let probe_key = key(&node, "e2e-ag-ui-probe", &[AGENT, UNAPPROVED, A2A_AGENT]);
    let ungranted_key = key(&node, "e2e-ag-ui-ungranted", &[A2A_AGENT]);

    // (a) The AG-UI run line: the agent's run is relayed as it streamed it.
    let reply = browser(&node, "ag-ui", AGENT, &run_key, ORIGIN, RUN);
    let body = reply.text();
    assert_eq!(reply.status, 200, "the AG-UI run is served: {body}");
    assert!(
        reply
            .header("content-type")
            .is_some_and(|media| media.starts_with("text/event-stream")),
        "the run is answered as an event stream: {:?} {body}",
        reply.headers
    );
    let started = at(&body, r#""type":"RUN_STARTED""#);
    let content = at(&body, r#""type":"TEXT_MESSAGE_CONTENT""#);
    let finished = at(&body, r#""type":"RUN_FINISHED""#);
    assert!(
        started < content && content < finished,
        "the run streams RUN_STARTED, its text, then RUN_FINISHED: {body}"
    );
    assert!(
        body.contains(r#""delta":"Hello""#) && body.contains(r#""runId":"run-1""#),
        "the agent's text and the posted run are relayed: {body}"
    );
    let posts = agent.posts();
    assert_eq!(posts.len(), 1, "the run reached the agent once: {posts:?}");
    assert_eq!(
        (posts[0].thread_id.as_str(), posts[0].run_id.as_str()),
        ("thread-1", "run-1"),
        "the agent was asked for the posted run: {posts:?}"
    );
    let run_post = posts[0].clone();

    // (b) The useChat line: the same agent's run as a UI message stream v1.
    let reply = browser(
        &node,
        "ui-message-stream",
        AGENT,
        &chat_key,
        ORIGIN,
        USE_CHAT,
    );
    let body = reply.text();
    assert_eq!(reply.status, 200, "the useChat line is served: {body}");
    assert_eq!(
        reply.header("x-vercel-ai-ui-message-stream"),
        Some("v1"),
        "the answer names the UI message stream version: {:?} {body}",
        reply.headers
    );
    assert!(
        body.contains(r#""type":"text-delta""#) && body.contains(r#""delta":"Hello""#),
        "the agent's text is a text-delta: {body}"
    );
    assert!(
        body.trim_end().ends_with("data: [DONE]"),
        "the UI message stream ends with [DONE]: {body}"
    );
    let posts = agent.posts();
    assert_eq!(posts.len(), 2, "the chat reached the agent once: {posts:?}");
    assert_eq!(
        posts[1].thread_id, "chat-1",
        "the chat's id is the run's thread: {posts:?}"
    );
    assert!(
        posts[1].run_id.starts_with("run-") && posts[1].run_id != "run-1",
        "the plane names the chat's run itself: {posts:?}"
    );
    let chat_post = posts[1].clone();

    // (d) An origin the agent does not list, and a caller not granted the agent: 403, never dialled.
    let reply = browser(&node, "ag-ui", AGENT, &probe_key, EVIL_ORIGIN, RUN);
    assert_eq!(
        reply.status,
        403,
        "an unlisted origin is refused: {}",
        reply.text()
    );
    let reply = browser(&node, "ag-ui", AGENT, &ungranted_key, ORIGIN, RUN);
    assert_eq!(
        reply.status,
        403,
        "a caller not granted the agent is refused: {}",
        reply.text()
    );
    let reply = browser(
        &node,
        "ui-message-stream",
        AGENT,
        &ungranted_key,
        ORIGIN,
        USE_CHAT,
    );
    assert_eq!(
        reply.status,
        403,
        "a caller not granted the agent is refused on the useChat line: {}",
        reply.text()
    );
    assert_eq!(agent.calls(), 2, "a refused browser call reached the agent");

    // (e) Control: the browser line does not call an A2A agent.
    let reply = browser(&node, "ag-ui", A2A_AGENT, &probe_key, ORIGIN, RUN);
    assert_eq!(
        reply.status,
        400,
        "the AG-UI line refuses an A2A agent: {}",
        reply.text()
    );
    assert!(
        reply.text().contains("a2a"),
        "the refusal names the agent's protocol: {}",
        reply.text()
    );

    // (f) An AG-UI agent the operator never approved is refused by core's Verify step (R_NOT_TRUSTED,
    // 403, in the browser's JSON error shape), audited `destination_unverified`, and never dialled.
    let reply = browser(&node, "ag-ui", UNAPPROVED, &probe_key, ORIGIN, RUN);
    assert_eq!(
        reply.status,
        403,
        "an unapproved AG-UI agent is refused as not trusted: {}",
        reply.text()
    );
    let refusal = reply.json();
    assert!(
        refusal["message"]
            .as_str()
            .is_some_and(|message| message.contains("not trusted")),
        "the refusal is core's not-trusted answer: {refusal}"
    );
    assert!(
        refusal.get("jsonrpc").is_none(),
        "the browser's JSON error shape, never an A2A envelope: {refusal}"
    );
    let rows = audited(&node, "destination_unverified", UNAPPROVED);
    assert!(
        !rows.contains(RUN_DIGEST),
        "the audit row carries no approval material: {rows}"
    );
    assert_eq!(
        unapproved.calls(),
        0,
        "the unapproved agent was called: {:?}",
        unapproved.posts()
    );
    assert_eq!(agent.calls(), 2, "a refused browser call reached the agent");

    // (g) An A2A route naming an AG-UI agent: an ungranted caller gets the grant refusal and learns
    // nothing of the protocol; a granted one is refused 400 pointing at the browser line. Neither dials.
    let send_message = r#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
    for (key, status) in [(&ungranted_key, 403), (&probe_key, 400)] {
        let authorization = bearer(&key.token);
        let reply = send(
            node.data,
            "POST",
            &format!("/a2a/agents/{AGENT}"),
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ],
            send_message.as_bytes(),
        );
        let text = reply.text();
        assert_eq!(
            reply.status, status,
            "an A2A call to an AG-UI agent: {text}"
        );
        assert_eq!(
            text.contains("speaks ag-ui"),
            status == 400,
            "only a granted caller is told the agent's protocol: {text}"
        );
    }
    assert_eq!(agent.calls(), 2, "an A2A call reached the AG-UI agent");

    // (h) A browser that leaves mid-stream: the agent's connection is closed and the unit is still
    // billed, once, for the run it was sent and what it streamed before the browser left.
    let cut_key = key(&node, "e2e-ag-ui-cut", &[AGENT]);
    let read = browser_leaving(&node, AGENT, &cut_key, SLOW_RUN, "TEXT_MESSAGE_CONTENT");
    assert!(
        read.contains("TEXT_MESSAGE_CONTENT"),
        "the browser read the run's first events before leaving: {read}"
    );
    let cut = agent
        .posts()
        .into_iter()
        .find(|post| post.thread_id == SLOW_THREAD)
        .expect("the slow run reached the agent");
    let record = the_one_record(&node, &cut_key);
    let (request, response) = (
        class(&record, "request_bytes"),
        class(&record, "response_bytes"),
    );
    assert_eq!(
        request, cut.received as u64,
        "a left run is billed the run the agent was sent: {record}"
    );
    assert!(
        response >= cut.first as u64 && response <= cut.sent as u64,
        "a left run is billed what the agent streamed before the browser left ({}..={} bytes): {record}",
        cut.first,
        cut.sent
    );

    // (c) Each served call is one unit record, billed the bytes the agent was sent and sent back.
    for (line, key, post) in [
        ("ag-ui", &run_key, &run_post),
        ("ui-message-stream", &chat_key, &chat_post),
    ] {
        let record = the_one_record(&node, key);
        let (request, response) = (
            class(&record, "request_bytes"),
            class(&record, "response_bytes"),
        );
        assert!(
            request > 0 && response > 0,
            "{line}: the call states its request and response bytes: {record}"
        );
        assert_eq!(
            request, post.received as u64,
            "{line}: the request bytes are the run the agent was sent, once: {record}"
        );
        assert_eq!(
            response, post.sent as u64,
            "{line}: the response bytes are the stream the agent sent back, once: {record}"
        );
    }
}
