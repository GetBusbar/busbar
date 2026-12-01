// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A graceful stop through the real binary (SESSION-DRAIN, X16). A node holding a live Realtime
//! session (`GET /v1/realtime`, upgraded to WebSocket) and a plain chat request in flight is sent
//! SIGTERM. Through `shutdown.deregister_delay` the listeners still serve and report the drain
//! (`/readyz` 503, `/healthz` 503 `draining`). When the listeners drain, the held session's plane is
//! told why (P_ENDING, END_DRAINING) and the session is closed in band as a restart (`CR_DRAIN`, WebSocket 1012) well before the drain window ends, a new session
//! is refused, the request in flight is answered in full, and the process exits 0: the writer
//! retired with every unit's spend settled: the held session's unit sealed its 101 before the exit,
//! and started again on the same store, the node serves the spend of the request answered during
//! the drain; each unit settled exactly the tokens its provider reported.

#![cfg(unix)]
#![cfg(all(
    linked_section_pools,
    linked_section_tools,
    linked_section_agents,
    linked_section_decisions,
    linked_section_streams
))]

use crate::common;
use crate::e2e_support;

use std::io::{Read, Write};
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{
    bearer, chat_answer, realtime, realtime_section, Deployment, Node, ADMIN_TOKEN, CHAT, WAIT,
    WS_TRANSPORT_IMAGE,
};
use futures::{SinkExt, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

/// The Realtime door a caller opens, and the model its session names.
const DOOR: &str = "/v1/realtime?model=test-model";

/// The engine's drain window at its default (decision 174): every promise below is kept inside it.
const WINDOW: Duration = Duration::from_secs(20);

/// `shutdown.deregister_delay`: after SIGTERM the listeners serve this long, reporting draining, before
/// they drain.
const DEREGISTER: Duration = Duration::from_secs(3);

/// Past the drain edge a new connection to the data port is refused (or answered) within this: the drained
/// listeners' sockets are closed, so nothing waits in a backlog nobody accepts from.
const REFUSED_WITHIN: Duration = Duration::from_secs(2);

/// The usage the Realtime provider reports in its turn's end ([`response_done`]), by the class the
/// streaming plane settles it under: what the held session's unit must settle, exactly.
const SESSION_TOKENS: [(&str, u64); 2] = [("text_tokens_in", 1), ("text_tokens_out", 2)];

/// The usage the chat provider reports in its held answer (`prompt_tokens`, `completion_tokens`),
/// by the class the llm plane settles it under: what the in-flight request's unit must settle,
/// exactly.
const CHAT_TOKENS: [(&str, u64); 2] = [("input", 3), ("output", 4)];

/// The turn's end the Realtime provider sends as soon as a session opens.
fn response_done() -> String {
    let [(_, text_in), (_, text_out)] = SESSION_TOKENS;
    json!({
        "type": "response.done",
        "response": {"id": "resp_drain", "status": "completed", "usage": {
            "total_tokens": text_in + text_out, "input_tokens": text_in, "output_tokens": text_out,
            "input_token_details": {"text_tokens": text_in, "audio_tokens": 0},
            "output_token_details": {"text_tokens": text_out, "audio_tokens": 0}
        }}
    })
    .to_string()
}

/// A Realtime provider on loopback: each session is answered 101, told the turn's end at once and
/// held until its far side ends it. A request that is no upgrade (a probe) is answered `{}`.
async fn rt_provider() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the provider");
    let port = listener.local_addr().expect("its address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(rt_serve(stream));
        }
    });
    port
}

async fn rt_serve(mut stream: TcpStream) {
    let mut peeked = vec![0u8; 16 * 1024];
    let head = loop {
        let Ok(read) = stream.peek(&mut peeked).await else {
            return;
        };
        if read == 0 {
            return;
        }
        if let Some(end) = peeked[..read]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            break String::from_utf8_lossy(&peeked[..end]).to_ascii_lowercase();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    if !head.contains("upgrade: websocket") {
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
            .await;
        return;
    }
    let Ok(socket) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let (mut sink, mut source) = socket.split();
    if sink.send(Message::text(response_done())).await.is_ok() {
        while let Some(Ok(message)) = source.next().await {
            if message.is_close() {
                break;
            }
        }
    }
}

/// An OpenAI chat provider that holds each chat answer until the test releases it: `arrived` is
/// told when a chat request has reached it, the answer is written when `release` is sent.
fn held_chat_provider() -> (u16, std_mpsc::Receiver<()>, std_mpsc::Sender<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the chat provider");
    let port = listener.local_addr().expect("its address").port();
    let (arrived_tx, arrived) = std_mpsc::channel::<()>();
    let (release, released) = std_mpsc::channel::<()>();
    std::thread::spawn(move || {
        let released = std::sync::Mutex::new(released);
        for conn in listener.incoming().flatten() {
            let mut conn = conn;
            let Some((head, _)) = common::upstream::read_request(&mut conn) else {
                continue;
            };
            if !head.contains("chat/completions") {
                common::upstream::respond(&mut conn, 200, &"{}");
                continue;
            }
            let _ = arrived_tx.send(());
            let _ = released
                .lock()
                .expect("the release")
                .recv_timeout(Duration::from_secs(120));
            let [(_, prompt), (_, completion)] = CHAT_TOKENS;
            common::upstream::respond(&mut conn, 200, &chat_answer(prompt, completion));
        }
    });
    (port, arrived, release)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

/// The streaming plane over the Realtime provider at `rt` and the llm plane's pool `e2e` over the
/// chat provider at `chat`, on a listener that can carry an upgrade, over the application Store: the
/// spend the stopped process settled is read after its restart, which the in-memory Store (its
/// usage ends with the process) can never serve.
fn boot(rt: u16, chat: u16) -> Node {
    realtime(
        Deployment::new("session-drain"),
        &format!("ws://127.0.0.1:{rt}"),
    )
    .durable_store()
    .keyless_provider("mock", "openai", &format!("http://127.0.0.1:{chat}"))
    .staged_image("transport", WS_TRANSPORT_IMAGE)
    .section(
        "pools:\n  models:\n    chat-model:\n      provider: mock\n  e2e:\n    members:\n      \
             - { model: chat-model }\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback test upstream\" }\n",
    )
    .section(&realtime_section(
        "  insecure_transport: { accept: plaintext, reason: \"loopback test provider\" }\n",
    ))
    .section(&format!(
        "shutdown:\n  deregister_delay: {}s\n",
        DEREGISTER.as_secs()
    ))
    .boot()
}

type Session = WebSocketStream<TcpStream>;

/// Open the Realtime door with `token`: the session, or how the node answered instead of a 101.
async fn open(port: u16, token: &str) -> Result<Session, String> {
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let mut request = format!("ws://127.0.0.1:{port}{DOOR}")
        .into_client_request()
        .expect("an upgrade request");
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&bearer(token)).expect("a header value"),
    );
    match tokio::time::timeout(WAIT, tokio_tungstenite::client_async(request, tcp)).await {
        Ok(Ok((session, _))) => Ok(session),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err(format!("no answer within {WAIT:?}")),
    }
}

/// A live session: opened and its provider's turn end read.
async fn live_session(port: u16, token: &str) -> Session {
    let mut session = open(port, token)
        .await
        .unwrap_or_else(|why| panic!("the session was not opened: {why}"));
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match tokio::time::timeout_at(deadline, session.next()).await {
            Ok(Some(Ok(Message::Text(text)))) if text.as_str().contains("response.done") => {
                return session
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(error))) => panic!("the session failed before its turn ended: {error}"),
            Ok(None) => panic!("the session ended before its turn ended"),
            Err(_) => panic!("the provider's turn end never reached the caller"),
        }
    }
}

/// The close code the session ends with, read within `within`.
async fn close_code(session: &mut Session, within: Duration) -> Option<u16> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, session.next()).await {
            Ok(Some(Ok(Message::Close(frame)))) => return frame.map(|frame| u16::from(frame.code)),
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(error))) => panic!("the held session was cut, not closed: {error}"),
            Ok(None) => panic!("the held session ended with no close frame"),
            Err(_) => panic!("the held session was still open {within:?} after SIGTERM"),
        }
    }
}

/// `GET <path>` (a probe) on the data listener: its status and body, or `None` when nothing answered.
fn probe(port: u16, path: &str) -> Option<(u16, String)> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .ok()?;
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    let status = answer
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())?;
    let body = answer
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, body)| body.trim().to_owned());
    Some((status, body))
}

/// `GET /readyz` on the data listener: its status, or `None` when nothing answered.
fn readyz(port: u16) -> Option<u16> {
    probe(port, "/readyz").map(|(status, _)| status)
}

#[test]
fn sigterm_closes_a_held_session_with_1012_finishes_a_request_in_flight_and_exits_0() {
    let runtime = runtime();
    let rt = runtime.block_on(rt_provider());
    let (chat, arrived, release) = held_chat_provider();
    let mut node = boot(rt, chat);
    let key = node.mint(&json!({
        "name": "drain",
        "allowed_pools": ["e2e"],
        "allowed_streams": ["test-model"],
    }));
    let data = node.data;
    let mut session = runtime.block_on(live_session(data, &key.token));

    // A plain chat request, in flight at its provider when the signal comes.
    let token = key.token.clone();
    let in_flight = std::thread::spawn(move || {
        e2e_support::post_json(data, "/v1/chat/completions", &token, CHAT)
    });
    arrived
        .recv_timeout(WAIT)
        .expect("the chat request reached its provider");

    // The held session's unit is sealed when the listeners drain: past that edge the admin listener
    // takes no new request, so its record is read by a `/records` long-poll already held open
    // across the edge (each empty page's cursor is followed, so no record is missed).
    let admin = node.admin;
    let key_id = key.id.clone();
    let session_record = std::thread::spawn(move || {
        let authorization = bearer(ADMIN_TOKEN);
        let mut cursor = String::new();
        loop {
            let reply = e2e_support::send(
                admin,
                "GET",
                &format!("/api/v1/admin/records?key={key_id}&limit=1000&wait=10{cursor}"),
                &[("Authorization", authorization.as_str())],
                b"",
            );
            if reply.status != 200 {
                return Err(format!(
                    "the records read: {} {}",
                    reply.status,
                    reply.text()
                ));
            }
            let page = reply.json();
            if let Some(found) = page["items"]
                .as_array()
                .and_then(|items| items.iter().find(|record| record["status"] == 101))
            {
                return Ok(found.to_string());
            }
            match page["next_cursor"].as_str() {
                Some(next) => cursor = format!("&cursor={next}"),
                None => return Err(format!("a records page carries a cursor: {}", reply.text())),
            }
        }
    });

    let signalled = Instant::now();
    node.terminate();

    // Through `shutdown.deregister_delay` the listeners still serve, and both probes a balancer may
    // check report the drain: `/readyz` not ready, `/healthz` draining.
    let deadline = signalled + DEREGISTER;
    let (mut ready, mut health) = (None, None);
    while Instant::now() < deadline && (ready != Some(503) || health.is_none()) {
        ready = readyz(data);
        health = probe(data, "/healthz").filter(|(status, _)| *status == 503);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        signalled.elapsed() < DEREGISTER,
        "the probes were read while the listeners still served"
    );
    assert_eq!(
        ready,
        Some(503),
        "/readyz reports a draining node not ready"
    );
    assert_eq!(
        health,
        Some((503, "draining".to_owned())),
        "/healthz reports a draining node draining"
    );

    // The held session is closed in band as a restart, well before the drain window ends.
    let code = runtime.block_on(close_code(&mut session, WINDOW));
    assert_eq!(
        code,
        Some(1012),
        "a session held across a graceful stop is closed as a restart (CR_DRAIN)"
    );
    assert!(
        signalled.elapsed() < WINDOW,
        "the held session was closed inside the drain window, after {:?}",
        signalled.elapsed()
    );
    // Past the drain edge the data port is closed, not black-holed: a probe is refused or answered at once,
    // never queued in a backlog nobody accepts from until the process exits.
    let asked = Instant::now();
    let draining = readyz(data);
    assert!(
        matches!(draining, None | Some(503)),
        "a draining node is not ready: /readyz answered {draining:?}"
    );
    assert!(
        asked.elapsed() < REFUSED_WITHIN,
        "a drained node's /readyz was refused or answered at once, not after {:?}",
        asked.elapsed()
    );

    // A new session while the node drains is refused at once: no 101, and no handshake left hanging.
    // The timeout is built inside the runtime: its timer is registered with the runtime's clock.
    let fresh = runtime
        .block_on(async { tokio::time::timeout(REFUSED_WITHIN, open(data, &key.token)).await });
    assert!(
        matches!(fresh, Ok(Err(_))),
        "a new session is refused at once while the node drains (Err(Elapsed) = it hung unaccepted)"
    );

    // The request in flight finishes: its provider answers now and the caller is given that answer.
    release.send(()).expect("release the held chat answer");
    let reply = in_flight.join().expect("the in-flight request's caller");
    assert_eq!(
        reply.status,
        200,
        "a request in flight at SIGTERM is answered in full: {}",
        reply.text()
    );
    assert_eq!(
        reply.json()["usage"]["completion_tokens"].as_u64(),
        Some(CHAT_TOKENS[1].1),
        "the in-flight answer is the provider's: {}",
        reply.text()
    );

    // Exit 0: the writer retired, every unit's spend settled; neither 75 (a flow cut) nor 70.
    let status = node
        .exited_within(DEREGISTER + WINDOW + Duration::from_secs(10))
        .expect("the node exited after its drain");
    assert_eq!(
        status.code(),
        Some(0),
        "a graceful stop with a held session and a request in flight exits clean: {status:?}"
    );

    // The stopped node sealed the held session's unit (its 101) before it exited, with exactly the
    // usage its provider reported in the turn's end (`response_done`: 1 text token in, 2 out).
    let record = match session_record.join() {
        Ok(Ok(record)) => busbar_contract::json::parse_value(record.as_bytes())
            .unwrap_or_else(|_| panic!("the held session's record is JSON: {record}")),
        Ok(Err(why)) => panic!("the held session's unit was never sealed: {why}"),
        Err(_) => panic!(
            "the held session's unit was never sealed: the admin listener closed before its record \
             was read"
        ),
    };
    for (class, reported) in SESSION_TOKENS {
        assert_eq!(
            record["usage"]["classes"][class].as_str(),
            Some(reported.to_string().as_str()),
            "the held session's unit settled the {class} its provider reported: {record}"
        );
    }

    // Started again on the same store, the node serves the spend the stopped one settled: the
    // request answered during the drain is filed under its model, once, with exactly the tokens its
    // provider reported (a request is counted at admission, so the count alone would pass a drain
    // that lost the answer's usage), and the key carries both units' tokens. Its record is not read on
    // `/records`: it is sealed after the drain edge, when the admin listener takes no new request,
    // and `/records` serves one node's own sealed chain while a restarted process is a new node
    // that opens a new chain (docs/operations.md, docs/admin-api.md `GET /records`), so no
    // restarted node serves its predecessor's unit records.
    node.reboot();
    let deadline = Instant::now() + WAIT;
    loop {
        let reply = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(reply.status, 200, "the usage read: {}", reply.text());
        let usage = reply.json();
        let row_of = |list: &str, field: &str, name: &str| {
            usage[list]
                .as_array()
                .and_then(|rows| {
                    rows.iter()
                        .find(|candidate| candidate[field].as_str() == Some(name))
                        .cloned()
                })
                .unwrap_or_default()
        };
        let chat_row = row_of("by_member", "member", "chat-model");
        let key_row = row_of("by_key", "id", key.id.as_str());
        // Each figure the restarted node must serve: (what, served, settled exactly).
        let mut figures = vec![(
            "the chat-model requests".to_owned(),
            chat_row["requests"].as_u64(),
            1,
        )];
        for (class, reported) in CHAT_TOKENS {
            figures.push((
                format!("the chat-model {class}"),
                whole(&chat_row["classes"][class]["count"]),
                reported,
            ));
        }
        for (class, reported) in CHAT_TOKENS.into_iter().chain(SESSION_TOKENS) {
            figures.push((
                format!("the key's {class}"),
                whole(&key_row["classes"][class]["count"]),
                reported,
            ));
        }
        // More than was reported is counted twice: that fails at once.
        for (what, served, reported) in &figures {
            assert!(
                served.is_none_or(|served| served <= *reported),
                "{what} is {served:?}, more than the {reported} the drained units settled: {usage}"
            );
        }
        if figures
            .iter()
            .all(|(_, served, reported)| *served == Some(*reported))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "after the restart the node does not serve exactly the tokens the providers reported \
             for the request answered during the drain and the held session ((what, served, \
             reported): {figures:?}): {usage}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A usage count as a whole number: `/usage` writes a class count as a JSON number of up to six
/// decimals, so a whole count may arrive as an integer or as a float with no fraction.
fn whole(count: &Value) -> Option<u64> {
    count.as_u64().or_else(|| {
        count
            .as_f64()
            .filter(|f| f.fract() == 0.0 && *f >= 0.0)
            .map(|f| f as u64)
    })
}
