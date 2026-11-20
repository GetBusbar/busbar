// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A live session goes on no longer than its key stands, through the real binary. A key that has
//! a long-lived Realtime session (`GET /v1/realtime`, upgraded to WebSocket) and a streamed chat
//! answer (`POST /v1/chat/completions`, `stream: true`, SSE) open is then disabled, rotated, or
//! reaches its expiry: the engine ends both itself, as revoked (`CR_REVOKED`), within the one
//! publication of the change (an expiry: at the expiry, from the deadline its admission carried).
//! A new request on the key is refused, and each cut unit settles once.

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

use std::io::{ErrorKind, Read, Write};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_contract::json::{json, JsonValueTrait as _};
use e2e_support::{
    bearer, post_json, streams_section, Deployment, Key, Node, CHAT, WAIT, WS_TRANSPORT_IMAGE,
};
use futures::{SinkExt, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_tungstenite::WebSocketStream;

/// The Realtime door a caller opens, and the model its session names.
const DOOR: &str = "/v1/realtime?model=test-model";

/// A streamed chat request for the pool `e2e`.
const STREAMED_CHAT: &[u8] =
    br#"{"model":"e2e","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;

/// The turn's end the Realtime provider sends as soon as a session opens: its plane states the
/// turn's usage before any cut.
fn response_done() -> String {
    json!({
        "type": "response.done",
        "response": {"id": "resp_lifecycle", "status": "completed", "usage": {
            "total_tokens": 3, "input_tokens": 1, "output_tokens": 2,
            "input_token_details": {"text_tokens": 1, "audio_tokens": 0},
            "output_token_details": {"text_tokens": 2, "audio_tokens": 0}
        }}
    })
    .to_string()
}

/// A Realtime provider on loopback: each session is answered 101, told the turn's end at once,
/// and held until its far side ends it. A request that is no upgrade (a probe) is answered `{}`.
struct RtProvider {
    port: u16,
    /// One `()` per session that ended.
    gone: mpsc::UnboundedReceiver<()>,
}

impl RtProvider {
    async fn start() -> RtProvider {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the provider");
        let port = listener.local_addr().expect("its address").port();
        let (gone_tx, gone) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(rt_serve(stream, gone_tx.clone()));
            }
        });
        RtProvider { port, gone }
    }
}

async fn rt_serve(mut stream: TcpStream, gone: mpsc::UnboundedSender<()>) {
    // Read the request head without taking it: an upgrade is handed to the WebSocket accept.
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
    let _ = gone.send(());
}

/// One streamed chunk of an OpenAI chat completion carrying `content`.
fn chunk(content: &str) -> String {
    format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-e2e", "object": "chat.completion.chunk", "created": 1,
            "model": "chat-model",
            "choices": [{"index": 0, "delta": {"role": "assistant", "content": content},
                         "finish_reason": null}]
        })
    )
}

/// One piece of a chunked HTTP/1.1 body.
fn piece(conn: &mut std::net::TcpStream, bytes: &str) -> std::io::Result<()> {
    write!(conn, "{:x}\r\n{bytes}\r\n", bytes.len())?;
    conn.flush()
}

/// An OpenAI provider that streams the first chunk of each answer at once and then holds the
/// answer open: nothing more is sent until the test ends (its holder is dropped).
fn held_stream_provider() -> (u16, std_mpsc::Sender<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the chat provider");
    let port = listener.local_addr().expect("its address").port();
    let (hold, held) = std_mpsc::channel::<()>();
    let held = Arc::new(Mutex::new(held));
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let held = Arc::clone(&held);
            std::thread::spawn(move || {
                let mut conn = conn;
                let Some((head, _)) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                if !head.contains("chat/completions") {
                    return common::upstream::respond(&mut conn, 200, &"{}");
                }
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                      transfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                );
                let _ = piece(&mut conn, &chunk("one"));
                // Held: the answer stays open until the test lets go of it.
                let _ = held
                    .lock()
                    .expect("the hold")
                    .recv_timeout(Duration::from_secs(120));
            });
        }
    });
    (port, hold)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

/// The streaming plane over the Realtime provider at `rt` and the llm plane's pool `e2e` over the
/// chat provider at `chat`, on a listener that can carry an upgrade.
fn boot(tag: &str, rt: u16, chat: u16) -> Node {
    Deployment::new(tag)
        .provider("rt", "openai", &format!("ws://127.0.0.1:{rt}"))
        .provider("mock", "openai", &format!("http://127.0.0.1:{chat}"))
        .staged_image("transport", WS_TRANSPORT_IMAGE)
        .section(
            "pools:\n  models:\n    chat-model:\n      provider: mock\n    test-model:\n      \
             provider: rt\n  e2e:\n    members:\n      - { model: chat-model }\n",
        )
        // The fake Realtime provider is plaintext `ws://` on loopback: only the streaming plane's
        // own audited acceptance admits that dial (configuration.md, "The plaintext rule").
        .section(&streams_section(
            "  insecure_transport: { accept: plaintext, reason: \"loopback test provider\" }\n",
        ))
        .boot()
}

/// A key granted the pool `e2e` and the session's model (deny by default), expiring at
/// `expires_at` (Unix seconds) when one is given.
fn mint(node: &Node, name: &str, expires_at: Option<u64>) -> Key {
    let spec = match expires_at {
        None => json!({
            "name": name,
            "allowed_pools": ["e2e"],
            "allowed_streams": ["test-model"],
        }),
        Some(at) => json!({
            "name": name,
            "allowed_pools": ["e2e"],
            "allowed_streams": ["test-model"],
            "expires_at": at,
        }),
    };
    node.mint(&spec)
}

type Session = WebSocketStream<TcpStream>;

/// Open the Realtime door as `key`. `Err` is the status of the HTTP answer given instead of a 101.
async fn open(node: &Node, key: &Key) -> Result<Session, u16> {
    let tcp = TcpStream::connect(("127.0.0.1", node.data))
        .await
        .expect("connect to the node");
    let mut request = format!("ws://127.0.0.1:{}{DOOR}", node.data)
        .into_client_request()
        .expect("an upgrade request");
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&bearer(&key.token)).expect("a header value"),
    );
    match tokio::time::timeout(WAIT, tokio_tungstenite::client_async(request, tcp)).await {
        Ok(Ok((session, _))) => Ok(session),
        Ok(Err(WsError::Http(answer))) => Err(answer.status().as_u16()),
        Ok(Err(other)) => panic!("the upgrade was neither a 101 nor an HTTP answer: {other}"),
        Err(_) => panic!("the upgrade was not answered within {WAIT:?}"),
    }
}

/// Open a live Realtime session as `key` and wait for the provider's turn end on it.
async fn live_session(node: &Node, key: &Key) -> Session {
    let mut session = open(node, key)
        .await
        .unwrap_or_else(|status| panic!("the session was answered {status}, not 101"));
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

/// Send a streamed chat request as `key` and read until the first chunk's text has arrived: the
/// answer is live, held open by its provider.
fn live_stream(node: &Node, key: &Key) -> std::net::TcpStream {
    let port = node.data;
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(WAIT)).expect("a read timeout");
    write!(
        stream,
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        key.token,
        STREAMED_CHAT.len()
    )
    .expect("send the head");
    stream.write_all(STREAMED_CHAT).expect("send the body");
    let mut seen = Vec::new();
    let mut buffer = [0u8; 4096];
    let deadline = Instant::now() + WAIT;
    loop {
        let body_started = seen
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .is_some_and(|head_end| {
                seen[head_end..]
                    .windows(5)
                    .any(|window| window == b"\"one\"")
            });
        if body_started {
            assert!(
                seen.starts_with(b"HTTP/1.1 200"),
                "the stream opened with a 200: {:?}",
                String::from_utf8_lossy(&seen)
            );
            return stream;
        }
        assert!(
            Instant::now() < deadline,
            "the first chunk never arrived: {:?}",
            String::from_utf8_lossy(&seen)
        );
        let read = stream.read(&mut buffer).expect("read the answer");
        assert!(read > 0, "the node closed before the first chunk");
        seen.extend_from_slice(&buffer[..read]);
    }
}

/// The Realtime session ends with a close frame that is neither a normal end, a going-away nor a
/// restart: the engine ended it for its key.
async fn session_ends(session: &mut Session, what: &str) {
    let deadline = tokio::time::Instant::now() + WAIT;
    let code = loop {
        match tokio::time::timeout_at(deadline, session.next()).await {
            Ok(Some(Ok(Message::Close(frame)))) => break frame.map(|frame| u16::from(frame.code)),
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(error))) => {
                panic!("the session of a {what} key was cut, not closed: {error}")
            }
            Ok(None) => panic!("the session of a {what} key ended with no close frame"),
            Err(_) => panic!("the session of a {what} key was still open after {WAIT:?}"),
        }
    };
    assert!(
        !matches!(code, None | Some(1000 | 1001 | 1012)),
        "the session of a {what} key is not ended as a normal close, a going-away or a restart: \
         {code:?}"
    );
}

/// The streamed answer's connection ends: read to its end or its reset, never left open.
fn stream_ends(stream: &mut std::net::TcpStream, what: &str) {
    let mut buffer = [0u8; 4096];
    let deadline = Instant::now() + WAIT;
    loop {
        assert!(
            Instant::now() < deadline,
            "the stream of a {what} key was still open after {WAIT:?}"
        );
        match stream.read(&mut buffer) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!("the stream of a {what} key was still open after {WAIT:?}")
            }
            Err(_) => return,
        }
    }
}

/// A new request on the key is refused, on either door.
fn refused_anew(runtime: &tokio::runtime::Runtime, node: &Node, key: &Key, what: &str) {
    let chat = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);
    assert!(
        matches!(chat.status, 401 | 403),
        "a new request on a {what} key is refused, answered {}: {}",
        chat.status,
        chat.text()
    );
    let session = runtime.block_on(open(node, key));
    assert!(
        matches!(session, Err(401 | 403)),
        "a new session on a {what} key is refused, answered {:?}",
        session.as_ref().err()
    );
}

/// The engine said it ended a connection for `key`, as revoked, for `reason`.
fn said(node: &Node, key: &Key, reason: &str) -> bool {
    node.log()
        .lines()
        .any(|line| line.contains("CR_REVOKED") && line.contains(&key.id) && line.contains(reason))
}

/// Each cut unit of `key` settled once: the session (101) and the stream (200).
fn billed_once(node: &Node, key: &Key) {
    let session = node.settled_where(key, |record| record["status"] == 101);
    assert_eq!(
        session["usage"]["classes"]["text_tokens_out"], "2",
        "the usage the session's plane stated before the cut is billed: {session}"
    );
    node.settled_where(key, |record| record["status"] == 200);
    let records = node.records_of(key);
    for status in [101, 200] {
        let units = records
            .iter()
            .filter(|record| record["status"] == status)
            .count();
        assert_eq!(
            units, 1,
            "the cut unit answered {status} settled as {units} units: {records:?}"
        );
    }
}

/// A key disabled while it has a live session and a live stream: both end at the disable's one
/// publication, as revoked; a session on another key goes on.
#[test]
fn a_disabled_key_ends_its_live_session_and_stream() {
    let runtime = runtime();
    let mut provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot("lifecycle-disabled", provider.port, chat);
    let key = mint(&node, "e2e-disabled", None);
    let kept = mint(&node, "e2e-kept", None);

    let (mut session, mut other) = runtime.block_on(async {
        (
            live_session(&node, &key).await,
            live_session(&node, &kept).await,
        )
    });
    let mut stream = live_stream(&node, &key);

    let answer = node.operator(
        "PATCH",
        &format!("/api/v1/admin/keys/{}", key.id),
        Some(&json!({ "enabled": false })),
    );
    assert_eq!(answer.status, 200, "the disable: {}", answer.text());

    runtime.block_on(session_ends(&mut session, "disabled"));
    stream_ends(&mut stream, "disabled");
    refused_anew(&runtime, &node, &key, "disabled");
    assert!(
        said(&node, &key, "disabled"),
        "the engine never said it ended a connection for the disabled key"
    );
    assert!(
        !node
            .log()
            .lines()
            .any(|line| line.contains("CR_REVOKED") && line.contains(&kept.id)),
        "the engine ended a connection for a key nobody changed"
    );
    billed_once(&node, &key);

    // The other key's session is still live: nothing of it has settled, and it closes in order.
    assert_eq!(
        node.records_of(&kept)
            .iter()
            .filter(|record| record["status"] == 101)
            .count(),
        0,
        "the other key's session settled while still open"
    );
    runtime.block_on(async {
        other.close(None).await.expect("the other session closes");
        // The provider's side of both sessions ends: the cut one's and the closed one's.
        for _ in 0..2 {
            tokio::time::timeout(WAIT, provider.gone.recv())
                .await
                .expect("the provider's side of each session ends")
                .expect("the provider is serving");
        }
    });
    node.settled_where(&kept, |record| record["status"] == 101);
}

/// A key rotated while it has a live session and a live stream: the token they were admitted on is
/// retired, so both end at the rotation's one publication, as revoked.
#[test]
fn a_rotated_key_ends_its_live_session_and_stream() {
    let runtime = runtime();
    let provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot("lifecycle-rotated", provider.port, chat);
    let key = mint(&node, "e2e-rotated", None);

    let mut session = runtime.block_on(live_session(&node, &key));
    let mut stream = live_stream(&node, &key);

    let answer = node.operator(
        "POST",
        &format!("/api/v1/admin/keys/{}/rotate", key.id),
        None,
    );
    assert_eq!(answer.status, 200, "the rotation: {}", answer.text());
    assert!(
        answer.json()["token"]
            .as_str()
            .is_some_and(|token| token != key.token),
        "the rotation hands out a new token: {}",
        answer.text()
    );

    runtime.block_on(session_ends(&mut session, "rotated"));
    stream_ends(&mut stream, "rotated");
    refused_anew(&runtime, &node, &key, "rotated");
    assert!(
        said(&node, &key, "rotated"),
        "the engine never said it ended a connection for the rotated key"
    );
    billed_once(&node, &key);
}

/// A key whose expiry passes while it has a live session and a live stream: both end at the
/// expiry, from the deadline their admission carried (no request, no publication wakes them).
#[test]
fn an_expiring_key_ends_its_live_session_and_stream_at_its_expiry() {
    let runtime = runtime();
    let provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot("lifecycle-expired", provider.port, chat);
    // The key's expiry, a few seconds ahead: time enough to open both before it passes.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock")
        .as_secs();
    let expires_at = now + 3;
    let key = mint(&node, "e2e-expiring", Some(expires_at));

    let mut session = runtime.block_on(live_session(&node, &key));
    let mut stream = live_stream(&node, &key);
    let opened = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock")
        .as_secs();
    assert!(
        opened < expires_at,
        "the session and the stream were opened before the key's expiry"
    );

    runtime.block_on(session_ends(&mut session, "expired"));
    stream_ends(&mut stream, "expired");
    let ended = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock")
        .as_secs();
    assert!(
        ended >= expires_at,
        "the connections ended at the key's expiry, not before it ({ended} < {expires_at})"
    );
    refused_anew(&runtime, &node, &key, "expired");
    assert!(
        said(&node, &key, "expired"),
        "the engine never said it ended a connection for the expired key"
    );
    billed_once(&node, &key);
}
