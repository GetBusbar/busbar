// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A live session goes on no longer than its key stands, through the real binary. A key that has
//! a long-lived Realtime session (`GET /v1/realtime`, upgraded to WebSocket) and a streamed chat
//! answer (`POST /v1/chat/completions`, `stream: true`, SSE) open is then revoked, disabled,
//! rotated, deleted, moved to another group, or reaches its expiry: the engine ends both itself,
//! as revoked (`CR_REVOKED`), within the one publication of the change (an expiry: at the expiry,
//! from the deadline its admission carried). A new request on the key is refused (a regrouped key
//! still stands, on its new group), and each cut unit settles once. A key that loses only a grant
//! of a kind its answer was not admitted on keeps that answer.
//!
//! A delegated token (`bbd_`) stands on its root key: the same answers opened on a delegate end
//! when the root is revoked, disabled, rotated, deleted or reaches its expiry, and at the token's
//! own expiry. A delegate is refused at `/auth/token` and on every admin route.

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

use std::io::{ErrorKind, Read, Write};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use busbar_contract::json::{json, JsonValueTrait as _, Value};
use busbar_kernel::governance::delegate_token::{DelegateKeyset, DelegateMint, DelegateScopes};
use e2e_support::{
    bearer, post_json, realtime, realtime_section, send, Deployment, Key, Node, CHAT, WAIT,
    WS_TRANSPORT_IMAGE,
};
use futures::{SinkExt, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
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
}

impl RtProvider {
    async fn start() -> RtProvider {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the provider");
        let port = listener.local_addr().expect("its address").port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(rt_serve(stream));
            }
        });
        RtProvider { port }
    }
}

async fn rt_serve(mut stream: TcpStream) {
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
    // The session's model is the streaming plane's own member (`realtime_section`): a plane's
    // sessions walk only the models its own section names, so `test-model` is declared there, on
    // the provider `rt`, and not among the llm plane's pool models.
    realtime(Deployment::new(tag), &format!("ws://127.0.0.1:{rt}"))
        // A credential is never presented over plaintext: the loopback chat provider takes none.
        .keyless_provider("mock", "openai", &format!("http://127.0.0.1:{chat}"))
        .staged_image("transport", WS_TRANSPORT_IMAGE)
        // The llm plane dials its plaintext loopback provider only under its own audited
        // acceptance.
        // A second pool, `spare`, over the same model: a key granted both can be narrowed to it.
        .section(
            "pools:\n  models:\n    chat-model:\n      provider: mock\n  e2e:\n    members:\n      \
             - { model: chat-model }\n  spare:\n    members:\n      - { model: chat-model }\n  \
             insecure_transport: { accept: plaintext, reason: \"loopback test upstream\" }\n",
        )
        // The fake Realtime provider is plaintext `ws://` on loopback: only the streaming plane's
        // own audited acceptance admits that dial (configuration.md, "The plaintext rule").
        .section(&realtime_section(
            "  insecure_transport: { accept: plaintext, reason: \"loopback test provider\" }\n",
        ))
        // Two groups a key can be moved between while its answer is live.
        .section(&format!(
            "groups:\n  {FIRST_GROUP}:\n    limits:\n      - {{ requests: 1000, per: day }}\n  \
             {SECOND_GROUP}:\n    limits:\n      - {{ requests: 1000, per: day }}\n"
        ))
        .boot()
}

/// The group a key to be regrouped is minted in, and the group it is moved to.
const FIRST_GROUP: &str = "first";
const SECOND_GROUP: &str = "second";

/// A key granted the pool `e2e` and the session's model (deny by default), expiring at
/// `expires_at` (Unix seconds) when one is given, bound to `group` when one is given.
fn mint(node: &Node, name: &str, expires_at: Option<u64>, group: Option<&str>) -> Key {
    let mut spec = json!({
        "name": name,
        "allowed_pools": ["e2e"],
        "allowed_streams": ["test-model"],
    });
    if let Some(at) = expires_at {
        spec["expires_at"] = json!(at);
    }
    if let Some(group) = group {
        spec["group"] = json!(group);
    }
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

/// What the operator does to the key, or what time does to it.
#[derive(Clone, Copy)]
enum Change {
    Revoke,
    Disable,
    Rotate,
    Delete,
    Regroup,
    Expire,
}

impl Change {
    /// The reason the engine names for the cut.
    fn reason(self) -> &'static str {
        match self {
            Change::Revoke => "revoked",
            Change::Disable => "disabled",
            Change::Rotate => "rotated",
            Change::Delete => "deleted",
            Change::Regroup => "regrouped",
            Change::Expire => "expired",
        }
    }
}

/// The long-lived answer the key holds open.
#[derive(Clone, Copy)]
enum Door {
    /// A Realtime session upgraded to WebSocket.
    Session,
    /// A streamed (SSE) chat answer.
    Stream,
}

impl Door {
    /// The status the cut unit's record states.
    fn status(self) -> u16 {
        match self {
            Door::Session => 101,
            Door::Stream => 200,
        }
    }
}

/// One live answer on either door.
#[allow(clippy::large_enum_variant)] // two-variant test fixture held briefly; boxing would only add noise
enum Live {
    Session(Session),
    Stream(std::net::TcpStream),
}

fn wall_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock")
        .as_secs()
}

fn open_live(runtime: &tokio::runtime::Runtime, node: &Node, key: &Key, door: Door) -> Live {
    match door {
        Door::Session => Live::Session(runtime.block_on(live_session(node, key))),
        Door::Stream => Live::Stream(live_stream(node, key)),
    }
}

fn ends(runtime: &tokio::runtime::Runtime, live: &mut Live, what: &str) {
    match live {
        Live::Session(session) => runtime.block_on(session_ends(session, what)),
        Live::Stream(stream) => stream_ends(stream, what),
    }
}

/// A new request on the key, on the same door, is refused.
fn refused_anew(runtime: &tokio::runtime::Runtime, node: &Node, key: &Key, door: Door, what: &str) {
    match door {
        Door::Stream => {
            let chat = post_json(node.data, "/v1/chat/completions", &key.token, CHAT);
            assert!(
                matches!(chat.status, 401 | 403),
                "a new request on a {what} key is refused, answered {}: {}",
                chat.status,
                chat.text()
            );
        }
        Door::Session => {
            let session = runtime.block_on(open(node, key));
            assert!(
                matches!(session, Err(401 | 403)),
                "a new session on a {what} key is refused, answered {:?}",
                session.as_ref().err()
            );
        }
    }
}

/// The engine said it ended a connection for `key`, as revoked, for `reason`.
fn said(node: &Node, key: &Key, reason: &str) -> bool {
    node.log()
        .lines()
        .any(|line| line.contains("CR_REVOKED") && line.contains(&key.id) && line.contains(reason))
}

/// The key's one cut unit on `door` settled once.
fn billed_once(node: &Node, key: &Key, door: Door) {
    let status = door.status();
    let record = node.settled_where(key, |record| record["status"] == status);
    if let Door::Session = door {
        assert_eq!(
            record["usage"]["classes"]["text_tokens_out"], "2",
            "the usage the session's plane stated before the cut is billed: {record}"
        );
    }
    let records = node.records_of(key);
    let units = records
        .iter()
        .filter(|record| record["status"] == status)
        .count();
    assert_eq!(
        units, 1,
        "the cut unit answered {status} settled as {units} units: {records:?}"
    );
}

/// A key with a live answer on `door` is changed by `change`: the answer ends, as revoked, at the
/// change's one publication (an expiry: at the expiry, from the deadline its admission carried),
/// a new request is refused, the cut unit settles once, and the same answer on a key nobody
/// changed goes on.
fn ends_with_its_key(tag: &str, change: Change, door: Door) {
    let runtime = runtime();
    let provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot(tag, provider.port, chat);
    // An expiring key's expiry, a few seconds ahead: time enough to open its answer before it.
    let expires_at = matches!(change, Change::Expire).then(|| wall_secs() + 3);
    let group = matches!(change, Change::Regroup).then_some(FIRST_GROUP);
    let key = mint(&node, "e2e-changed", expires_at, group);
    let kept = mint(&node, "e2e-kept", None, group);

    let mut live = open_live(&runtime, &node, &key, door);
    let mut other = open_live(&runtime, &node, &kept, door);

    match change {
        Change::Revoke => {
            let answer = node.operator(
                "POST",
                &format!("/api/v1/admin/keys/{}/revoke", key.id),
                None,
            );
            assert_eq!(answer.status, 200, "the revoke: {}", answer.text());
        }
        Change::Delete => {
            let answer = node.operator("DELETE", &format!("/api/v1/admin/keys/{}", key.id), None);
            assert!(
                (200..300).contains(&answer.status),
                "the delete: {} {}",
                answer.status,
                answer.text()
            );
        }
        Change::Regroup => {
            let answer = node.operator(
                "PATCH",
                &format!("/api/v1/admin/keys/{}", key.id),
                Some(&json!({ "group": SECOND_GROUP })),
            );
            assert_eq!(answer.status, 200, "the regroup: {}", answer.text());
        }
        Change::Disable => {
            let answer = node.operator(
                "PATCH",
                &format!("/api/v1/admin/keys/{}", key.id),
                Some(&json!({ "enabled": false })),
            );
            assert_eq!(answer.status, 200, "the disable: {}", answer.text());
        }
        Change::Rotate => {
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
        }
        Change::Expire => {
            let expires_at = expires_at.expect("an expiring key states its expiry");
            assert!(
                wall_secs() < expires_at,
                "both answers were opened before the key's expiry"
            );
        }
    }

    let what = change.reason();
    ends(&runtime, &mut live, what);
    if let Some(expires_at) = expires_at {
        let ended = wall_secs();
        assert!(
            ended >= expires_at,
            "the answer ended at the key's expiry, not before it ({ended} < {expires_at})"
        );
    }
    // A regrouped key still stands: a new request is admitted on its new group's chain. Every
    // other change leaves no standing a new request is admitted on.
    if !matches!(change, Change::Regroup) {
        refused_anew(&runtime, &node, &key, door, what);
    }
    assert!(
        said(&node, &key, what),
        "the engine never said it ended a connection for the {what} key"
    );
    assert!(
        !node
            .log()
            .lines()
            .any(|line| line.contains("CR_REVOKED") && line.contains(&kept.id)),
        "the engine ended a connection for a key nobody changed"
    );
    billed_once(&node, &key, door);

    // The other key's answer is still live: nothing of it has settled.
    let status = door.status();
    assert_eq!(
        node.records_of(&kept)
            .iter()
            .filter(|record| record["status"] == status)
            .count(),
        0,
        "the other key's answer settled while still open"
    );
    if let Live::Session(session) = &mut other {
        runtime.block_on(async {
            session.close(None).await.expect("the other session closes");
        });
        node.settled_where(&kept, |record| record["status"] == status);
    }
}

/// The 32-byte `auth.signing_key` secret the node booted with: the file `--generate-signing-key`
/// wrote beside its `config.yaml`, 64 hex characters.
fn signing_secret(node: &Node) -> [u8; 32] {
    let path = node.config_path().with_file_name("signing.key");
    let text = std::fs::read_to_string(&path).expect("read the node's signing key");
    hex::decode(text.trim())
        .expect("the signing key is hex")
        .try_into()
        .unwrap_or_else(|bytes: Vec<u8>| panic!("the signing key is {} bytes, not 32", bytes.len()))
}

/// The claims a core-signed `bbk_` key carries, read from its payload: its subject and the
/// generation it was minted against are what a delegate of it names.
fn key_claims(key: &Key) -> Value {
    let payload = key
        .token
        .strip_prefix("bbk_")
        .and_then(|token| token.split_once('.'))
        .map(|(payload, _)| payload)
        .unwrap_or_else(|| panic!("the key {} is a core-signed bbk_ token", key.id));
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("the key's payload is base64url");
    busbar_contract::json::parse_value(&bytes).expect("the key's payload is JSON")
}

/// A delegate of `root`, expiring at `exp` (Unix seconds), signed by the node's own delegate key
/// and scoped to the pool `e2e` and the session's model: the same reach `mint` grants. The
/// session's model is named under the kind the socket door walks, the streams plane's root term
/// `streams` (what `allowed_streams` grants), not the plane's name. It is presented as the root's
/// key id (spend, records and every cut are the root's) with the `bbd_` token.
fn delegate_of(node: &Node, root: &Key, exp: u64) -> Key {
    let keyset = DelegateKeyset::new(&signing_secret(node), &[]).expect("the delegate keyset");
    let claims = key_claims(root);
    let sub = claims["sub"].as_str().expect("the key names its subject");
    let sc: DelegateScopes = [("pool", "e2e"), ("streams", "test-model")]
        .into_iter()
        .map(|(kind, scope)| (kind.to_owned(), vec![scope.to_owned()]))
        .collect();
    let minted = keyset
        .mint(&DelegateMint {
            sub,
            g: claims["g"].as_str(),
            ch: &[],
            sc: &sc,
            a: None,
            iat: wall_secs(),
            exp,
            c: None,
            via: None,
        })
        .expect("mint the delegate");
    assert!(
        minted.token.starts_with("bbd_"),
        "a delegate is a bbd_ token"
    );
    Key {
        id: root.id.clone(),
        token: minted.token.into_string(),
    }
}

/// The operator's change to `root`: revoke, disable, rotate or delete. An expiry needs none.
fn change_root(node: &Node, root: &Key, change: Change) {
    let (method, path, body) = match change {
        Change::Revoke => (
            "POST",
            format!("/api/v1/admin/keys/{}/revoke", root.id),
            None,
        ),
        Change::Disable => (
            "PATCH",
            format!("/api/v1/admin/keys/{}", root.id),
            Some(json!({ "enabled": false })),
        ),
        Change::Rotate => (
            "POST",
            format!("/api/v1/admin/keys/{}/rotate", root.id),
            None,
        ),
        Change::Delete => ("DELETE", format!("/api/v1/admin/keys/{}", root.id), None),
        Change::Expire => return,
        Change::Regroup => {
            panic!("a delegate's regroup is its root's: not a lapse of its standing")
        }
    };
    let answer = node.operator(method, &path, body.as_ref());
    assert!(
        (200..300).contains(&answer.status),
        "the {}: {} {}",
        change.reason(),
        answer.status,
        answer.text()
    );
}

/// What ends a delegate's standing: a change to its root key, or the token's own expiry.
#[derive(Clone, Copy)]
enum Lapse {
    Root(Change),
    Token,
}

/// A delegate with a live answer on `door` loses its standing by `lapse`: the answer ends, as
/// revoked, with the root's id and the lapse's reason (an expiry: at the root's or the token's
/// expiry, whichever is first), a new request on the delegate is refused, the cut unit settles
/// once on the root, and the same answer on a delegate of a root nobody changed goes on.
fn delegate_ends_with_its_root(tag: &str, lapse: Lapse, door: Door) {
    let runtime = runtime();
    let provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot(tag, provider.port, chat);
    // An expiry a few seconds ahead: time enough to open the answer before it. Whatever does not
    // expire in the test lives ten minutes.
    let now = wall_secs();
    let soon = now + 3;
    let later = now + 600;
    let root_expires = matches!(lapse, Lapse::Root(Change::Expire)).then_some(soon);
    let token_expires = if matches!(lapse, Lapse::Token) {
        soon
    } else {
        later
    };
    let root = mint(&node, "e2e-root", root_expires, None);
    if let Some(at) = root_expires {
        // Mint expiry belongs to the bbk_ credential. A delegate stands on the root ROW:
        // publish that row's earlier expiry before either live answer is admitted.
        let answer = node.operator(
            "PATCH",
            &format!("/api/v1/admin/keys/{}", root.id),
            Some(&json!({ "expires_at": at })),
        );
        assert_eq!(answer.status, 200, "publish root expiry: {}", answer.text());
        let row = node.operator("GET", &format!("/api/v1/admin/keys/{}", root.id), None);
        assert_eq!(row.json()["expires_at"], json!(at));
    }
    let kept_root = mint(&node, "e2e-kept-root", None, None);
    let delegate = delegate_of(&node, &root, token_expires);
    let kept = delegate_of(&node, &kept_root, later);

    let mut live = open_live(&runtime, &node, &delegate, door);
    let mut other = open_live(&runtime, &node, &kept, door);

    let (what, ends_at) = match lapse {
        Lapse::Root(change) => {
            change_root(&node, &root, change);
            (change.reason(), root_expires)
        }
        Lapse::Token => ("expired", Some(token_expires)),
    };
    if let Some(at) = ends_at {
        assert!(
            wall_secs() < at,
            "both answers were opened before the delegate's standing ends"
        );
    }

    ends(&runtime, &mut live, what);
    if let Some(at) = ends_at {
        let ended = wall_secs();
        assert!(
            ended >= at,
            "the delegate's answer ended at its standing's expiry, not before it ({ended} < {at})"
        );
    }
    refused_anew(&runtime, &node, &delegate, door, what);
    assert!(
        said(&node, &delegate, what),
        "the engine never said it ended the delegate's connection, on its root, as {what}"
    );
    assert!(
        !node
            .log()
            .lines()
            .any(|line| line.contains("CR_REVOKED") && line.contains(&kept.id)),
        "the engine ended a connection for a delegate whose root nobody changed"
    );
    billed_once(&node, &delegate, door);

    // The other delegate's answer is still live: nothing of it has settled.
    let status = door.status();
    assert_eq!(
        node.records_of(&kept)
            .iter()
            .filter(|record| record["status"] == status)
            .count(),
        0,
        "the other delegate's answer settled while still open"
    );
    if let Live::Session(session) = &mut other {
        runtime.block_on(async {
            session.close(None).await.expect("the other session closes");
        });
        node.settled_where(&kept, |record| record["status"] == status);
    }
}

/// Every admin route the inbound table lists (`V` rows of the admin listener), as `METHOD path`
/// and whether the request carries an empty JSON body.
fn admin_routes() -> Vec<(String, String, bool)> {
    include_str!("inbound_table/routes.tsv")
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|cells| cells.get(2) == Some(&"admin"))
        .map(|cells| {
            let (method, path) = cells[3]
                .split_once(' ')
                .unwrap_or_else(|| panic!("an admin row names `METHOD path`: {cells:?}"));
            (method.to_owned(), path.to_owned(), cells[4] == "json-empty")
        })
        .collect()
}

/// One request on the admin listener with `authorization` (none when `None`).
fn admin_request(
    node: &Node,
    method: &str,
    path: &str,
    json_body: bool,
    token: Option<&str>,
) -> u16 {
    let authorization = token.map(bearer);
    let mut headers = Vec::new();
    if let Some(value) = authorization.as_deref() {
        headers.push(("Authorization", value));
    }
    if json_body {
        headers.push(("Content-Type", "application/json"));
    }
    let body: &[u8] = if json_body { b"{}" } else { b"" };
    send(node.admin, method, path, &headers, body).status
}
/// so it goes on, and the engine ends no connection for the key.
fn goes_on_when_narrowed_elsewhere(tag: &str, door: Door, narrowing: &Value) {
    let runtime = runtime();
    let provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot(tag, provider.port, chat);
    let key = mint(&node, "e2e-narrowed", None, None);
    let mut live = open_live(&runtime, &node, &key, door);

    let answer = node.operator(
        "PATCH",
        &format!("/api/v1/admin/keys/{}", key.id),
        Some(narrowing),
    );
    assert_eq!(answer.status, 200, "the narrowing: {}", answer.text());

    // The publication cuts before the PATCH is answered; the cut's close follows at once. A
    // grace well past that close must pass with the answer still open.
    match &mut live {
        Live::Session(session) => runtime.block_on(async {
            match tokio::time::timeout(NARROWED_GRACE, session.next()).await {
                Err(_) => {}
                Ok(Some(Ok(message))) if !message.is_close() => {}
                Ok(other) => panic!("the session of a key narrowed elsewhere ended: {other:?}"),
            }
        }),
        Live::Stream(stream) => {
            stream
                .set_read_timeout(Some(NARROWED_GRACE))
                .expect("a read timeout");
            let mut buffer = [0u8; 4096];
            match stream.read(&mut buffer) {
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Ok(read) if read > 0 => {}
                other => panic!("the stream of a key narrowed elsewhere ended: {other:?}"),
            }
        }
    }
    assert!(
        !node
            .log()
            .lines()
            .any(|line| line.contains("CR_REVOKED") && line.contains(&key.id)),
        "the engine ended a connection for a key that still holds the answer's scope"
    );
    let status = door.status();
    assert_eq!(
        node.records_of(&key)
            .iter()
            .filter(|record| record["status"] == status)
            .count(),
        0,
        "the answer of a key narrowed elsewhere settled while still open"
    );
}

/// How long a live answer must stay open after a narrowing that leaves its scope.
const NARROWED_GRACE: Duration = Duration::from_secs(2);

/// A key granted `pools` and the session's model, with a live answer on `door`, is narrowed by
/// `narrowing` so it no longer holds the scope the answer was admitted on: the answer ends, as
/// revoked for a narrowed key, at the narrowing's one publication; a new request on the same door
/// is refused; the cut unit settles once; and the same answer on a key nobody narrowed goes on.
fn ends_when_narrowed(tag: &str, door: Door, pools: &[&str], narrowing: &Value) {
    let runtime = runtime();
    let provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot(tag, provider.port, chat);
    let grant = |name: &str| {
        node.mint(&json!({
            "name": name,
            "allowed_pools": pools,
            "allowed_streams": ["test-model"],
        }))
    };
    let key = grant("e2e-cut");
    let kept = grant("e2e-spared");

    let mut live = open_live(&runtime, &node, &key, door);
    let mut other = open_live(&runtime, &node, &kept, door);

    let answer = node.operator(
        "PATCH",
        &format!("/api/v1/admin/keys/{}", key.id),
        Some(narrowing),
    );
    assert_eq!(answer.status, 200, "the narrowing: {}", answer.text());

    let what = "narrowed";
    ends(&runtime, &mut live, what);
    refused_anew(&runtime, &node, &key, door, what);
    assert!(
        said(&node, &key, what),
        "the engine never said it ended a connection for the {what} key"
    );
    assert!(
        !node
            .log()
            .lines()
            .any(|line| line.contains("CR_REVOKED") && line.contains(&kept.id)),
        "the engine ended a connection for a key nobody narrowed"
    );
    billed_once(&node, &key, door);

    // The other key's answer is still live: nothing of it has settled.
    let status = door.status();
    assert_eq!(
        node.records_of(&kept)
            .iter()
            .filter(|record| record["status"] == status)
            .count(),
        0,
        "the other key's answer settled while still open"
    );
    if let Live::Session(session) = &mut other {
        runtime.block_on(async {
            session.close(None).await.expect("the other session closes");
        });
        node.settled_where(&kept, |record| record["status"] == status);
    }
}

#[test]
fn a_stream_ends_when_its_key_loses_its_pool() {
    ends_when_narrowed(
        "lifecycle-narrowed-pool-stream",
        Door::Stream,
        &["e2e"],
        &json!({ "allowed_pools": [] }),
    );
}

#[test]
fn a_session_ends_when_its_key_loses_its_stream() {
    ends_when_narrowed(
        "lifecycle-narrowed-stream-session",
        Door::Session,
        &["e2e"],
        &json!({ "allowed_streams": [] }),
    );
}

#[test]
fn a_stream_ends_when_its_key_is_narrowed_to_its_other_pool() {
    ends_when_narrowed(
        "lifecycle-narrowed-other-pool-stream",
        Door::Stream,
        &["e2e", "spare"],
        &json!({ "allowed_pools": ["spare"] }),
    );
}

#[test]
fn a_revoked_key_ends_its_live_stream() {
    ends_with_its_key("lifecycle-revoked-stream", Change::Revoke, Door::Stream);
}

#[test]
fn a_deleted_key_ends_its_live_stream() {
    ends_with_its_key("lifecycle-deleted-stream", Change::Delete, Door::Stream);
}

#[test]
fn a_deleted_key_ends_its_live_session() {
    ends_with_its_key("lifecycle-deleted-session", Change::Delete, Door::Session);
}

#[test]
fn a_regrouped_key_ends_its_live_stream() {
    ends_with_its_key("lifecycle-regrouped-stream", Change::Regroup, Door::Stream);
}

#[test]
fn a_regrouped_key_ends_its_live_session() {
    ends_with_its_key(
        "lifecycle-regrouped-session",
        Change::Regroup,
        Door::Session,
    );
}

#[test]
fn a_stream_goes_on_when_its_key_loses_only_another_kind() {
    goes_on_when_narrowed_elsewhere(
        "lifecycle-narrowed-stream",
        Door::Stream,
        &json!({ "allowed_streams": [] }),
    );
}

#[test]
fn a_session_goes_on_when_its_key_loses_only_another_kind() {
    goes_on_when_narrowed_elsewhere(
        "lifecycle-narrowed-session",
        Door::Session,
        &json!({ "allowed_pools": [] }),
    );
}

#[test]
fn a_disabled_key_ends_its_live_stream() {
    ends_with_its_key("lifecycle-disabled-stream", Change::Disable, Door::Stream);
}

#[test]
fn a_rotated_key_ends_its_live_stream() {
    ends_with_its_key("lifecycle-rotated-stream", Change::Rotate, Door::Stream);
}

#[test]
fn an_expiring_key_ends_its_live_stream_at_its_expiry() {
    ends_with_its_key("lifecycle-expired-stream", Change::Expire, Door::Stream);
}

#[test]
fn a_disabled_key_ends_its_live_session() {
    ends_with_its_key("lifecycle-disabled-session", Change::Disable, Door::Session);
}

#[test]
fn a_rotated_key_ends_its_live_session() {
    ends_with_its_key("lifecycle-rotated-session", Change::Rotate, Door::Session);
}

#[test]
fn an_expiring_key_ends_its_live_session_at_its_expiry() {
    ends_with_its_key("lifecycle-expired-session", Change::Expire, Door::Session);
}

#[test]
fn a_revoked_root_ends_its_delegates_live_stream() {
    delegate_ends_with_its_root(
        "delegate-revoked-stream",
        Lapse::Root(Change::Revoke),
        Door::Stream,
    );
}

#[test]
fn a_revoked_root_ends_its_delegates_live_session() {
    delegate_ends_with_its_root(
        "delegate-revoked-session",
        Lapse::Root(Change::Revoke),
        Door::Session,
    );
}

#[test]
fn a_disabled_root_ends_its_delegates_live_stream() {
    delegate_ends_with_its_root(
        "delegate-disabled-stream",
        Lapse::Root(Change::Disable),
        Door::Stream,
    );
}

#[test]
fn a_disabled_root_ends_its_delegates_live_session() {
    delegate_ends_with_its_root(
        "delegate-disabled-session",
        Lapse::Root(Change::Disable),
        Door::Session,
    );
}

#[test]
fn a_deleted_root_ends_its_delegates_live_stream() {
    delegate_ends_with_its_root(
        "delegate-deleted-stream",
        Lapse::Root(Change::Delete),
        Door::Stream,
    );
}

#[test]
fn a_deleted_root_ends_its_delegates_live_session() {
    delegate_ends_with_its_root(
        "delegate-deleted-session",
        Lapse::Root(Change::Delete),
        Door::Session,
    );
}

#[test]
fn a_rotated_root_ends_its_delegates_live_stream() {
    delegate_ends_with_its_root(
        "delegate-rotated-stream",
        Lapse::Root(Change::Rotate),
        Door::Stream,
    );
}

#[test]
fn a_rotated_root_ends_its_delegates_live_session() {
    delegate_ends_with_its_root(
        "delegate-rotated-session",
        Lapse::Root(Change::Rotate),
        Door::Session,
    );
}

#[test]
fn an_expiring_root_ends_its_delegates_live_stream_at_its_expiry() {
    delegate_ends_with_its_root(
        "delegate-root-expired-stream",
        Lapse::Root(Change::Expire),
        Door::Stream,
    );
}

#[test]
fn an_expiring_root_ends_its_delegates_live_session_at_its_expiry() {
    delegate_ends_with_its_root(
        "delegate-root-expired-session",
        Lapse::Root(Change::Expire),
        Door::Session,
    );
}

#[test]
fn a_delegates_live_stream_ends_at_the_tokens_expiry() {
    delegate_ends_with_its_root("delegate-token-expired-stream", Lapse::Token, Door::Stream);
}

#[test]
fn a_delegates_live_session_ends_at_the_tokens_expiry() {
    delegate_ends_with_its_root(
        "delegate-token-expired-session",
        Lapse::Token,
        Door::Session,
    );
}

/// `/auth/token` exchanges an IdP identity, never a Busbar credential: a delegate is refused as a
/// static key, with the same answer its root's own `bbk_` key gets, and nothing is minted.
#[test]
fn a_delegate_is_refused_at_the_token_exchange() {
    let runtime = runtime();
    let provider = runtime.block_on(RtProvider::start());
    let (chat, _hold) = held_stream_provider();
    let node = boot("delegate-exchange", provider.port, chat);
    let root = mint(&node, "e2e-root", None, None);
    let delegate = delegate_of(&node, &root, wall_secs() + 600);
    // The delegate stands: its streamed answer opens with a 200 on the data plane, so the refusal
    // below is the exchange's and not a bad token's.
    let _live = live_stream(&node, &delegate);
    let exchange = |token: &str| {
        let authorization = bearer(token);
        send(
            node.data,
            "POST",
            "/auth/token",
            &[
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            b"",
        )
    };
    let by_root = exchange(&root.token);
    let by_delegate = exchange(&delegate.token);
    assert_eq!(
        by_delegate.status,
        400,
        "a delegate presented at /auth/token is refused as a static key: {}",
        by_delegate.text()
    );
    assert!(
        by_delegate.text().contains("not a busbar key"),
        "the refusal names the static key: {}",
        by_delegate.text()
    );
    assert_eq!(
        (by_delegate.status, by_delegate.text()),
        (by_root.status, by_root.text()),
        "a delegate is refused at /auth/token exactly as its root's own key"
    );
    assert!(
        !by_delegate.text().contains("api_key"),
        "no credential is issued for a delegate: {}",
        by_delegate.text()
    );
}

/// A delegate of a full-scope admin key carries no admin authority: on every admin route it
/// earns exactly what a request with no credential earns, while its root is served.
#[test]
fn a_delegate_of_an_admin_key_is_refused_on_every_admin_route() {
    let node = Deployment::new("delegate-admin")
        .admin_auth("[admin-tokens, keys]")
        .boot();
    let root = node.mint(&json!({ "name": "admin-root", "admin": { "scope": "full" } }));
    let delegate = delegate_of(&node, &root, wall_secs() + 600);
    let whoami =
        |token: Option<&str>| admin_request(&node, "GET", "/api/v1/admin/whoami", false, token);
    assert_eq!(
        whoami(Some(root.token.as_str())),
        200,
        "the admin root itself is served on the admin listener"
    );
    let refused = whoami(Some(delegate.token.as_str()));
    assert!(
        matches!(refused, 401 | 403),
        "its delegate is refused on the admin listener, answered {refused}"
    );
    let routes = admin_routes();
    assert!(
        routes
            .iter()
            .any(|(_, path, _)| path == "/api/v1/admin/keys"),
        "the inbound table lists the admin routes: {routes:?}"
    );
    for (method, path, json_body) in &routes {
        let anyone = admin_request(&node, method, path, *json_body, None);
        let delegated = admin_request(
            &node,
            method,
            path,
            *json_body,
            Some(delegate.token.as_str()),
        );
        assert_eq!(
            delegated, anyone,
            "{method} {path}: a delegate of an admin key is answered as no credential is"
        );
    }
    let listed = admin_request(
        &node,
        "GET",
        "/api/v1/admin/keys",
        false,
        Some(delegate.token.as_str()),
    );
    assert!(
        matches!(listed, 401 | 403),
        "a delegate of an admin key cannot list the keys, answered {listed}"
    );
}
