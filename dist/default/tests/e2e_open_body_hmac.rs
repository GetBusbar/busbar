// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shipped binary carries a caller's WebSocket messages on a signed, open HTTP/2 request.
//! The TLS peer withholds its head until it verifies the opening and queued messages.
//! It checks both signing styles through the terminator or a remote reset in root-tests.

mod common;
mod e2e_support;
#[path = "fixtures/open_body_tls.rs"]
mod open_body_tls;
#[path = "e2e_support/sigv4_eventstream.rs"]
mod sigv4_eventstream;

use std::net::SocketAddr;
use std::time::Duration;

use busbar_contract::{crypto::hmac_sha256_parts, json};
use bytes::{Bytes, BytesMut};
use e2e_support::{bearer, ws_open, Deployment, Node, WsSession, WAIT, WS_TRANSPORT_IMAGE};
use futures::SinkExt;
use h2::server::SendResponse;
use open_body_tls::{pki, server_config, Pki};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at, Instant};
use tokio_tungstenite::tungstenite::Message;

const HEAD_BUDGET: Duration = Duration::from_secs(2);
const PLANE_IMAGE: &str = "BUSBAR_TEST_OPEN_BODY_PLANE_CDYLIB";
const AUTH_IMAGE: &str = "BUSBAR_TEST_REF_AUTH_CDYLIB";
type Request = (http::Request<h2::RecvStream>, SendResponse<Bytes>);

#[derive(Clone, Copy)]
enum Style {
    Hmac(&'static str),
    SigV4,
}

enum Chain {
    Hmac { key: &'static str, prior: [u8; 32] },
    SigV4(sigv4_eventstream::Stream<'static>),
}

/// Keep polling the connection while the test controls the response on its request stream.
struct Member {
    addr: SocketAddr,
    requests: mpsc::UnboundedReceiver<Request>,
    name: &'static str,
    style: Style,
}

impl Member {
    async fn listen(tls: &Pki, name: &'static str, style: Style) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let addr = listener.local_addr().expect("address");
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(tls, &[b"h2"]));
        let (tx, requests) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let tls = acceptor.accept(tcp).await.expect("TLS handshake");
                    let mut conn = h2::server::handshake(tls).await.expect("HTTP/2 handshake");
                    while let Some(Ok(request)) = conn.accept().await {
                        if tx.send(request).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            requests,
            name,
            style,
        }
    }

    async fn opening(&mut self) -> Wire {
        let (request, respond) = timeout(WAIT, self.requests.recv())
            .await
            .expect("member received no request")
            .expect("listener closed");
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/stream");
        assert!(!request.headers().contains_key(http::header::CONTENT_LENGTH));
        let (head, body) = request.into_parts();
        let chain = match self.style {
            Style::Hmac(key) => {
                let prior = hmac_sha256_parts(key.as_bytes(), &[b"seed"]).expect("seed MAC");
                assert_eq!(
                    head.headers["x-ref-chain"].as_bytes(),
                    hex::encode(prior).as_bytes()
                );
                Chain::Hmac { key, prior }
            }
            Style::SigV4 => Chain::SigV4(
                sigv4_eventstream::Stream::from_head(&head, sigv4_eventstream::SIGNING)
                    .expect("verify the streaming request signature"),
            ),
        };
        let mut wire = Wire {
            body: RequestBody {
                stream: body,
                buffered: BytesMut::new(),
            },
            respond,
            chain,
        };
        for payload in [b"opening".as_slice(), b"queued-one", b"queued-two"] {
            wire.frame(payload, false).await;
        }
        assert!(
            wire.body.buffered.is_empty(),
            "unexpected bytes after the queued messages"
        );
        assert!(
            !wire.body.stream.is_end_stream(),
            "opening closed the request"
        );
        wire
    }
}

struct RequestBody {
    stream: h2::RecvStream,
    buffered: BytesMut,
}

impl RequestBody {
    async fn bytes(&mut self, len: usize) -> Bytes {
        let deadline = Instant::now() + WAIT;
        while self.buffered.len() < len {
            let data = timeout_at(deadline, self.stream.data())
                .await
                .expect("stalled request body")
                .expect("END_STREAM before a complete signed record")
                .expect("reset before a complete signed record");
            self.stream
                .flow_control()
                .release_capacity(data.len())
                .unwrap();
            self.buffered.extend_from_slice(&data);
        }
        self.buffered.split_to(len).freeze()
    }
}

struct Wire {
    body: RequestBody,
    respond: SendResponse<Bytes>,
    chain: Chain,
}

impl Wire {
    async fn frame(&mut self, payload: &[u8], last: bool) {
        match &mut self.chain {
            Chain::Hmac { key, prior } => {
                let tag = hmac_sha256_parts(
                    key.as_bytes(),
                    &[prior.as_slice(), payload, &[u8::from(last)]],
                )
                .expect("frame MAC");
                let record = self.body.bytes(tag.len() + payload.len()).await;
                assert_eq!(&record[..tag.len()], &tag, "wrong HMAC chain tag");
                assert_eq!(&record[tag.len()..], payload);
                *prior = tag;
            }
            Chain::SigV4(chain) => {
                assert_eq!(
                    last,
                    payload.is_empty(),
                    "only a terminator has an empty payload"
                );
                let prelude = self.body.bytes(4).await;
                let len = u32::from_be_bytes(prelude[..].try_into().unwrap()) as usize;
                assert!(
                    (16..=payload.len() + busbar_ports::codec::auth::FRAME_OVERHEAD_MAX)
                        .contains(&len),
                    "invalid event-stream message length {len}"
                );
                let mut message = prelude.to_vec();
                message.extend_from_slice(&self.body.bytes(len - prelude.len()).await);
                let rest = chain
                    .verify_one(&message, payload)
                    .expect("verify the received event");
                assert!(rest.is_empty(), "bytes after the signed event");
            }
        }
    }

    fn answer(&mut self, status: u16, end: bool) -> h2::SendStream<Bytes> {
        let head = http::Response::builder()
            .status(status)
            .body(())
            .expect("response");
        self.respond.send_response(head, end).expect("send head")
    }

    /// Read through the terminal event, rejecting any bytes beyond the verified records.
    async fn end(&mut self) -> Result<(), h2::Error> {
        let deadline = Instant::now() + WAIT;
        assert!(
            self.body.buffered.is_empty(),
            "extra bytes in the last DATA frame"
        );
        while let Some(data) = timeout_at(deadline, self.body.stream.data())
            .await
            .expect("stalled at end of request")
        {
            assert!(
                data?.is_empty(),
                "extra DATA after the last verified record"
            );
        }
        assert!(self.body.stream.is_end_stream());
        Ok(())
    }

    async fn expect_cancel(&mut self) {
        let reset = self.end().await.expect_err("cut request sent END_STREAM");
        assert!(reset.is_remote() && reset.is_reset(), "{reset:?}");
        assert_eq!(reset.reason(), Some(h2::Reason::CANCEL), "{reset:?}");
    }
}

fn node(tag: &str, tls: &Pki, members: &[&Member], head_budget: Option<Duration>) -> Node {
    // A cut-down assembly must fail these tests just like a missing fixture.
    for (section, linked) in [
        ("pools", cfg!(linked_section_pools)),
        ("tools", cfg!(linked_section_tools)),
        ("agents", cfg!(linked_section_agents)),
        ("decisions", cfg!(linked_section_decisions)),
        ("streams", cfg!(linked_section_streams)),
    ] {
        assert!(
            linked,
            "default distribution is missing linked section {section}"
        );
    }

    let mut deployment = Deployment::new(tag);
    deployment.upstream_request_timeout_secs = head_budget.map(|budget| budget.as_secs());
    let reference_auth = members
        .iter()
        .any(|member| matches!(member.style, Style::Hmac(_)));
    for (kind, variable) in [("plane", PLANE_IMAGE), ("transport", WS_TRANSPORT_IMAGE)]
        .into_iter()
        .chain(reference_auth.then_some(("auth", AUTH_IMAGE)))
    {
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("scripts/test-libs.sh must provide {variable}"));
        deployment = deployment.staged_image(kind, variable);
    }
    let ca = json::to_string(&tls.ca_pem).expect("quoted PEM");
    let mut section = String::from("framing:\n  members:\n");
    let mut order = Vec::new();
    for member in members {
        let Member {
            name, style, addr, ..
        } = member;
        let auth = match style {
            Style::Hmac(key) => json::json!({"module":"ref-auth", "settings":{
                "style":"hmac-chain", "key":key, "subject":"fixture"
            }}),
            Style::SigV4 => {
                sigv4_eventstream::require_sigv4_image();
                let signing = sigv4_eventstream::SIGNING;
                deployment = deployment.env(
                    "A1_EVENTSTREAM_CREDENTIAL",
                    &format!("{}:{}", signing.access_key, signing.secret),
                );
                json::json!({"module":"sigv4", "settings":{
                    "style":"sigv4-eventstream", "credential":{"env":"A1_EVENTSTREAM_CREDENTIAL"},
                    "settings":{"service":signing.service,"region":signing.region}
                }})
            }
        };
        deployment = deployment.identity(&format!("{name}-signer"), &auth.to_string());
        section.push_str(&format!("    {name}:\n      url: https://{addr}\n      allow_private: true\n      tls: {{trust: {ca}}}\n      auth: {name}-signer\n"));
        order.push(*name);
    }
    section.push_str(&format!(
        "  groups:\n    session:\n      members: [{}]\n",
        order.join(", ")
    ));
    deployment.section(&section).boot()
}

type Caller = JoinHandle<(Duration, Result<WsSession, u16>)>;

fn caller(node: &Node) -> Caller {
    let key = node.mint(&json::json!({"name": "frame-caller", "allowed_framing": ["session"]}));
    let port = node.data;
    tokio::spawn(async move {
        let started = Instant::now();
        let reply = ws_open(
            port,
            "/framing",
            &[("authorization".into(), bearer(&key.token))],
        )
        .await;
        (started.elapsed(), reply)
    })
}

async fn pending(caller: &mut Caller) {
    assert!(
        timeout(Duration::from_millis(150), caller).await.is_err(),
        "caller handshake completed before the far end answered 200"
    );
}

async fn accepted(caller: Caller) -> WsSession {
    timeout(WAIT, caller)
        .await
        .expect("missing 101")
        .expect("caller task")
        .1
        .expect("upgrade refused")
}

async fn fragmented_text(ws: &mut WsSession, first: &'static [u8], last: &'static [u8]) {
    use tokio_tungstenite::tungstenite::protocol::frame::{
        coding::{Data, OpCode},
        Frame,
    };

    for (bytes, opcode, fin) in [(first, Data::Text, false), (last, Data::Continue, true)] {
        ws.send(Message::Frame(Frame::message(
            bytes,
            OpCode::Data(opcode),
            fin,
        )))
        .await
        .expect("send caller fragment");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_and_live_frames_then_a_signed_terminator_and_end_stream() {
    orderly(Style::Hmac("first-fixture-key")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigv4_eventstream_signs_the_empty_terminator_before_end_stream() {
    orderly(Style::SigV4).await;
}

async fn orderly(style: Style) {
    let tls = pki();
    let mut member = Member::listen(&tls, "primary", style).await;
    let node = node("signed-end", &tls, &[&member], None);
    let mut caller = caller(&node);
    let mut wire = member.opening().await;
    pending(&mut caller).await;
    let mut response = wire.answer(200, false);
    let mut ws = accepted(caller).await;
    ws.send(Message::text("live-one")).await.expect("send text");
    ws.send(Message::binary(b"live-two".as_slice()))
        .await
        .expect("send binary");
    wire.frame(b"live-one", false).await;
    wire.frame(b"live-two", false).await;
    ws.send(Message::Close(None)).await.expect("caller close");
    wire.frame(b"", true).await;
    wire.end().await.expect("END_STREAM after the terminator");
    response
        .send_data(Bytes::new(), true)
        .expect("finish response");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn marked_caller_message_resets_without_a_terminator_or_end_stream() {
    cut(Style::Hmac("first-fixture-key")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigv4_eventstream_cut_resets_without_a_terminator() {
    cut(Style::SigV4).await;
}

async fn cut(style: Style) {
    let tls = pki();
    let mut member = Member::listen(&tls, "primary", style).await;
    let node = node("signed-cut", &tls, &[&member], None);
    let caller = caller(&node);
    let mut wire = member.opening().await;
    let _response = wire.answer(200, false);
    let mut ws = accepted(caller).await;
    fragmented_text(&mut ws, b"before-", b"cut").await;
    wire.frame(b"before-cut", false).await;
    fragmented_text(&mut ws, b"c", b"ut").await;
    wire.expect_cancel().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_member_replays_the_opening_from_the_next_members_seed() {
    let tls = pki();
    let mut first = Member::listen(&tls, "primary", Style::Hmac("first-fixture-key")).await;
    let mut second = Member::listen(&tls, "backup", Style::Hmac("second-fixture-key")).await;
    let node = node("hmac-replay", &tls, &[&first, &second], None);
    let mut caller = caller(&node);
    let mut refused = first.opening().await;
    let _refusal = refused.answer(503, true);
    let mut replay = second.opening().await;
    // The 503 ended the response. Only the open request body remains to cancel.
    refused.expect_cancel().await;
    pending(&mut caller).await;
    let mut response = replay.answer(200, false);
    let mut ws = accepted(caller).await;
    ws.send(Message::Close(None)).await.expect("caller close");
    replay.frame(b"", true).await;
    replay.end().await.expect("END_STREAM after the terminator");
    response
        .send_data(Bytes::new(), true)
        .expect("finish response");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unanswered_head_fails_the_upgrade_at_its_budget() {
    let tls = pki();
    let mut member = Member::listen(&tls, "primary", Style::Hmac("first-fixture-key")).await;
    let node = node("hmac-head-budget", &tls, &[&member], Some(HEAD_BUDGET));
    let caller = caller(&node);
    let deadline = Instant::now() + HEAD_BUDGET + Duration::from_secs(2);
    let _held = member.opening().await;
    let (elapsed, reply) = timeout_at(deadline, caller)
        .await
        .expect("the head budget did not bound the upgrade")
        .expect("caller task");
    let status = reply.expect_err("caller received 101 without a far-end head");
    assert!(
        (500..600).contains(&status),
        "expected an HTTP refusal, received {status}"
    );
    assert!(
        (HEAD_BUDGET..=HEAD_BUDGET + Duration::from_secs(2)).contains(&elapsed),
        "upgrade failed after {elapsed:?} with a {HEAD_BUDGET:?} head budget"
    );
}
