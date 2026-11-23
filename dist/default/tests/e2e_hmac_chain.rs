// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The root-tests job drives the real distribution through the ws and http transport images.
//! The peer verifies both signing styles independently of the engine and auth plugins.

mod common;
mod e2e_support;
#[path = "common/open_body_tls.rs"]
mod open_body_tls;
#[path = "e2e_support/sigv4_eventstream.rs"]
mod sigv4_eventstream;

use std::path::Path;
use std::time::Duration;

use busbar_contract::crypto::hmac_sha256_parts;
use busbar_contract::json::json;
use bytes::{Bytes, BytesMut};
use e2e_support::{bearer, ws_open, Deployment, Node, WsSession, WAIT, WS_TRANSPORT_IMAGE};
use futures::SinkExt;
use h2::{server::SendResponse, RecvStream};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tokio_tungstenite::tungstenite::Message;

const OPENING: [&[u8]; 3] = [b"opening", b"queued-one", b"queued-two"];

#[derive(Clone, Copy)]
enum Style {
    Hmac(&'static str),
    SigV4,
}

enum Chain {
    Hmac { key: &'static str, prior: [u8; 32] },
    SigV4(sigv4_eventstream::Stream<'static>),
}

struct Member {
    name: &'static str,
    style: Style,
    url: String,
    ca: String,
}

type Incoming = (
    &'static str,
    Style,
    http::Request<RecvStream>,
    SendResponse<Bytes>,
);

// Keep the h2 connection polled while the test controls each request and its response head.
async fn member(name: &'static str, style: Style, seen: mpsc::UnboundedSender<Incoming>) -> Member {
    let pki = open_body_tls::pki();
    let tls = tokio_rustls::TlsAcceptor::from(open_body_tls::server_config(&pki, &[b"h2"]));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let tls = tls.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let socket = tls.accept(socket).await.expect("peer TLS handshake");
                let mut connection = h2::server::handshake(socket)
                    .await
                    .expect("peer h2 handshake");
                while let Some(Ok((request, respond))) = connection.accept().await {
                    if seen.send((name, style, request, respond)).is_err() {
                        break;
                    }
                }
            });
        }
    });
    Member {
        name,
        style,
        url,
        ca: pki.ca_pem,
    }
}

fn mac(key: &str, parts: &[&[u8]]) -> [u8; 32] {
    hmac_sha256_parts(key.as_bytes(), parts).expect("reference HMAC-SHA256")
}

struct Peer {
    name: &'static str,
    chain: Chain,
    body: RequestBody,
    respond: SendResponse<Bytes>,
}

struct RequestBody {
    stream: RecvStream,
    buffered: BytesMut,
}

impl RequestBody {
    async fn bytes(&mut self, len: usize) -> Bytes {
        while self.buffered.len() < len {
            let data = self
                .stream
                .data()
                .await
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

impl Peer {
    async fn receive(seen: &mut mpsc::UnboundedReceiver<Incoming>) -> Self {
        let (name, style, request, respond) =
            seen.recv().await.expect("loopback peer receives a request");
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/stream");
        assert!(!request.headers().contains_key(http::header::CONTENT_LENGTH));
        let (head, body) = request.into_parts();
        let chain = match style {
            Style::Hmac(key) => {
                let prior = mac(key, &[b"seed"]);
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
        Self {
            name,
            chain,
            body: RequestBody {
                stream: body,
                buffered: BytesMut::new(),
            },
            respond,
        }
    }

    async fn record(&mut self, payload: &[u8], last: bool) {
        match &mut self.chain {
            Chain::Hmac { key, prior } => {
                let tag = mac(key, &[prior.as_slice(), payload, &[u8::from(last)]]);
                let record = self.body.bytes(tag.len() + payload.len()).await;
                assert_eq!(
                    &record[..tag.len()],
                    &tag,
                    "wrong chain tag from {}",
                    self.name
                );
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

    fn hmac_seed(&self) -> [u8; 32] {
        match self.chain {
            Chain::Hmac { prior, .. } => prior,
            Chain::SigV4(_) => panic!("the failover case uses the reference style"),
        }
    }

    async fn opening(&mut self) {
        for payload in OPENING {
            self.record(payload, false).await;
        }
        assert!(
            self.body.buffered.is_empty(),
            "unexpected data before the response head"
        );
        assert!(
            !self.body.stream.is_end_stream(),
            "request ended before the response head"
        );
    }

    fn answer(&mut self, status: u16, end: bool) -> h2::SendStream<Bytes> {
        let head = http::Response::builder().status(status).body(()).unwrap();
        self.respond
            .send_response(head, end)
            .expect("send response head")
    }

    // Only empty DATA may remain between the last verified byte and the transport ending.
    async fn ending(&mut self, cut: bool) {
        loop {
            match self.body.stream.data().await {
                Some(Ok(chunk)) => assert!(
                    chunk.is_empty(),
                    "unexpected DATA after last verified record"
                ),
                Some(Err(error)) => {
                    assert!(
                        cut && error.is_reset() && error.is_remote(),
                        "unexpected stream failure: {error}"
                    );
                    assert_eq!(error.reason(), Some(h2::Reason::CANCEL));
                    break;
                }
                None => {
                    assert!(!cut, "cut emitted END_STREAM instead of RST_STREAM");
                    break;
                }
            }
        }
        assert!(
            self.body.buffered.is_empty(),
            "unverified bytes at end of body"
        );
    }
}

fn boot(members: &[Member], head_secs: u64) -> Node {
    for (section, linked) in [
        ("pools", cfg!(linked_section_pools)),
        ("tools", cfg!(linked_section_tools)),
        ("agents", cfg!(linked_section_agents)),
        ("decisions", cfg!(linked_section_decisions)),
        ("streams", cfg!(linked_section_streams)),
    ] {
        assert!(linked, "distribution is missing linked_section_{section}");
    }
    let mut deployment = Deployment::new("signed-loopback").upstream_timeout_secs(head_secs);
    let reference_auth = members.iter().any(|m| matches!(m.style, Style::Hmac(_)));
    for (kind, variable) in [
        ("transport", WS_TRANSPORT_IMAGE),
        ("plane", "BUSBAR_TEST_OPEN_BODY_PLANE_CDYLIB"),
    ]
    .into_iter()
    .chain(reference_auth.then_some(("auth", "BUSBAR_TEST_REF_AUTH_CDYLIB")))
    {
        let path = std::env::var_os(variable)
            .unwrap_or_else(|| panic!("{variable} must name a fixture image"));
        assert!(
            Path::new(&path).is_file(),
            "{variable} names a missing image"
        );
        deployment = deployment.staged_image(kind, variable);
    }
    let names: Vec<_> = members.iter().map(|member| member.name).collect();
    let group = json!({"members": names});
    let mut section = format!("framing:\n  groups:\n    session: {group}\n  members:\n");
    for member in members {
        let name = member.name;
        let auth = match member.style {
            Style::Hmac(key) => json!({"module":"ref-auth", "settings":{
                "style":"hmac-chain", "key":key, "subject":name
            }}),
            Style::SigV4 => {
                let signing = sigv4_eventstream::SIGNING;
                deployment = deployment.env(
                    "A1_EVENTSTREAM_CREDENTIAL",
                    &format!("{}:{}", signing.access_key, signing.secret),
                );
                json!({"module":"sigv4", "settings":{
                    "style":"sigv4-eventstream", "credential":{"env":"A1_EVENTSTREAM_CREDENTIAL"},
                    "settings":{"service":signing.service, "region":signing.region}
                }})
            }
        };
        deployment = deployment.identity(name, &auth.to_string());
        let registration = json!({"url":member.url, "auth":name, "allow_private":true,
            "tls":{"trust":member.ca}});
        section.push_str(&format!("    {name}: {registration}\n"));
    }
    deployment.section(&section).boot()
}

type Upgrade = JoinHandle<Result<WsSession, u16>>;

fn caller(node: &Node) -> Upgrade {
    let key = node.mint(&json!({"name":"chain-caller","allowed_framings":["session"]}));
    let port = node.data;
    tokio::spawn(async move {
        ws_open(
            port,
            "/framing",
            &[("Authorization".into(), bearer(&key.token))],
        )
        .await
    })
}

async fn withhold_head(upgrade: &mut Upgrade) {
    assert!(
        timeout(Duration::from_millis(150), upgrade).await.is_err(),
        "caller handshake completed while the far end withheld its head"
    );
}

async fn live_session(style: Style, cut: bool) {
    let (tx, mut seen) = mpsc::unbounded_channel();
    let endpoint = member("main-peer", style, tx).await;
    let node = boot(&[endpoint], 15);
    let mut upgrade = caller(&node);
    timeout(WAIT, async {
        let mut peer = Peer::receive(&mut seen).await;
        peer.opening().await;
        withhold_head(&mut upgrade).await;
        let mut response = peer.answer(200, false);
        let mut ws = upgrade.await.unwrap().expect("101 after the far end's 200");
        for message in [
            Message::text("after the head"),
            Message::binary(b"second caller message".as_slice()),
        ] {
            let payload = message.clone().into_data();
            ws.send(message).await.unwrap();
            peer.record(&payload, false).await;
        }
        if cut {
            ws.send(Message::text("cut")).await.unwrap();
        } else {
            ws.close(None).await.unwrap();
            peer.record(&[], true).await;
        }
        peer.ending(cut).await;
        if !cut {
            response.send_data(Bytes::new(), true).unwrap();
        }
    })
    .await
    .expect("live session completes within the wire deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caller_close_signs_the_terminator_before_end_stream() {
    live_session(
        Style::Hmac("main fixture key for the test HMAC chain"),
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cut_resets_without_a_terminator_or_end_stream() {
    live_session(
        Style::Hmac("main fixture key for the test HMAC chain"),
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_member_replays_the_opening_with_the_second_members_seed() {
    let (tx, mut seen) = mpsc::unbounded_channel();
    let a = member(
        "east",
        Style::Hmac("east fixture key for the test HMAC chain"),
        tx.clone(),
    )
    .await;
    let b = member(
        "west",
        Style::Hmac("west fixture key for the test HMAC chain"),
        tx,
    )
    .await;
    let node = boot(&[a, b], 15);
    let mut upgrade = caller(&node);
    timeout(WAIT, async {
        let mut first = Peer::receive(&mut seen).await;
        let first_seed = first.hmac_seed();
        first.opening().await;
        let _refusal = first.answer(503, true);
        let mut second = Peer::receive(&mut seen).await;
        assert_ne!(first.name, second.name);
        assert_ne!(first_seed, second.hmac_seed());
        second.opening().await;
        withhold_head(&mut upgrade).await;
        let mut response = second.answer(200, false);
        let mut ws = upgrade.await.unwrap().expect("second member commits");
        ws.close(None).await.unwrap();
        second.record(&[], true).await;
        second.ending(false).await;
        response.send_data(Bytes::new(), true).unwrap();
        first.ending(true).await;
    })
    .await
    .expect("the refused attempt gives way to a fresh stream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withheld_response_head_exhausts_the_budget_before_upgrade() {
    const HEAD_SECS: u64 = 2;
    let (tx, mut seen) = mpsc::unbounded_channel();
    let endpoint = member(
        "silent",
        Style::Hmac("silent fixture key for the test HMAC chain"),
        tx,
    )
    .await;
    let node = boot(&[endpoint], HEAD_SECS);
    let mut upgrade = caller(&node);
    let start = Instant::now();
    timeout(Duration::from_secs(HEAD_SECS + 3), async {
        let mut peer = Peer::receive(&mut seen).await;
        peer.opening().await;
        withhold_head(&mut upgrade).await;
        let status = upgrade
            .await
            .unwrap()
            .expect_err("a silent far end cannot commit a 101");
        assert!(
            (500..600).contains(&status),
            "expected an HTTP refusal, got {status}"
        );
        assert!(
            start.elapsed() >= Duration::from_secs(HEAD_SECS),
            "refused before the configured head budget"
        );
    })
    .await
    .expect("engine answers when the head budget expires");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigv4_eventstream_caller_close_signs_the_empty_event_before_end_stream() {
    sigv4_eventstream::require_sigv4_image();
    live_session(Style::SigV4, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigv4_eventstream_cut_resets_without_a_signed_terminator() {
    sigv4_eventstream::require_sigv4_image();
    live_session(Style::SigV4, true).await;
}
