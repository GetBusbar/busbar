// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shipped binary carries a caller's WebSocket messages on a signed, open HTTP/2 request.
//! The TLS peer verifies the chain with its own key and controls when the caller can upgrade.

mod common;
mod e2e_support;
#[path = "fixtures/open_body_tls.rs"]
mod open_body_tls;

use std::net::SocketAddr;
use std::time::Duration;

use busbar_contract::{crypto::hmac_sha256, json};
use bytes::Bytes;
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

/// Keep polling the connection while the test controls the response on its request stream.
struct Member {
    addr: SocketAddr,
    requests: mpsc::UnboundedReceiver<Request>,
    name: &'static str,
    key: &'static str,
}

impl Member {
    async fn listen(tls: &Pki, name: &'static str, key: &'static str) -> Self {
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
            key,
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
        let seed = hmac_sha256(self.key.as_bytes(), b"seed").expect("seed MAC");
        assert_eq!(
            request.headers()["x-ref-chain"].as_bytes(),
            hex::encode(seed).as_bytes()
        );
        let mut wire = Wire {
            body: request.into_body(),
            respond,
            data: Vec::new(),
            consumed: 0,
            key: self.key.as_bytes(),
            chain: seed,
        };
        for payload in [b"opening".as_slice(), b"queued-one", b"queued-two"] {
            wire.frame(payload, false).await;
        }
        assert!(!wire.body.is_end_stream(), "opening closed the request");
        wire
    }
}

/// Keep every DATA frame, including empty ones. Signed records may straddle DATA boundaries.
struct Wire {
    body: h2::RecvStream,
    respond: SendResponse<Bytes>,
    data: Vec<Bytes>,
    consumed: usize,
    key: &'static [u8],
    chain: [u8; 32],
}

impl Wire {
    async fn next_data(&mut self) -> Result<bool, h2::Error> {
        let Some(chunk) = timeout(WAIT, self.body.data())
            .await
            .expect("stalled request body")
        else {
            return Ok(false);
        };
        let chunk = chunk?;
        self.body
            .flow_control()
            .release_capacity(chunk.len())
            .expect("return credit");
        self.data.push(chunk);
        Ok(true)
    }

    async fn frame(&mut self, payload: &[u8], last: bool) {
        let signed = [self.chain.as_slice(), payload, &[u8::from(last)]].concat();
        let tag = hmac_sha256(self.key, &signed).expect("frame MAC");
        let expected = [tag.as_slice(), payload].concat();
        let end = self.consumed + expected.len();
        while self.data.iter().map(Bytes::len).sum::<usize>() < end {
            assert!(
                self.next_data().await.expect("reset before expected frame"),
                "END_STREAM before expected frame {payload:?}"
            );
        }
        assert_eq!(
            &self.data.concat()[self.consumed..end],
            expected,
            "frame for {payload:?}"
        );
        self.chain = tag;
        self.consumed = end;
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
        let terminal = loop {
            match self.next_data().await {
                Ok(true) => continue,
                other => break other,
            }
        };
        assert_eq!(
            self.data.iter().map(Bytes::len).sum::<usize>(),
            self.consumed,
            "unexpected bytes after the last verified frame: {:?}",
            self.data
        );
        terminal?;
        assert!(self.body.is_end_stream());
        Ok(())
    }
}

fn node(tag: &str, tls: &Pki, members: &[&Member], head_budget: Option<Duration>) -> Node {
    node_with(tag, tls, members, head_budget, "")
}

/// [`node`], with `group` written into the `session` group after its members (one YAML line per key).
fn node_with(
    tag: &str,
    tls: &Pki,
    members: &[&Member],
    head_budget: Option<Duration>,
    group: &str,
) -> Node {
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
    for (kind, variable) in [
        ("plane", PLANE_IMAGE),
        ("auth", AUTH_IMAGE),
        ("transport", WS_TRANSPORT_IMAGE),
    ] {
        busbar_plugin_loader::test_host::needs_dropped_in_plugins(variable);
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("busbar-ci-checks test-libs must provide {variable}"));
        deployment = deployment.staged_image(kind, variable);
    }
    let ca = json::to_string(&tls.ca_pem).expect("quoted PEM");
    let mut section = String::from("framing:\n  members:\n");
    let mut order = Vec::new();
    for member in members {
        let Member {
            name, key, addr, ..
        } = member;
        deployment = deployment.identity(&format!("{name}-signer"), &format!(
            "{{ module: ref-auth, settings: {{style: hmac-chain, key: {key}, subject: fixture}} }}"));
        section.push_str(&format!("    {name}:\n      url: https://{addr}\n      allow_private: true\n      tls: {{trust: {ca}}}\n      auth: {name}-signer\n"));
        order.push(*name);
    }
    section.push_str(&format!(
        "  groups:\n    session:\n      members: [{}]\n",
        order.join(", ")
    ));
    section.push_str(group);
    // Every configured member is a trust-book counterparty, as every plane's is: the operator
    // approves each one in `trust.framing`, item-wise as the tools tests approve their servers,
    // and the member's `tls.trust` is the root that approval stands on.
    section.push_str("trust:\n  framing:\n");
    let digest = exchange_digest();
    for name in &order {
        section.push_str(&format!(
            "    {name}:\n      items:\n        {EXCHANGE}: \"{digest}\"\n"
        ));
    }
    deployment.section(&section).boot()
}

/// The one exchange the plane opens on a member, as the operator's approval names it.
const EXCHANGE: &str = "stream";

/// The approved digest of [`EXCHANGE`]: the request line the plane opens it with, under SHA-256.
fn exchange_digest() -> String {
    let mut h = busbar_contract::crypto::Sha256::new();
    h.update(b"POST /stream");
    format!("sha256:{}", hex::encode(h.finish()))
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
    let tls = pki();
    let mut member = Member::listen(&tls, "primary", "first-fixture-key").await;
    let node = node("hmac-end", &tls, &[&member], None);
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
    let tls = pki();
    let mut member = Member::listen(&tls, "primary", "first-fixture-key").await;
    let node = node("hmac-cut", &tls, &[&member], None);
    let caller = caller(&node);
    let mut wire = member.opening().await;
    let _response = wire.answer(200, false);
    let mut ws = accepted(caller).await;
    fragmented_text(&mut ws, b"before-", b"cut").await;
    wire.frame(b"before-cut", false).await;
    fragmented_text(&mut ws, b"c", b"ut").await;
    let reset = wire.end().await.expect_err("UP_CUT sent END_STREAM");
    assert!(reset.is_remote() && reset.is_reset(), "{reset:?}");
}

/// A section group moves an opening to its next member only while nothing has been sent
/// (docs/circuit-breaker.md, "A reroute is not a retry"): the first member hangs up on the dial
/// before a byte of the opening can be read, so the next member is dialled, and the opening it
/// reads is chained from ITS OWN seed, not the first member's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_member_replays_the_opening_from_the_next_members_seed() {
    let tls = pki();
    let (first, first_seen) = seen::Seen::hang_up("primary", "first-fixture-key").await;
    let mut second = Member::listen(&tls, "backup", "second-fixture-key").await;
    let node = node("hmac-replay", &tls, &[&first, &second], None);
    let mut caller = caller(&node);
    // `opening` asserts the chain header is the second member's own seed and verifies every
    // queued frame against a chain started from it.
    let mut replay = second.opening().await;
    assert!(
        first_seen.connections() >= 1,
        "the walk dialled the first member before it moved to the next"
    );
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

/// The other case of the rule: a member that READ the opening and answered a failure has been sent
/// the call, so the call is not sent again (docs/circuit-breaker.md, "A reroute is not a retry").
/// The caller gets the failure, the next member sees no connection and no byte, and the first
/// member's breaker records the failure: with a trip on one failure, the next caller's opening skips
/// the tripped member before anything is sent and is built from the next member's own seed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answered_failure_is_relayed_and_no_second_member_is_dialled() {
    let tls = pki();
    let mut first = Member::listen(&tls, "primary", "first-fixture-key").await;
    let (mut second, second_seen) =
        seen::Seen::relay(Member::listen(&tls, "backup", "second-fixture-key").await).await;
    let node = node_with(
        "hmac-relayed",
        &tls,
        &[&first, &second],
        None,
        "      breaker: { base_cooldown_secs: 60, max_cooldown_secs: 60, \
         trip: { mode: consecutive, consecutive_n: 1 } }\n",
    );

    let refused_caller = caller(&node);
    // The first member read the opening (its own seed, every queued frame verified) and fails it.
    let mut refused = first.opening().await;
    let _refusal = refused.answer(500, true);
    let (_, reply) = timeout(WAIT, refused_caller)
        .await
        .expect("the caller was not answered after the member failed")
        .expect("caller task");
    let status = reply.expect_err("caller received 101 after the member answered a failure");
    assert!(
        (500..600).contains(&status),
        "the member's failure is relayed as an HTTP failure, received {status}"
    );
    assert_eq!(
        (second_seen.connections(), second_seen.bytes()),
        (0, 0),
        "a call the first member read is never sent to the second"
    );
    assert!(
        second.requests.try_recv().is_err(),
        "the second member received no request"
    );

    // The breaker recorded the answered failure: the tripped first member is skipped before a byte
    // is sent, so the next opening reaches the second member, chained from its own seed.
    let mut caller = caller(&node);
    let mut replay = second.opening().await;
    assert!(
        first.requests.try_recv().is_err(),
        "the tripped first member is skipped without being sent the opening"
    );
    assert!(
        second_seen.connections() >= 1,
        "the second member is dialled once the first is tripped"
    );
    pending(&mut caller).await;
    let _response = replay.answer(200, false);
    let _ws = accepted(caller).await;
}

/// Counting stand-ins for a member's address, for the two cases of the send-once rule.
mod seen {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;

    use super::Member;

    /// Every TCP connection made to an address and every byte carried to it.
    #[derive(Clone, Default)]
    pub(super) struct Seen {
        connections: Arc<AtomicUsize>,
        bytes: Arc<AtomicUsize>,
    }

    impl Seen {
        pub(super) fn connections(&self) -> usize {
            self.connections.load(SeqCst)
        }

        pub(super) fn bytes(&self) -> usize {
            self.bytes.load(SeqCst)
        }

        /// A member whose address accepts each connection and closes it at once: a dial to it
        /// fails before a byte of an opening can be read.
        pub(super) async fn hang_up(name: &'static str, key: &'static str) -> (Member, Self) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
            let addr = listener.local_addr().expect("address");
            let seen = Self::default();
            let counts = seen.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    counts.connections.fetch_add(1, SeqCst);
                    drop(tcp);
                }
            });
            let (_, requests) = mpsc::unbounded_channel();
            let member = Member {
                addr,
                requests,
                name,
                key,
            };
            (member, seen)
        }

        /// `member` behind a counting relay: the node dials the relay, which carries each
        /// connection to the member and counts it and every byte the node sends on it.
        pub(super) async fn relay(mut member: Member) -> (Member, Self) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
            let target =
                std::mem::replace(&mut member.addr, listener.local_addr().expect("address"));
            let seen = Self::default();
            let counts = seen.clone();
            tokio::spawn(async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    counts.connections.fetch_add(1, SeqCst);
                    let counts = counts.clone();
                    tokio::spawn(async move {
                        let mut outbound = TcpStream::connect(target).await.expect("reach member");
                        let (mut from_node, mut to_node) = inbound.split();
                        let (mut from_member, mut to_member) = outbound.split();
                        let up = async {
                            let mut buf = vec![0u8; 16 * 1024];
                            loop {
                                let n = match from_node.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => n,
                                };
                                counts.bytes.fetch_add(n, SeqCst);
                                if to_member.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            let _ = to_member.shutdown().await;
                        };
                        let down = async {
                            let _ = tokio::io::copy(&mut from_member, &mut to_node).await;
                            let _ = to_node.shutdown().await;
                        };
                        tokio::join!(up, down);
                    });
                }
            });
            (member, seen)
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unanswered_head_fails_the_upgrade_at_its_budget() {
    let tls = pki();
    let mut member = Member::listen(&tls, "primary", "first-fixture-key").await;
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
