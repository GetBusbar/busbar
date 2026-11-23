// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN OPEN REQUEST BODY ON THE WIRE (A1 design 4.3, 4.4): a plane's open-body exchange (`OpenDesc::open_body`, the
//! plane's UP_OPEN) through the connector the root builds, its HTTP carrier the default distribution's own linked
//! http image (the pinned `busbar-transport-http`, as the root hands it over at boot), to an HTTP/2 far end over
//! TLS that records the request's head and every DATA frame, and how the stream ended: END_STREAM or RST_STREAM.
//!
//! - the head states no `content-length`, and the opening is the first DATA, sent before the far end answers;
//! - every later write is more of the body, in order; only the empty ending write (UP_END) gives END_STREAM;
//! - a cut (UP_CUT, the caller gone) gives RST_STREAM and never END_STREAM, also once the far end finished its
//!   answer while the body was still open;
//! - a whole body is as before: its length stated, one DATA with END_STREAM;
//! - a far end that agrees only HTTP/1.1 is refused the open body before any request byte leaves.
//!
//! Nothing here is gated: the image is linked into the test, so a missing image fails the build, never skips.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use busbar_contract::abi::host::conn::connector::{DIRECTION_OUTBOUND, EGRESS_DEFAULT, KEEP_NAMED};
use busbar_contract::abi::mechanism::rendering::{ReadBlob, ReadNeed};
use busbar_contract::conn::{
    ConnError, ConnId, Conns, DeclaredConns, InstanceId, OpenDesc, PieceKind, PollConns,
};
use busbar_contract::crypto::testing::rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair,
};
use busbar_contract::json::json;
use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use busbar_contract::transport::trust::EgressTrust;
use busbar_core_connector::native_dial::NativeCarrier;
use busbar_core_connector::{Connector, Judged, Verdict};
use busbar_kernel::plane_driver::port_egress::SeatMemberSet;
use busbar_plugin_abi::plane::CARRIER_HTTP;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use bytes::Bytes;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

/// The plane instance the far end's registration is split for.
const INSTANCE: &str = "p";
const MEMBERS: &[&str] = &["/members/*"];
const OPENING: &[u8] = b"{\"session\":\"start\"}";
const LATER: [&[u8]; 2] = [b"{\"message\":1}", b"{\"message\":2}"];
const WAIT: Duration = Duration::from_secs(20);

struct Free;

impl StorageAccount for Free {
    fn try_reserve(&self, _: usize) -> Result<(), StorageDenied> {
        Ok(())
    }
    fn release(&self, _: usize) {}
}

/// The far end's CA (PEM, the registration's `tls.trust`) and its `127.0.0.1` leaf (DER) with the leaf's key.
struct Pki {
    ca_pem: String,
    leaf: Vec<u8>,
    leaf_key: Vec<u8>,
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate().expect("a CA key");
    let mut ca = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
    ca.distinguished_name
        .push(DnType::CommonName, "Open Body Root");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).expect("the CA");
    let ca_pem = ca_cert.pem();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().expect("a leaf key");
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("leaf parameters");
    leaf.distinguished_name
        .push(DnType::CommonName, "open body far end");
    leaf.is_ca = IsCa::ExplicitNoCa;
    let cert = leaf.signed_by(&key, &issuer).expect("the leaf");
    Pki {
        ca_pem,
        leaf: cert.der().to_vec(),
        leaf_key: key.serialize_der(),
    }
}

/// The far end's TLS, agreeing `alpn` (the protocols it serves, in its order).
fn server_config(pki: &Pki, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(pki.leaf.clone())],
            rustls::pki_types::PrivateKeyDer::try_from(pki.leaf_key.clone())
                .expect("the leaf key DER"),
        )
    })
    .expect("the far end's TLS configuration");
    let mut config = (*config).clone();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

/// When the far end answers 200.
#[derive(Clone, Copy)]
enum Answer {
    /// Its head once the opening (the first DATA) is in, its end once the request's body ended.
    AfterOpening,
    /// Its head and its whole body (END_STREAM) once the opening is in, while the request's body is still open.
    WholeAfterOpening,
}

/// What the far end saw of the one request stream.
#[derive(Debug, Default)]
struct Saw {
    content_length: Option<String>,
    data: Vec<Vec<u8>>,
    end_stream: bool,
    reset: Option<h2::Reason>,
}

/// An HTTP/2 far end over TLS at `127.0.0.1`: each request stream is recorded (its head's `content-length`, every
/// DATA frame, and its END_STREAM or RST_STREAM) and reported when it is over.
async fn h2_far_end(pki: &Pki, answer: Answer) -> (SocketAddr, mpsc::UnboundedReceiver<Saw>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(pki, &[b"h2"]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the far end");
    let addr = listener.local_addr().expect("its address");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(socket).await else {
                    return;
                };
                let Ok(mut connection) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, respond))) = connection.accept().await {
                    tokio::spawn(serve_stream(request, respond, answer, tx.clone()));
                }
            });
        }
    });
    (addr, rx)
}

async fn serve_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    answer: Answer,
    tx: mpsc::UnboundedSender<Saw>,
) {
    let mut saw = Saw {
        content_length: request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()),
        ..Saw::default()
    };
    let mut body = request.into_body();
    let mut open: Option<h2::SendStream<Bytes>> = None;
    loop {
        match body.data().await {
            Some(Ok(chunk)) => {
                let _ = body.flow_control().release_capacity(chunk.len());
                saw.data.push(chunk.to_vec());
                if saw.data.len() == 1 {
                    let head = http::Response::builder()
                        .status(200)
                        .body(())
                        .expect("a head");
                    match answer {
                        Answer::AfterOpening => {
                            open = respond.send_response(head, false).ok();
                        }
                        Answer::WholeAfterOpening => {
                            if let Ok(mut sending) = respond.send_response(head, false) {
                                let _ = sending.send_data(Bytes::from_static(b"ok"), true);
                            }
                        }
                    }
                }
            }
            Some(Err(error)) => {
                saw.reset = error.reason();
                break;
            }
            None => {
                saw.end_stream = true;
                if let Some(mut sending) = open.take() {
                    let _ = sending.send_data(Bytes::from_static(b"ok"), true);
                }
                break;
            }
        }
    }
    let _ = tx.send(saw);
}

/// A TLS far end at `127.0.0.1` that agrees HTTP/1.1 only, and reports every byte a connection sent it after
/// the handshake.
async fn h1_far_end(pki: &Pki) -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(pki, &[b"http/1.1"]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the far end");
    let addr = listener.local_addr().expect("its address");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut got = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut got)).await;
                let _ = tx.send(got);
            });
        }
    });
    (addr, rx)
}

fn loopback(target: &str, _: u32, _: Judged) -> Option<Result<SocketAddr, Verdict>> {
    Some(
        target
            .parse::<SocketAddr>()
            .ok()
            .filter(|address| address.ip().is_loopback())
            .ok_or(busbar_contract::abi::host::service::DEST_UNRESOLVABLE),
    )
}

fn need() -> ReadNeed {
    ReadNeed {
        direction: DIRECTION_OUTBOUND,
        egress_class: EGRESS_DEFAULT,
        transport: "https".into(),
        auth: String::new(),
        target_from: String::new(),
        trust_from: String::new(),
        details: ReadBlob {
            fmt: 0,
            flags: 0,
            bytes: Vec::new(),
        },
        timeout_ms: 0,
        keep_mode: KEEP_NAMED,
        keep_response_headers: Vec::new(),
        deny_response_headers: Vec::new(),
    }
}

/// The process's one runtime (the connector's process reactor is installed once per process).
fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        busbar_core_connector::io::install_process_reactor(rt.handle().clone());
        rt
    })
}

/// One plane instance's seat with one registration, `far`, at `addr` under the far end's CA: the connector the
/// root builds, its HTTP carrier the linked http image, the registration's need declared and anchored as the
/// seat's egress does. A seat is built outside `runtime()`: the harness drives its admission and open on its own
/// runtime, which cannot start inside another.
struct Seat {
    owner: InstanceId,
    connector: Connector,
    pool: SeatMemberSet,
    _harness: Harness,
}

fn seat(owner: u64, addr: SocketAddr, pki: &Pki) -> Seat {
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &json!({ "members": {
            "far": {"url": format!("https://{addr}/stream"), "tls": {"trust": pki.ca_pem.as_str()}},
        }}),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .map_err(|refused| refused.join("\n"))
    .expect("the registration splits");
    let pool = SeatMemberSet::of(INSTANCE, &split.definitions).expect("the seat composes");
    let harness = Harness::admit_linked(&busbar_transport_http::PLUGIN, FakeNeeds::new())
        .expect("the linked http image admits");
    let port = harness
        .open_transport("busbar-transport-http", b"{}")
        .expect("the linked http image opens");
    let connector = Connector::serving_with_trust(
        Arc::new(loopback),
        EgressTrust::default(),
        Arc::new(|_, _| {}),
    )
    .expect("the trust builds");
    connector
        .carry_natively(
            vec![NativeCarrier {
                instance: Arc::from("busbar-transport-http"),
                messages: port.messages(),
                owned_head: Arc::from(port.owned_head()),
                port,
                carrier: CARRIER_HTTP,
                stall_ms: None,
            }],
            StorageSource::new(Arc::new(Free) as Arc<dyn StorageAccount>),
        )
        .expect("the boot hand-over");
    let owner = InstanceId(owner);
    for member in &pool.members {
        let route = &pool.routes[&member.destination];
        DeclaredConns::declare(&connector, owner, route.need, &need(), None, None)
            .expect("https is declared natively");
        PollConns::anchor(
            &connector,
            owner,
            route.need,
            &route.provider,
            &route.base_url,
            &route.anchors,
        )
        .expect("the registration's anchors seal");
    }
    Seat {
        owner,
        connector,
        pool,
        _harness: harness,
    }
}

impl Seat {
    /// A POST to the registration's own URL: an open body whose opening is `body`, or (`open` = false) a whole one.
    fn open(&self, body: &'static [u8], open: bool) -> Result<ConnId, ConnError> {
        let member = self
            .pool
            .members
            .first()
            .expect("the registration is a member");
        let route = &self.pool.routes[&member.destination];
        self.connector.open(
            self.owner,
            route.need,
            &OpenDesc {
                target: &route.base_url,
                method: b"POST",
                head_target: b"/stream",
                fields: &[("content-type", b"application/json")],
                body: busbar_contract::conn::Bytes::from_static(body),
                timeout_ms: 10_000,
                member: &route.provider,
                open_body: open,
                ..OpenDesc::default()
            },
        )
    }

    /// The next piece of `conn` (its kind and status), or its error.
    async fn piece(&self, conn: ConnId) -> Result<(PieceKind, Option<u32>), ConnError> {
        let mut buf = vec![0_u8; 16 * 1024];
        let piece = tokio::time::timeout(
            WAIT,
            std::future::poll_fn(|cx| self.connector.poll_read(self.owner, conn, cx, &mut buf)),
        )
        .await
        .expect("a piece or an error within 20 s")?;
        Ok((piece.kind, piece.status_code))
    }

    /// The answer's status, read up to its head.
    async fn head(&self, conn: ConnId) -> u32 {
        loop {
            match self.piece(conn).await.expect("the answer's head") {
                (PieceKind::Fields, Some(status)) => return status,
                (PieceKind::Completion, _) => panic!("the answer ended before its head"),
                _ => {}
            }
        }
    }

    /// The answer read to its end.
    async fn to_end(&self, conn: ConnId) {
        while self.piece(conn).await.expect("the answer's pieces").0 != PieceKind::Completion {}
    }

    /// `bytes`, all of it, as more of the open body (an empty write is the body's end).
    async fn write(&self, conn: ConnId, bytes: &[u8]) {
        let mut sent = 0;
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            match Conns::write(
                &self.connector,
                self.owner,
                conn,
                &bytes[sent..],
                bytes.is_empty(),
                false,
            ) {
                Ok(n) => {
                    sent += n;
                    if sent == bytes.len() {
                        return;
                    }
                }
                Err(ConnError::Pending) => {}
                Err(error) => panic!("the open body takes the write: {error:?}"),
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the open body takes the write within 20 s"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

async fn saw(rx: &mut mpsc::UnboundedReceiver<Saw>) -> Saw {
    tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("the far end reports the stream within 20 s")
        .expect("the far end reports the stream")
}

fn later() -> Vec<Vec<u8>> {
    let mut all = vec![OPENING.to_vec()];
    all.extend(LATER.iter().map(|m| m.to_vec()));
    all
}

/// UP_OPEN then UP_END: no `content-length`; the opening is the first DATA and reaches the far end before it
/// answers; later writes are DATA in order; the empty ending write gives END_STREAM and no reset.
#[test]
fn an_open_body_states_no_length_sends_its_opening_first_and_ends_only_on_its_end() {
    let pki = pki();
    let (addr, mut rx) = runtime().block_on(h2_far_end(&pki, Answer::AfterOpening));
    let seat = seat(61, addr, &pki);
    runtime().block_on(async {
        let conn = seat.open(OPENING, true).expect("the open");
        assert_eq!(
            seat.head(conn).await,
            200,
            "the far end answers once it read the opening alone"
        );
        for message in LATER {
            seat.write(conn, message).await;
        }
        seat.write(conn, &[]).await;
        seat.to_end(conn).await;
        let _ = seat.connector.close(seat.owner, conn);
        let saw = saw(&mut rx).await;
        assert_eq!(saw.content_length, None, "an open body states no length");
        assert_eq!(
            saw.data,
            later(),
            "the opening is the first DATA, the later writes follow in order"
        );
        assert!(saw.end_stream, "the body's end is END_STREAM: {saw:?}");
        assert_eq!(saw.reset, None, "an ended body is never reset");
    });
}

/// UP_OPEN then UP_CUT (the exchange is let go before its body's end): RST_STREAM, never END_STREAM.
#[test]
fn a_cut_open_body_is_reset_and_never_ended() {
    let pki = pki();
    let (addr, mut rx) = runtime().block_on(h2_far_end(&pki, Answer::AfterOpening));
    let seat = seat(62, addr, &pki);
    runtime().block_on(async {
        let conn = seat.open(OPENING, true).expect("the open");
        assert_eq!(seat.head(conn).await, 200);
        seat.write(conn, LATER[0]).await;
        seat.connector
            .close(seat.owner, conn)
            .expect("the cut lets the exchange go");
        let saw = saw(&mut rx).await;
        assert_eq!(saw.data, vec![OPENING.to_vec(), LATER[0].to_vec()]);
        assert!(!saw.end_stream, "a cut body is never ended: {saw:?}");
        assert_eq!(saw.reset, Some(h2::Reason::CANCEL), "a cut body is reset");
    });
}

/// The far end finishes its whole answer while the body is still open: the body goes on, and a cut still resets
/// it (only the body's own end ends it cleanly), never leaving the stream half open.
#[test]
fn an_open_body_outlives_a_finished_answer_and_its_cut_still_resets() {
    let pki = pki();
    let (addr, mut rx) = runtime().block_on(h2_far_end(&pki, Answer::WholeAfterOpening));
    let seat = seat(63, addr, &pki);
    runtime().block_on(async {
        let conn = seat.open(OPENING, true).expect("the open");
        assert_eq!(seat.head(conn).await, 200);
        seat.to_end(conn).await;
        seat.write(conn, LATER[0]).await;
        seat.connector
            .close(seat.owner, conn)
            .expect("the cut lets the exchange go");
        let saw = saw(&mut rx).await;
        assert_eq!(saw.data, vec![OPENING.to_vec(), LATER[0].to_vec()]);
        assert!(!saw.end_stream, "a cut body is never ended: {saw:?}");
        assert_eq!(
            saw.reset,
            Some(h2::Reason::CANCEL),
            "a cut body is reset after a finished answer too"
        );
    });
}

/// A whole body is as before: its length stated and its one DATA ending the stream.
#[test]
fn a_whole_body_states_its_length_and_ends_with_its_one_data() {
    let pki = pki();
    let (addr, mut rx) = runtime().block_on(h2_far_end(&pki, Answer::AfterOpening));
    let seat = seat(64, addr, &pki);
    runtime().block_on(async {
        let conn = seat.open(OPENING, false).expect("the open");
        assert_eq!(seat.head(conn).await, 200);
        seat.to_end(conn).await;
        let _ = seat.connector.close(seat.owner, conn);
        let saw = saw(&mut rx).await;
        assert_eq!(
            saw.content_length.as_deref(),
            Some(OPENING.len().to_string().as_str()),
            "a whole body states its length"
        );
        assert_eq!(saw.data, vec![OPENING.to_vec()]);
        assert!(saw.end_stream, "{saw:?}");
        assert_eq!(saw.reset, None);
    });
}

/// A far end that agrees only HTTP/1.1 (a session that does not multiplex) is refused the open body before any
/// request byte leaves.
#[test]
fn an_open_body_is_refused_on_a_session_that_does_not_multiplex_before_any_request_byte() {
    let pki = pki();
    let (addr, mut rx) = runtime().block_on(h1_far_end(&pki));
    let seat = seat(65, addr, &pki);
    runtime().block_on(async {
        let conn = seat.open(OPENING, true).expect("the open");
        let read = seat.piece(conn).await;
        assert_eq!(
            read.map(|(kind, _)| kind).err(),
            Some(ConnError::Refused),
            "the open body is refused"
        );
        let _ = seat.connector.close(seat.owner, conn);
        let got = tokio::time::timeout(WAIT, rx.recv())
            .await
            .expect("the far end reports its connection within 20 s")
            .expect("the far end reports its connection");
        assert!(
            got.is_empty(),
            "no request byte reached the far end: {:?}",
            String::from_utf8_lossy(&got)
        );
    });
}
