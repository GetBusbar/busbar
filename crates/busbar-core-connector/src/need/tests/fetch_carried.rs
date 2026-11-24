// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A FETCH THROUGH ITS TRANSPORT (CC-44: core holds no HTTP client of its own for plugin fetches). Once the root
//! has handed a network owner its admitted client transports, a FETCH rides the transport its URL's scheme
//! resolves to in the process's scheme table (`http` -> the `http` carrier), framed by that transport's session,
//! never by a client of core's; a scheme no handed-over transport carries is refused before any dial. The
//! transport here is a test double: its framer writes a marker and the head's records as handed, and answers 200
//! with the far end's bytes as the body. Every FETCH rule in front of it is core's and is held: the one judgement
//! of the one connection, nothing added to the request, the plugin's request as stated.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_plugin_abi::host_side::needs::FetchNeed;
use busbar_plugin_abi::records::{tag, Fixed, U32Rec, Writer as _};
use busbar_plugin_abi::transport as wire;
use busbar_ports::plane::core_carrier;
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::framed_stream::session::Call;
use crate::native_dial::NativeCarrier;
use crate::outbound::records::{END_FLUSH, END_NO_BODY};

const BUDGET: Duration = Duration::from_secs(5);

/// What the test double's framer writes first on every request it frames.
const MARKER: &[u8] = b"STUB-FRAMED\n";

/// What the far end answers with (the body the double hands up).
const ANSWER: &[u8] = b"stub-answer";

/// The fixture's one-byte response head marker. The fixed body never contains it.
const ANSWER_START: u8 = b'!';

/// A transport port whose session the test puts in place itself (`ConnectorIo::carry_framed`): it offers no
/// protocol and states no default line, and is never asked to begin.
struct Double;

fn refused() -> PortError {
    PortError::Refused {
        code: 0,
        text: Box::from("the test states the session itself"),
        error: None,
    }
}

impl TransportPort for Double {
    fn alpn(&self, _: u32) -> &[Box<str>] {
        &[]
    }
    fn defaults(&self, _: u32) -> &[(Box<str>, Box<str>)] {
        &[]
    }
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }
    fn listener_slots(&self) -> &[Box<str>] {
        &[]
    }
    fn facts(&self) -> u64 {
        wire::FB_CLIENT
    }
    fn begin(
        &self,
        _: &ConnIn<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        Err(refused())
    }
    fn ingest(
        &self,
        _: &mut TransportSession,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn emit(
        &self,
        _: &mut TransportSession,
        _: u64,
        _: u32,
        _: u32,
        _: u64,
        _: EmitParts<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn timer(
        &self,
        _: &mut TransportSession,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn datagram(
        &self,
        _: &mut TransportSession,
        _: u32,
        _: bool,
        _: &[u8],
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
    fn event(
        &self,
        _: &mut TransportSession,
        _: TransportEvent<'_>,
        _: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }
}

/// The double's framer: a head opens stream 1 and is written as [`MARKER`] then its records as handed; the
/// request's end is flushed. The response starts with one marker that produces status 200 and
/// `x-stub: yes`. The remaining bytes are body pieces until EOF.
fn framer(call: Call<'_>, sink: &mut dyn FnMut(TransportOut<'_>)) {
    match call {
        Call::Emit {
            stream: 0,
            piece,
            parts,
            ..
        } if piece & wire::E_HEAD != 0 => {
            sink(TransportOut::StreamOpened(1));
            sink(TransportOut::WirePart {
                stream: 1,
                payload: false,
                bytes: MARKER,
            });
            sink(TransportOut::WirePart {
                stream: 1,
                payload: false,
                bytes: parts.head.unwrap_or_default(),
            });
        }
        Call::Emit { stream, piece, .. } if piece & wire::E_END != 0 => {
            sink(TransportOut::WireEnd {
                stream,
                how: END_FLUSH,
                arg: END_NO_BODY,
            });
        }
        Call::Ingest([]) => sink(TransportOut::StreamEnd(1)),
        Call::Ingest(bytes) => {
            let body = if let Some(body) = bytes.strip_prefix(&[ANSWER_START]) {
                let mut head = [0_u8; 256];
                let len = {
                    let mut writer = Fixed::new(&mut head);
                    writer
                        .put_pod(tag::H_STATUS, &U32Rec { value: 200, _r: 0 })
                        .expect("the status");
                    writer
                        .put_pair(tag::PAIR, "x-stub", b"yes")
                        .expect("a field");
                    writer.len()
                };
                sink(TransportOut::StreamHead {
                    stream: 1,
                    end_stream: false,
                    head: Records::new(&head[..len]),
                });
                body
            } else {
                bytes
            };
            if !body.is_empty() {
                sink(TransportOut::StreamBody {
                    stream: 1,
                    flags: 0,
                    bytes: body,
                });
            }
        }
        Call::Emit { .. } | Call::Timer => {}
    }
}

fn carrier(carrier: u32) -> NativeCarrier {
    NativeCarrier {
        instance: Arc::from("double"),
        port: Arc::new(Double),
        carrier,
        stall_ms: None,
        messages: false,
        owned_head: Arc::from([]),
    }
}

fn storage() -> busbar_contract::storage::StorageSource {
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    ProcessAdmission::new(1).connection_storage(AdmissionClass::Data)
}

/// A judge that admits one address and remembers what it was asked.
struct Fixed1 {
    addrs: Vec<SocketAddr>,
    asked: Mutex<Vec<(String, u16)>>,
}

impl Admission for Fixed1 {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        _secured: bool,
    ) -> BoxFut<'a, Result<super::super::judge::Route, NeedErr>> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((host.to_owned(), port));
            Ok(super::super::judge::Route {
                addrs: self.addrs.clone(),
                tunnel: None,
            })
        })
    }
}

#[derive(Default)]
struct Got {
    status: u16,
    body: Vec<u8>,
    headers: Vec<(String, Vec<u8>)>,
}

impl Reply for Got {
    fn status(&mut self, status: u16) {
        self.status = status;
    }
    fn body(&mut self, bytes: &[u8]) -> Result<(), NeedErr> {
        self.body.extend_from_slice(bytes);
        Ok(())
    }
    fn header(&mut self, name: &str, value: &[u8]) -> Result<(), NeedErr> {
        self.headers.push((name.to_owned(), value.to_vec()));
        Ok(())
    }
}

fn req<'a>(url: &'a str, headers: &'a [u8]) -> FetchReq<'a> {
    FetchReq {
        instance: 7,
        need: FetchNeed {
            method: "GET",
            url,
            headers: Records::new(headers),
            body: b"",
            max_body: 1 << 20,
            trust: 0,
            cert: None,
            egress: 0,
            status_only: false,
        },
        class: 0,
        waive: false,
        trust: None,
        cert: None,
        max_body: 1 << 20,
        max_headers: 1 << 16,
        timeout: BUDGET,
    }
}

/// The plugin's own request field (`x-plugin: one`), as PAIR records.
fn plugin_fields() -> Vec<u8> {
    let mut bytes = vec![0_u8; 256];
    let len = {
        let mut writer = Fixed::new(&mut bytes);
        writer
            .put_pair(tag::PAIR, "x-plugin", b"one")
            .expect("a field");
        writer.len()
    };
    bytes.truncate(len);
    bytes
}

/// A far end that takes one connection, reads until the request's target has arrived (or the client stops),
/// answers [`ANSWER`] and ends its stream. Yields what it read.
async fn far_end() -> (SocketAddr, tokio::task::JoinHandle<Option<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let far = tokio::spawn(async move {
        tokio::time::timeout(BUDGET, async {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut chunk = [0_u8; 4096];
            while !seen.windows(8).any(|w| w == b"/a/b?x=1") {
                let n = s.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&chunk[..n]);
            }
            s.write_all(&[ANSWER_START]).await.unwrap();
            s.write_all(ANSWER).await.unwrap();
            s.shutdown().await.unwrap();
            seen
        })
        .await
        .ok()
    });
    (addr, far)
}

#[test]
fn the_fixture_emits_one_head_across_separate_body_reads() {
    let mut heads = 0;
    let mut body = Vec::new();
    let mut ends = 0;
    let marker = [ANSWER_START];
    for chunk in [&marker[..], &ANSWER[..4], &ANSWER[4..], &[]] {
        framer(Call::Ingest(chunk), &mut |out| match out {
            TransportOut::StreamHead { .. } => heads += 1,
            TransportOut::StreamBody { bytes, .. } => body.extend_from_slice(bytes),
            TransportOut::StreamEnd(_) => ends += 1,
            _ => panic!("unexpected response record"),
        });
    }
    assert_eq!(heads, 1);
    assert_eq!(body, ANSWER);
    assert_eq!(ends, 1);
}

/// THE RED TEST (CC-44): a FETCH of an `http` URL, once the owner holds its transports, goes through the transport
/// the `http` scheme resolves to: the far end sees that transport's framing, never core's own client's, and the
/// answer is what that transport handed up. The judge is asked once, for the URL's host and port, and nothing is
/// added to the request.
#[tokio::test]
async fn a_fetch_rides_the_admitted_transport_its_scheme_resolves_to() {
    let (addr, far) = far_end().await;
    let io = super::super::net::test_io();
    io.carry_framed(vec![carrier(core_carrier::HTTP)], storage(), framer);
    let judge = Fixed1 {
        addrs: vec![addr],
        asked: Mutex::default(),
    };
    let url = format!("http://127.0.0.1:{}/a/b?x=1", addr.port());
    let fields = plugin_fields();
    let mut got = Got::default();
    let out = fetch(&io, req(&url, &fields), &judge, &mut got).await;
    if out.is_err() {
        far.abort();
        let _ = far.await;
        panic!("the FETCH failed: {out:?}");
    }
    let seen = far.await.unwrap().expect("the fixture timed out");
    assert!(
        seen.starts_with(MARKER),
        "the FETCH did not go through the transport its scheme resolves to: the far end saw {:?}",
        String::from_utf8_lossy(&seen)
    );
    assert_eq!(got.status, 200);
    assert_eq!(got.body, ANSWER);
    assert!(got
        .headers
        .iter()
        .any(|(n, v)| n == "x-stub" && v == b"yes"));
    let sent = String::from_utf8_lossy(&seen).to_ascii_lowercase();
    assert!(sent.contains("/a/b?x=1"), "the target as stated: {sent}");
    assert!(sent.contains("x-plugin"), "the plugin's own field: {sent}");
    for ambient in ["authorization", "cookie", "proxy-authorization"] {
        assert!(!sent.contains(ambient), "{ambient} was added: {sent}");
    }
    assert_eq!(
        *judge.asked.lock().unwrap(),
        vec![("127.0.0.1".to_owned(), addr.port())],
        "the one connection is judged once, for the host and port the URL names"
    );
}

/// Once the owner holds its transports, core has no client of its own to fall back on: a FETCH whose scheme no
/// handed-over transport carries (here only a message carrier was handed over) is refused before the judge is
/// asked and before any dial.
#[tokio::test]
async fn a_fetch_whose_scheme_no_handed_over_transport_carries_is_refused_before_any_dial() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let io = super::super::net::test_io();
    io.carry_framed(
        vec![carrier(core_carrier::FRAMED_DUPLEX)],
        storage(),
        framer,
    );
    let judge = Fixed1 {
        addrs: vec![addr],
        asked: Mutex::default(),
    };
    let url = format!("http://127.0.0.1:{}/a/b?x=1", addr.port());
    let mut got = Got::default();
    let out = fetch(&io, req(&url, &[]), &judge, &mut got).await;
    assert!(
        judge.asked.lock().unwrap().is_empty(),
        "the judge was asked: the FETCH went to a client of core's own"
    );
    assert_eq!(out, Err(NeedErr::Unavailable));
    let accepted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
    assert!(accepted.is_err(), "nothing was dialled");
}

/// C5-TLS-5047 (PT1-NO-DEFER gap 3): a carried FETCH's refused handshake (`carried`, the native dial of
/// `need/exchange.rs`) writes its one `egress.tls_verification_failed` row naming the store that judged
/// the dial, the need network's own: its `outbound.tls.destinations` entry for the host and that entry's
/// anchor, never the process-wide store's.
#[tokio::test]
async fn a_carried_fetch_refused_at_its_handshake_names_the_need_networks_own_store() {
    use busbar_contract::crypto::testing::rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair,
    };
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    crate::conns::egress_audit::capture::ring().await;
    let ca = |n: u32| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(
            busbar_contract::crypto::testing::rcgen::DnType::CommonName,
            format!("carried 5047 root {n}"),
        );
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        (cert, params, key)
    };
    // The operator's anchor for the host, and another root that signs what the far end serves.
    let (anchor, _, _) = ca(1);
    let (_, other_params, other_key) = ca(2);
    let issuer = Issuer::from_params(&other_params, other_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["carried-5047.test".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let server = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![CertificateDer::from(leaf.der().to_vec())],
            PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap(),
        )
    })
    .unwrap();
    // `server_config` returns the frozen `Arc<ServerConfig>`; the acceptor takes exactly that.
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            let _ = acceptor.accept(s).await;
        }
    });

    let cfg = busbar_contract::yaml::from_str(&format!(
        "destinations:\n  - match: carried-5047.test\n    trust_anchors: [{:?}]\n",
        anchor.pem()
    ))
    .expect("outbound.tls parses");
    let trust = Arc::new(
        crate::tls::store::TrustStore::build(&cfg, std::time::SystemTime::now(), &|_| None)
            .expect("the operator's store"),
    );
    let io = super::super::network::BootstrapConnector::new(super::super::network::NetworkInputs {
        runtime: tokio::runtime::Handle::current(),
        guard: crate::guard::Guard::default().freeze(),
        resolver: Arc::new(crate::guard::SystemResolver),
        trust,
        proxy: None,
        resolution: busbar_kernel::config::tls::ProxyResolution::Local,
        observations: Arc::default(),
    })
    .io();
    io.carry_framed(vec![carrier(core_carrier::HTTP)], storage(), framer);
    let judge = Fixed1 {
        addrs: vec![addr],
        asked: Mutex::default(),
    };
    let url = format!("https://carried-5047.test:{}/a/b?x=1", addr.port());
    let mut got = Got::default();
    let out = fetch(&io, req(&url, &[]), &judge, &mut got).await;
    assert_eq!(
        out,
        Err(NeedErr::Tls),
        "another root's certificate is refused"
    );

    let host = format!("carried-5047.test:{}", addr.port());
    let fingerprint = format!(
        "sha256:{}",
        busbar_contract::crypto::sha256(anchor.der().as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let rows = crate::conns::egress_audit::capture::rows(&host).await;
    assert_eq!(rows.len(), 1, "one durable row for {host}: {rows:?}");
    assert_eq!(
        rows[0].resource,
        format!(
            "dest:{host}:trigger=unknown_issuer:matched=carried-5047.test:anchors={fingerprint}:suppressed=0"
        ),
        "the row names the store that judged the dial"
    );
}
