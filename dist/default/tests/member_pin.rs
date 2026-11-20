// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A PINNED MEMBER'S CLIENT IDENTITY, END TO END THROUGH THE LINKED HTTP IMAGE (PROOF-072, LEDGER S-R6): a plane's
//! member registrations are split from its config by core (`busbar_kernel::upstreams::declared`), composed into the
//! seat's pool with each registration's `tls.client_identity` (a secret reference) resolved through the process's
//! secret custody (`SeatPool::presenting`, as the root composes a seat), and each member's anchors, exactly as
//! composed, are sealed on the connector for its need as the root's seat egress does
//! (`PollConns::anchor(owner, need, provider, base_url, anchors)`). The connector's HTTP carrier is the default
//! distribution's own http image, and the far end is a real mutual-TLS server that asks every client for a
//! certificate under its own client root and refuses a client that presents none.
//!
//! The peer key pin, the unrooted self-signed leaf and the CA served as a leaf (LEDGER S-R3, S-R4, S-R5) are proven
//! on this same path in `native_registration_tls.rs`; every member here is also pinned and rooted, so the identity
//! is checked on top of the pin, never instead of it.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use busbar_contract::abi::host::conn::connector::{DIRECTION_OUTBOUND, EGRESS_DEFAULT, KEEP_NAMED};
use busbar_contract::abi::mechanism::rendering::{ReadBlob, ReadNeed};
use busbar_contract::conn::{
    ConnError, ConnId, Conns, DeclaredConns, InstanceId, OpenDesc, PieceKind, PollConns,
};
use busbar_contract::crypto::testing::rcgen::{
    self, BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PublicKeyData as _,
};
use busbar_contract::json::{json, Value};
use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use busbar_contract::transport::trust::EgressTrust;
use busbar_core_connector::native_dial::NativeCarrier;
use busbar_core_connector::{Connector, Judged, Verdict};
use busbar_kernel::plane_driver::port_egress::SeatPool;
use busbar_plugin_abi::plane::CARRIER_HTTP;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::transport::TransportPort as _;

/// The plane instance the registrations are split for.
const INSTANCE: &str = "p";
/// The registration path the plane declares (member registrations are a map, one name per member).
const MEMBERS: &[&str] = &["/members/*"];

struct Free;

impl StorageAccount for Free {
    fn try_reserve(&self, _: usize) -> Result<(), StorageDenied> {
        Ok(())
    }
    fn release(&self, _: usize) {}
}

/// A certificate and its key.
struct Issued {
    der: Vec<u8>,
    pem: String,
    key_der: Vec<u8>,
    key_pem: String,
    /// `tls.pin_spki`'s spelling of its key: 64 hex digits of the SHA-256 of its SubjectPublicKeyInfo.
    pin_hex: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn issued(cert: &rcgen::Certificate, key: &KeyPair) -> Issued {
    Issued {
        der: cert.der().to_vec(),
        pem: cert.pem(),
        key_der: key.serialize_der(),
        key_pem: key.serialize_pem(),
        pin_hex: hex(&busbar_contract::crypto::sha256(
            &key.subject_public_key_info(),
        )),
    }
}

/// A CA and the leaves it issues.
struct Pki {
    ca: Issued,
    issuer: Issuer<'static, KeyPair>,
}

impl Pki {
    fn new(name: &str) -> Self {
        let key = KeyPair::generate().expect("a CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("the CA");
        let ca = issued(&cert, &key);
        Self {
            ca,
            issuer: Issuer::new(params, key),
        }
    }

    /// A `CA:FALSE` leaf for `san`, with its own subject name.
    fn leaf(&self, san: &str, name: &str) -> Issued {
        let key = KeyPair::generate().expect("a leaf key");
        let mut params = CertificateParams::new(vec![san.to_owned()]).expect("leaf parameters");
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::ExplicitNoCa;
        let cert = params.signed_by(&key, &self.issuer).expect("the leaf");
        issued(&cert, &key)
    }
}

/// Where a registration's identity reference points (a source the custody below stands in for).
const IDENTITY_PATH: &str = "/run/secrets/client.pem";
/// The custody's own refusal text: a resolution that fails names it; the seat's refusal never does.
const UNAVAILABLE: &str = "the source at /run/secrets/client.pem is unavailable";

/// A registration's `tls.client_identity`: a secret reference to one PEM text, the chain and its key.
fn identity_ref() -> Value {
    json!({"module": "file", "settings": {"path": IDENTITY_PATH}})
}

/// A secret custody answering every reference with `leaf`'s PEM chain and key, or, with `None`, refusing in words
/// that name the source.
fn custody(leaf: Option<&Issued>) -> busbar_kernel::config::secret::SecretResolver {
    let held = leaf.map(|leaf| format!("{}{}", leaf.pem, leaf.key_pem));
    busbar_kernel::config::secret::SecretResolver::with_plugin(Box::new(
        move |_: &str, _: &busbar_contract::plugin_settings::Settings| {
            held.clone()
                .map(|text| busbar_contract::Secret::new(text.into_bytes()))
                .ok_or_else(|| UNAVAILABLE.to_owned())
        },
    ))
}

/// The registrations `members` of the plane instance split by core and composed with each `tls.client_identity`
/// resolved through `custody`, as the root composes a seat over its secret custody.
fn compose(
    members: Value,
    custody: &dyn busbar_contract::secret::SecretResolve,
) -> Result<SeatPool, String> {
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &json!({ "members": members }),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .map_err(|refused| refused.join("\n"))?;
    SeatPool::presenting(INSTANCE, &split.definitions, custody)
}

/// What one connection to the mutual far end saw: whether its handshake completed, the client leaf presented in it,
/// and every request byte it was sent.
type Saw = (bool, Option<Vec<u8>>, Vec<u8>);

/// A mutual-TLS far end at `127.0.0.1` serving `leaf` and asking every client for a certificate issued under
/// `clients` (a client presenting none is refused at the handshake): each request head is answered 200 `ok`; each
/// connection reports what it saw when it ends.
fn mutual_far_end(leaf: &Issued, clients: &Pki) -> (SocketAddr, Receiver<Saw>) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            clients.ca.der.clone(),
        ))
        .expect("the client root");
    let verifier = busbar_contract::crypto::tls::client_verifier(Arc::new(roots), |b| b)
        .expect("a client verifier that refuses a certless client");
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_client_cert_verifier(verifier).with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(leaf.der.clone())],
            rustls::pki_types::PrivateKeyDer::try_from(leaf.key_der.clone())
                .expect("the leaf key DER"),
        )
    })
    .expect("the far end's TLS configuration");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the far end");
    let addr = listener.local_addr().expect("its address");
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let config = Arc::clone(&config);
            let tx = tx.clone();
            std::thread::spawn(move || {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
                let Ok(mut session) = rustls::ServerConnection::new(config) else {
                    let _ = tx.send((false, None, Vec::new()));
                    return;
                };
                while session.is_handshaking() {
                    if session.complete_io(&mut conn).is_err() {
                        let _ = tx.send((false, None, Vec::new()));
                        return;
                    }
                }
                let presented = session
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .map(|cert| cert.to_vec());
                let mut tls = rustls::StreamOwned::new(session, conn);
                let mut got = Vec::new();
                let mut chunk = [0_u8; 4096];
                let mut answered = 0;
                loop {
                    let n = match tls.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    got.extend_from_slice(&chunk[..n]);
                    let heads = got.windows(4).filter(|w| *w == b"\r\n\r\n").count();
                    while answered < heads {
                        answered += 1;
                        let _ = tls.write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        );
                        let _ = tls.flush();
                    }
                }
                let _ = tx.send((true, presented, got));
            });
        }
    });
    (addr, rx)
}

fn saw(rx: &Receiver<Saw>) -> Saw {
    rx.recv_timeout(Duration::from_secs(20))
        .expect("the far end reports the connection")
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

/// One plane instance's seat: the connector the root builds (an explicit TLS policy, so a member's own root may be
/// added to it), its HTTP carrier the linked http image, and the registrations' needs declared and anchored as the
/// seat's egress does.
struct Seat {
    owner: InstanceId,
    connector: Connector,
    pool: SeatPool,
    _harness: Harness,
}

/// The registrations `members` (name -> registration) of one plane instance, owned by `owner`; each member named in
/// `identities` has that client identity sealed with its other anchors.
fn seat(owner: u64, members: Value, identities: &[(&str, ClientIdentity)]) -> Seat {
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &json!({ "members": members }),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .expect("the registrations are admitted");
    let pool = SeatPool::of(INSTANCE, &split.definitions).expect("the seat composes");
    let harness = Harness::admit_linked(&busbar_transport_http::PLUGIN, FakeNeeds::new())
        .expect("the linked http image admits");
    let port = harness
        .open_transport("busbar-transport-http", b"{}")
        .expect("the linked http image opens");
    let _ = runtime();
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
        let mut anchors = route.anchors.clone();
        anchors.client_identity = identities
            .iter()
            .find(|(name, _)| *name == &*member.upstream)
            .map(|(_, identity)| identity.clone());
        PollConns::anchor(
            &connector,
            owner,
            route.need,
            &route.provider,
            &route.base_url,
            &anchors,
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

/// How one exchange ended: its status, or the error and the connection's cause text.
#[derive(Debug, PartialEq)]
enum Ended {
    Status(Option<u32>),
    Failed(ConnError, String),
}

impl Seat {
    /// One GET to the registration `name`'s own URL, through its own need and seal, read to its end.
    fn exchange(&self, name: &str) -> Ended {
        let member = self
            .pool
            .members
            .iter()
            .find(|m| &*m.upstream == name)
            .expect("the registration is a member");
        let route = &self.pool.routes[&member.destination];
        runtime().block_on(async {
            let opened = self.connector.open(
                self.owner,
                route.need,
                &OpenDesc {
                    target: &route.base_url,
                    method: b"GET",
                    head_target: b"/agent",
                    timeout_ms: 10_000,
                    member: &route.provider,
                    ..OpenDesc::default()
                },
            );
            let conn = match opened {
                Ok(conn) => conn,
                Err(error) => return Ended::Failed(error, String::new()),
            };
            let ended = self.read(conn).await;
            let _ = self.connector.close(self.owner, conn);
            ended
        })
    }

    async fn read(&self, conn: ConnId) -> Ended {
        let mut buf = vec![0_u8; 16 * 1024];
        let mut status = None;
        loop {
            let piece = tokio::time::timeout(
                Duration::from_secs(20),
                std::future::poll_fn(|cx| self.connector.poll_read(self.owner, conn, cx, &mut buf)),
            )
            .await
            .expect("an answer or an error within 20 s");
            match piece {
                Err(error) => {
                    let cause = DeclaredConns::cause(&self.connector, self.owner, conn)
                        .map(|c| c.text)
                        .unwrap_or_default();
                    return Ended::Failed(error, cause);
                }
                Ok(piece) => match piece.kind {
                    PieceKind::Fields if status.is_none() => status = piece.status_code,
                    PieceKind::Completion => return Ended::Status(status),
                    _ => {}
                },
            }
        }
    }
}

fn url(addr: SocketAddr) -> String {
    format!("https://{addr}/agent")
}

/// LEDGER S-R6: two pinned, rooted members at one mutual-TLS far end. The member holding a client identity presents
/// exactly that certificate, and its request is served; the member holding none presents none (never its
/// neighbour's), the far end refuses it at the handshake, and no request byte reaches it.
#[test]
fn an_mtls_member_pinned_registration_presents_its_client_identity_and_one_with_none_is_refused_by_the_far_end(
) {
    let servers = Pki::new("Server Root");
    let clients = Pki::new("Client Root");
    let leaf = servers.leaf("127.0.0.1", "mutual far end");
    let client = clients.leaf("busbar.client", "busbar client");
    let (addr, rx) = mutual_far_end(&leaf, &clients);
    let tls = json!({"trust": servers.ca.pem.as_str(), "pin_spki": [leaf.pin_hex.as_str()]});
    let seat = seat(
        61,
        json!({
            "mutual": {"url": url(addr), "tls": tls.clone()},
            "certless": {"url": url(addr), "tls": tls},
        }),
        &[("mutual", identity(&client))],
    );

    match seat.exchange("certless") {
        Ended::Failed(_, cause) => assert!(
            cause.contains("CertificateRequired"),
            "the far end's refusal is the cause, in words: {cause}"
        ),
        other => {
            panic!("a member presenting no identity is refused by a mutual far end: {other:?}")
        }
    }
    let (completed, presented, bytes) = saw(&rx);
    assert!(!completed, "the far end refused the handshake");
    assert!(presented.is_none(), "no identity was presented");
    assert!(
        bytes.is_empty(),
        "no request byte reached the far end: {bytes:?}"
    );

    assert_eq!(
        seat.exchange("mutual"),
        Ended::Status(Some(200)),
        "the member presenting its identity is served"
    );
    let (completed, presented, bytes) = saw(&rx);
    assert!(completed, "the mutual handshake completed");
    assert_eq!(
        presented.as_deref(),
        Some(client.der.as_slice()),
        "the far end saw exactly the member's own client certificate"
    );
    assert!(bytes.starts_with(b"GET /agent "), "{bytes:?}");
}

/// The identity rides on top of the pin, never instead of it: a member holding a valid client identity whose pin
/// names another key is refused by the pin before any request byte is written, and the mutual far end never serves
/// it.
#[test]
fn a_member_pin_naming_another_key_refuses_the_far_end_even_with_a_client_identity() {
    let servers = Pki::new("Server Root");
    let clients = Pki::new("Client Root");
    let leaf = servers.leaf("127.0.0.1", "mutual far end");
    let never_served = servers.leaf("127.0.0.1", "never served");
    let client = clients.leaf("busbar.client", "busbar client");
    let (addr, rx) = mutual_far_end(&leaf, &clients);
    let seat = seat(
        62,
        json!({"mispinned": {"url": url(addr), "tls": {
            "trust": servers.ca.pem.as_str(),
            "pin_spki": [never_served.pin_hex.as_str()],
        }}}),
        &[("mispinned", identity(&client))],
    );

    match seat.exchange("mispinned") {
        Ended::Failed(_, cause) => assert_eq!(
            cause, "the far end's key does not match the destination's pinned key",
            "the pin refused it"
        ),
        other => panic!("a far end serving another key is refused: {other:?}"),
    }
    let (_, _, bytes) = saw(&rx);
    assert!(
        bytes.is_empty(),
        "no request byte reached the far end: {bytes:?}"
    );
}

/// A registration naming a `tls.client_identity` is refused whole when the seat composes, naming the member and the
/// key: the seat never composes a member whose configured identity it would not present (never silently dropped).
#[test]
fn a_member_pin_registration_naming_a_client_identity_is_refused_whole_never_dropped() {
    let pki = Pki::new("Member Root");
    let leaf = pki.leaf("member.example", "member leaf");
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &json!({"members": {"member": {"url": "https://member.example/", "tls": {
            "trust": pki.ca.pem.as_str(),
            "pin_spki": [leaf.pin_hex.as_str()],
            "client_identity": {"module": "file", "settings": {"path": "/run/secrets/client.pem"}},
        }}}}),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .expect("the registration is admitted: its identity is a secret reference");
    let why = SeatPool::of(INSTANCE, &split.definitions)
        .err()
        .expect("a member whose identity the seat cannot present is refused");
    assert!(why.contains("upstreams.member"), "{why}");
    assert!(why.contains("tls.client_identity"), "{why}");
    assert!(!why.contains("/run/secrets/client.pem"), "{why}");
}
