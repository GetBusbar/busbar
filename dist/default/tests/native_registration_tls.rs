// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A NATIVE REGISTRATION'S TLS, END TO END (P095-13, PROOF-093-G:58..66, SECURITY-OWED rows 4..8): a plane's member
//! registration is split from its config by core (`busbar_kernel::upstreams::declared`, as the root's MIN-3 boot
//! does), composed into the seat's pool (`SeatMemberSet::of`), and its route's anchors are sealed on the connector for
//! the member's need exactly as the root's seat egress does (`plane_seats::egress_of`: `anchor(owner, need,
//! provider, base_url, anchors)`). The connector is handed the default distribution's own http image as its HTTP
//! carrier (as the root does at boot) and dials a real TLS far end that reports, per connection, whether a
//! handshake completed and every request byte it was sent.
//!
//! The registration grammar is the native one (`tls: {pin_spki, trust, client_identity}`): `tls.trust` is the
//! member's own root (the former `tls.ca_cert_pem`), `tls.pin_spki` the far end's key pin (the former
//! `pin: {mechanism: cert_spki}`).

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use busbar_contract::conn::codes::{DIRECTION_OUTBOUND, EGRESS_DEFAULT, KEEP_NAMED};
use busbar_contract::conn::{
    ConnError, ConnId, Conns, DeclaredConns, InstanceId, OpenDesc, PieceKind, PollConns,
};
use busbar_contract::crypto::testing::rcgen::{
    self, BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, PublicKeyData as _,
};
use busbar_contract::json::{json, Value};
use busbar_contract::rendering::{ReadBlob, ReadNeed};
use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use busbar_contract::transport::trust::EgressTrust;
use busbar_core_connector::native_dial::NativeCarrier;
use busbar_core_connector::{Connector, Judged, Verdict};
use busbar_kernel::plane_driver::port_egress::SeatMemberSet;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::plane::core_carrier;

/// The plane instance the registrations are split for.
const INSTANCE: &str = "p";
/// The registration path the plane declares (member registrations are a map, one name per member).
const MEMBERS: &[&str] = &["/members/*"];
/// The native pin refusal (`native_dial.rs` `finish_handshake`).
const PIN_REFUSED: &str = "the far end's key does not match the destination's pinned key";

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

/// A self-signed certificate for `127.0.0.1`, its own issuer under its own name: a leaf (`CA:FALSE`) or, with
/// `ca`, a CA certificate (`CA:TRUE`) served as if it were one.
fn self_signed(name: &str, ca: bool) -> Issued {
    let key = KeyPair::generate().expect("a key");
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("parameters");
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = if ca {
        IsCa::Ca(BasicConstraints::Unconstrained)
    } else {
        IsCa::ExplicitNoCa
    };
    let cert = params.self_signed(&key).expect("the certificate");
    issued(&cert, &key)
}

/// What one connection to the far end saw: whether its handshake completed, and every request byte it was sent.
type Saw = (bool, Vec<u8>);

/// What one connection to a far end saw: whether its handshake completed, the client leaf presented in it, and
/// every request byte it was sent.
type Seen = (bool, Option<Vec<u8>>, Vec<u8>);

/// A TLS far end at `127.0.0.1` serving `leaf`: each request head is answered 200 `ok`; each connection reports
/// what it saw when it ends.
fn far_end(leaf: &Issued) -> (SocketAddr, Receiver<Seen>) {
    let config = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(leaf.der.clone())],
            rustls::pki_types::PrivateKeyDer::try_from(leaf.key_der.clone())
                .expect("the leaf key DER"),
        )
    })
    .expect("the far end's TLS configuration");
    listen(config)
}

/// A mutual-TLS far end at `127.0.0.1` serving `leaf` and REQUIRING of every client a certificate issued under
/// `clients` (a client presenting none is refused at the handshake).
fn mutual_far_end(leaf: &Issued, clients: &Pki) -> (SocketAddr, Receiver<Seen>) {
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
    listen(config)
}

/// Serve `config` at `127.0.0.1`: each request head is answered 200 `ok`; each connection reports what it saw
/// when it ends.
fn listen(config: Arc<rustls::ServerConfig>) -> (SocketAddr, Receiver<Seen>) {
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

fn seen(rx: &Receiver<Seen>) -> Seen {
    rx.recv_timeout(Duration::from_secs(20))
        .expect("the far end reports the connection")
}

fn saw(rx: &Receiver<Seen>) -> Saw {
    let (completed, _, bytes) = seen(rx);
    (completed, bytes)
}

fn loopback(target: &str, _: u32, _: Judged) -> Option<Result<SocketAddr, Verdict>> {
    Some(
        target
            .parse::<SocketAddr>()
            .ok()
            .filter(|address| address.ip().is_loopback())
            .ok_or(busbar_contract::services::codes::service::DEST_UNRESOLVABLE),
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
    pool: SeatMemberSet,
    _harness: Harness,
}

/// The registrations `members` (name -> registration) of one plane instance, owned by `owner`.
fn sj(v: &Value) -> busbar_contract::secure::SecureJson {
    busbar_contract::secure::SecureJson::from_value(v).expect("the settings tree fits")
}

fn seat(owner: u64, members: Value) -> Seat {
    seat_of(owner, compose(members).expect("the seat composes"))
}

/// The seat of the composed `pool`, owned by `owner`.
fn seat_of(owner: u64, pool: SeatMemberSet) -> Seat {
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
                carrier: core_carrier::HTTP,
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
                        .map(|c| c.text.into_owned())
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

/// SECURITY-OWED row 4: a native registration's configured peer key pin refuses a far end serving another key, and
/// no request byte reaches it; the registration pinned to the key the far end serves reaches it.
#[test]
fn a_registrations_peer_key_pin_refuses_a_far_end_serving_another_key_and_reaches_its_own() {
    let pki = Pki::new("Pin Root");
    let leaf = pki.leaf("127.0.0.1", "pinned far end");
    let never_served = pki.leaf("127.0.0.1", "never served");
    let (addr, rx) = far_end(&leaf);
    let seat = seat(
        41,
        json!({
            "pinned": {"url": url(addr), "tls": {"trust": pki.ca.pem.as_str(), "pin_spki": [leaf.pin_hex.as_str()]}},
            "mispinned": {"url": url(addr), "tls": {"trust": pki.ca.pem.as_str(), "pin_spki": [never_served.pin_hex.as_str()]}},
        }),
    );

    assert_eq!(
        seat.exchange("pinned"),
        Ended::Status(Some(200)),
        "the registration pinned to the far end's key reaches it"
    );
    let (completed, bytes) = saw(&rx);
    assert!(
        completed && bytes.starts_with(b"GET /agent "),
        "{completed} {bytes:?}"
    );

    match seat.exchange("mispinned") {
        Ended::Failed(_, cause) => assert_eq!(cause, PIN_REFUSED, "the pin refused it"),
        other => panic!("a far end serving another key is refused: {other:?}"),
    }
    let (_, bytes) = saw(&rx);
    assert!(
        bytes.is_empty(),
        "no request byte reached the far end: {bytes:?}"
    );
}

/// SECURITY-OWED row 5: a pin is checked on top of the chain, not instead of it. A pinned self-signed `CA:FALSE`
/// leaf whose registration names no member root is refused for its chain, and the cause says so in words.
#[test]
fn a_pinned_self_signed_leaf_with_no_member_root_is_refused_for_its_chain_in_words() {
    let leaf = self_signed("unrooted far end", false);
    let (addr, rx) = far_end(&leaf);
    let seat = seat(
        43,
        json!({"unrooted": {"url": url(addr), "tls": {"pin_spki": [leaf.pin_hex.as_str()]}}}),
    );
    let Ended::Failed(_, cause) = seat.exchange("unrooted") else {
        panic!("an unrooted self-signed leaf is refused");
    };
    let unknown = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
    assert!(cause.starts_with(&unknown.to_string()), "{cause}");
    assert!(cause.contains("does not chain"), "{cause}");
    let (completed, bytes) = saw(&rx);
    assert!(!completed && bytes.is_empty(), "no request byte was sent");
}

/// SECURITY-OWED row 6: a self-signed `CA:TRUE` certificate served as the far end's own leaf, configured as the
/// registration's member root and pinned, is refused, and the cause asks for a `CA:FALSE` leaf.
#[test]
fn a_ca_certificate_served_as_its_own_leaf_is_refused_with_a_ca_false_remedy() {
    let leaf = self_signed("ca as its own leaf", true);
    let (addr, rx) = far_end(&leaf);
    let seat = seat(
        44,
        json!({"ca-leaf": {"url": url(addr), "tls": {"trust": leaf.pem.as_str(), "pin_spki": [leaf.pin_hex.as_str()]}}}),
    );
    let Ended::Failed(_, cause) = seat.exchange("ca-leaf") else {
        panic!("a CA served as its own leaf is refused");
    };
    assert!(cause.contains("CA:FALSE"), "{cause}");
    let (completed, bytes) = saw(&rx);
    assert!(!completed && bytes.is_empty(), "no request byte was sent");
}

/// The documented self-signed recipe (docs/mcp.md "A self-signed upstream"), and the pin still narrows it: a
/// self-signed `CA:FALSE` leaf configured as the registration's member root is reached under a pin naming its key,
/// and refused with exactly the pin's refusal, no request byte sent, under a pin naming another key.
#[test]
fn a_self_signed_leaf_as_its_member_root_is_reached_under_its_pin_and_refused_under_another() {
    let leaf = self_signed("self-signed far end", false);
    let other = self_signed("another key", false);
    let (addr, rx) = far_end(&leaf);
    let seat = seat(
        45,
        json!({
            "rooted": {"url": url(addr), "tls": {"trust": leaf.pem.as_str(), "pin_spki": [leaf.pin_hex.as_str()]}},
            "rooted-mispinned": {"url": url(addr), "tls": {"trust": leaf.pem.as_str(), "pin_spki": [other.pin_hex.as_str()]}},
        }),
    );

    match seat.exchange("rooted-mispinned") {
        Ended::Failed(_, cause) => assert_eq!(cause, PIN_REFUSED),
        other => panic!("another key's pin is refused: {other:?}"),
    }
    let (_, bytes) = saw(&rx);
    assert!(
        bytes.is_empty(),
        "no request byte reached the far end: {bytes:?}"
    );

    assert_eq!(
        seat.exchange("rooted"),
        Ended::Status(Some(200)),
        "the documented recipe is reached"
    );
    let (completed, bytes) = saw(&rx);
    assert!(completed && bytes.starts_with(b"GET /agent "), "{bytes:?}");
}

/// The registrations `members` split for the plane: Ok(the composed seat pool) or every refusal, joined.
fn compose(members: Value) -> Result<SeatMemberSet, String> {
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &sj(&json!({ "members": members })),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .map_err(|refused| refused.join("\n"))?;
    SeatMemberSet::of(INSTANCE, &split.definitions)
}

/// The registrations `members` split for the plane and composed with each `tls.client_identity` resolved through
/// `custody`, as the root composes a seat over its secret custody.
fn compose_with(
    members: Value,
    custody: &dyn busbar_contract::secret::SecretResolve,
) -> Result<SeatMemberSet, String> {
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &sj(&json!({ "members": members })),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .map_err(|refused| refused.join("\n"))?;
    SeatMemberSet::presenting(INSTANCE, &split.definitions, custody)
}

/// Where the registrations' identity reference points (a source the custody below stands in for).
const IDENTITY_PATH: &str = "/run/secrets/client.pem";
/// The custody's own refusal text: a resolution that fails names it; the seat's refusal never does.
const UNAVAILABLE: &str = "the source at /run/secrets/client.pem is unavailable";

/// A secret custody answering every reference with `held` (one PEM text), or, with `None`, refusing in words
/// that name the source.
fn custody(held: Option<String>) -> busbar_kernel::config::secret::SecretResolver {
    busbar_kernel::config::secret::SecretResolver::with_scoped_plugin(Box::new(
        move |_: &str,
              _: &busbar_contract::plugin_settings::Settings,
              _: Option<&busbar_contract::config_time::ConfigScope>| {
            held.clone()
                .map(|text| busbar_contract::Secret::new(text.into_bytes()))
                .ok_or_else(|| busbar_contract::secret::SecretRefused {
                    error_kind: busbar_contract::secret::codes::ERROR_KIND_INTERNAL,
                    text: UNAVAILABLE.to_owned(),
                })
        },
    ))
}

/// A registration's `tls.client_identity`: a secret reference to one PEM text, the chain and its key.
fn identity_ref() -> Value {
    json!({"module": "file", "settings": {"path": IDENTITY_PATH}})
}

fn only_anchors(pool: &SeatMemberSet) -> &busbar_contract::transport::trust::Anchors {
    &pool
        .routes
        .values()
        .next()
        .expect("the registration's route")
        .anchors
}

/// A registration's `tls.trust` (its member root) is validated as a trust anchor: a CA is taken whole; empty text,
/// non-certificate text, a private key, a number, an identity nested inside it, a bare text where the TLS map
/// belongs, and a leaf another CA issued are each refused naming the member, never repeating key material or the
/// nested identity's values.
#[test]
fn structured_member_tls_validates_certificates_and_does_not_accept_nested_identity() {
    let pki = Pki::new("Member Root");
    let leaf = pki.leaf("member.example", "member leaf");
    let at = format!("{INSTANCE}/members/member");
    let rooted = compose(
        json!({"member": {"url": "https://member.example/", "tls": {"trust": pki.ca.pem.as_str()}}}),
    )
    .expect("a CA is the member's root");
    assert_eq!(
        only_anchors(&rooted).extra_anchors,
        vec![pki.ca.der.clone()]
    );

    let key_body = leaf
        .key_pem
        .lines()
        .nth(1)
        .expect("the key's first base64 line")
        .to_owned();
    for tls in [
        json!({"trust": ""}),
        json!({"trust": "not certificate material"}),
        json!({"trust": leaf.key_pem.as_str()}),
        json!({"trust": 123}),
        json!({"trust": {"cert": "hidden", "key": "hidden"}}),
        json!({"trust": leaf.pem.as_str()}),
        json!("not a bundle"),
    ] {
        let why = compose(json!({"member": {"url": "https://member.example/", "tls": tls}}))
            .err()
            .unwrap_or_else(|| panic!("refused: {tls:?}"));
        assert!(why.contains(&at), "the member is named: {why}");
        assert!(
            !why.contains("PRIVATE KEY") && !why.contains(&key_body),
            "{why}"
        );
        assert!(!why.contains("hidden"), "{why}");
    }
    for member in [
        json!({"url": "https://member.example/"}),
        json!({"url": "https://member.example/", "tls": {}}),
    ] {
        let pool = compose(json!({ "member": member })).expect("no TLS is no anchor");
        assert!(only_anchors(&pool).extra_anchors.is_empty());
    }
}

/// TLS-shaped data a registration carries outside core's `tls` key (the former legacy identity selector: an
/// identity and a CA bundle at the member's own level, for the plane) is never read as core's: the route seals no
/// extra anchor, no client identity and no pin, and the plane's own keys stay in its bag as written.
#[test]
fn legacy_identity_selector_does_not_parse_member_tls_bundle() {
    let member = json!({
        "url": "https://member.example/",
        "client_identity": {"cert": "plane-cert", "key": "plane-key"},
        "ca_cert_pem": "malformed",
    });
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &sj(&json!({"members": {"member": member.clone()}})),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .expect("plane-owned keys are not core's to judge");
    let pool = SeatMemberSet::of(INSTANCE, &split.definitions).expect("the seat composes");
    let anchors = only_anchors(&pool);
    assert!(anchors.extra_anchors.is_empty());
    assert!(anchors.client_identity.is_none());
    assert!(anchors.key_pin.is_none());
    assert!(
        split
            .visible_bag
            .pointer("/members/member/client_identity")
            .is_some_and(|v| v.same_value(&member["client_identity"])),
        "the plane's own identity text is left to the plane"
    );
    assert!(split
        .visible_bag
        .pointer("/members/member/ca_cert_pem")
        .is_some_and(|v| v.same_value(&member["ca_cert_pem"])));
}

/// An identity is a whole thing: a registration whose `tls.client_identity` names only a key (no certificate) does
/// not compose, the refusal names the member's `tls.client_identity`, and it never repeats the key's text.
#[test]
fn structured_tls_preserves_sibling_identity_requirements() {
    let at = format!("{INSTANCE}/members/member");
    let why = compose(json!({"member": {
        "url": "https://member.example/",
        "tls": {"client_identity": {"key": "secret-key"}},
    }}))
    .err()
    .expect("an identity without its certificate is refused");
    assert!(why.contains("client_identity"), "{why}");
    assert!(
        why.contains(&at) || why.contains("upstreams.member"),
        "{why}"
    );
    assert!(!why.contains("secret-key"), "{why}");
}

/// SECURITY-OWED row 8: a configuration candidate whose selected registration carries a bad `tls.trust` is refused
/// when it is split, before any seat is composed or any instance applied; TLS-shaped data in a section the plane
/// does not declare as registrations is not reinterpreted: it stays in the plane's bag as written and makes no
/// member.
#[test]
fn member_tls_rules_reject_candidate_before_apply_and_ignore_unselected_sections() {
    let candidate = json!({
        "members": {"member": {"url": "https://member.example/", "tls": {"trust": "invalid"}}},
    });
    let refused = busbar_kernel::upstreams::declared(
        INSTANCE,
        &sj(&candidate),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .err()
    .expect("the candidate is refused before apply")
    .join("\n");
    assert!(refused.contains("tls.trust"), "{refused}");

    let unselected = json!({
        "members": {},
        "elsewhere": {"x": {"url": "https://x.example/", "tls": {"trust": "invalid"}}},
    });
    let split = busbar_kernel::upstreams::declared(
        INSTANCE,
        &sj(&unselected),
        MEMBERS,
        &busbar_kernel::plugin_config::upstream_anchor,
    )
    .expect("an unselected section is not judged");
    assert_eq!(split.definitions.len(), 0, "it makes no member");
    assert!(
        split
            .visible_bag
            .pointer("/elsewhere")
            .is_some_and(|v| v.same_value(&unselected["elsewhere"])),
        "it stays in the plane's bag as written"
    );
}

/// PROOF-093-G:59 (SECURITY-OWED row 7, LEDGER S-R6 registration half): two rooted registrations at one far end
/// that REQUIRES a client certificate. The registration naming a `tls.client_identity` (a secret reference to its
/// PEM chain and key, resolved through custody when the seat composes) carries that identity in its route's
/// anchors, presents exactly that certificate, and is served; the registration naming none presents none (never
/// its neighbour's), the far end refuses it at the handshake, and no request byte reaches it.
#[test]
fn an_mtls_registration_presents_its_client_identity_and_one_with_none_is_refused_by_the_far_end() {
    let servers = Pki::new("Server Root");
    let clients = Pki::new("Client Root");
    let leaf = servers.leaf("127.0.0.1", "mutual far end");
    let client = clients.leaf("busbar.client", "busbar client");
    let (addr, rx) = mutual_far_end(&leaf, &clients);
    let pool = compose_with(
        json!({
            "mutual": {"url": url(addr), "tls": {"trust": servers.ca.pem.as_str(), "client_identity": identity_ref()}},
            "certless": {"url": url(addr), "tls": {"trust": servers.ca.pem.as_str()}},
        }),
        &custody(Some(format!("{}{}", client.pem, client.key_pem))),
    )
    .expect("a registration whose identity resolves composes");
    let anchors_of = |name: &str| {
        let member = pool
            .members
            .iter()
            .find(|m| &*m.upstream == name)
            .expect("the registration is a member");
        pool.routes[&member.destination].anchors.clone()
    };
    let mutual = anchors_of("mutual")
        .client_identity
        .expect("the resolved identity rides the route's anchors");
    assert_eq!(mutual.cert_chain, vec![client.der.clone()]);
    assert!(
        mutual.private_key == busbar_contract::Secret::new(client.key_der.clone()),
        "the identity's key is the key the PEM holds"
    );
    assert!(anchors_of("certless").client_identity.is_none());
    let seat = seat_of(59, pool);

    match seat.exchange("certless") {
        Ended::Failed(_, cause) => assert!(
            cause.contains("CertificateRequired"),
            "the far end's refusal is the cause, in words: {cause}"
        ),
        other => panic!(
            "a registration presenting no identity is refused by a mutual far end: {other:?}"
        ),
    }
    let (completed, presented, bytes) = seen(&rx);
    assert!(!completed, "the far end refused the handshake");
    assert!(presented.is_none(), "no identity was presented");
    assert!(
        bytes.is_empty(),
        "no request byte reached the far end: {bytes:?}"
    );

    assert_eq!(
        seat.exchange("mutual"),
        Ended::Status(Some(200)),
        "the registration presenting its identity is served"
    );
    let (completed, presented, bytes) = seen(&rx);
    assert!(completed, "the mutual handshake completed");
    assert_eq!(
        presented.as_deref(),
        Some(client.der.as_slice()),
        "the far end saw exactly the registration's own client certificate"
    );
    assert!(bytes.starts_with(b"GET /agent "), "{bytes:?}");
}

/// A registration's bad `tls.client_identity` refuses the seat when it composes (the root composes every seat at
/// boot, so the boot is refused): a certificate with no key, a key with no certificate, text that is not PEM, a
/// malformed key section, and a reference custody cannot resolve. Each refusal names the member's
/// `tls.client_identity` and never repeats a byte of the material, the reference's source, or custody's own text.
#[test]
fn a_registrations_bad_client_identity_refuses_the_seat_naming_it_never_echoing_its_material() {
    let clients = Pki::new("Client Root");
    let client = clients.leaf("busbar.client", "busbar client");
    let key_body = client
        .key_pem
        .lines()
        .nth(1)
        .expect("the key's first base64 line")
        .to_owned();
    let cert_body = client
        .pem
        .lines()
        .nth(1)
        .expect("the certificate's first base64 line")
        .to_owned();
    let members = json!({"member": {
        "url": "https://member.example/",
        "tls": {"client_identity": identity_ref()},
    }});
    for held in [
        Some(client.pem.clone()),
        Some(client.key_pem.clone()),
        Some(format!("not pem at all {key_body}")),
        Some(format!(
            "{}-----BEGIN PRIVATE KEY-----\n{key_body}!!\n-----END PRIVATE KEY-----\n",
            client.pem
        )),
        None,
    ] {
        let why = compose_with(members.clone(), &custody(held))
            .err()
            .expect("a bad identity refuses the seat");
        assert!(
            why.contains("upstreams.member.tls.client_identity"),
            "the member's identity is named: {why}"
        );
        for never in [
            key_body.as_str(),
            cert_body.as_str(),
            "PRIVATE KEY",
            IDENTITY_PATH,
            UNAVAILABLE,
        ] {
            assert!(!why.contains(never), "{never:?} is never echoed: {why}");
        }
    }
}
