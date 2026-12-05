// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Post-quantum TLS key exchange (owner ruling, 4 Dec 2026): the backend offers the ML-KEM hybrids
//! before the classical groups, as a client (every outbound connection: LLM providers, plugins,
//! OIDC) and as a listener, and a peer without them still negotiates a group it has.
//!
//! - Software backend: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, then X25519, P-256,
//!   P-384 and P-521 (most compatible hybrid first: no HelloRetryRequest with almost any server).
//! - FIPS backend (no plain X25519, `supports("TLS_X25519")` is false): SecP256r1MLKEM768,
//!   SecP384r1MLKEM1024, X25519MLKEM768, then P-384 and P-256.
//!
//! The first ClientHello carries a key share for the first group and, as rustls does for a hybrid,
//! one for its classical element; a server with neither answers with a HelloRetryRequest for the
//! first of the client's groups it has.

use std::sync::Arc;

use busbar_contract::crypto::{self, tls};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, HandshakeKind, ServerConfig,
    ServerConnection, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

const X25519MLKEM768: u16 = 0x11ec;
const SECP256R1MLKEM768: u16 = 0x11eb;
const SECP384R1MLKEM1024: u16 = 0x11ed;
const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const SECP521R1: u16 = 0x0019;

const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_KEY_SHARE: u16 = 0x0033;

/// Whether the linked backend is the software one (the FIPS backend refuses plain X25519).
fn software() -> bool {
    crypto::supports("TLS_X25519")
}

/// The backend's key exchange groups, in the order it offers them.
fn expected_groups() -> Vec<u16> {
    if software() {
        vec![
            X25519MLKEM768,
            SECP256R1MLKEM768,
            SECP384R1MLKEM1024,
            X25519,
            SECP256R1,
            SECP384R1,
            SECP521R1,
        ]
    } else {
        vec![
            SECP256R1MLKEM768,
            SECP384R1MLKEM1024,
            X25519MLKEM768,
            SECP384R1,
            SECP256R1,
        ]
    }
}

/// The classical element of the first group, whose share the first ClientHello also carries.
fn first_component() -> u16 {
    if software() {
        X25519
    } else {
        SECP256R1
    }
}

/// The length of a client key share for `group` (draft-ietf-tls-ecdhe-mlkem: classical share plus
/// ML-KEM encapsulation key).
fn client_share_len(group: u16) -> usize {
    match group {
        X25519MLKEM768 => 1184 + 32,
        SECP256R1MLKEM768 => 65 + 1184,
        SECP384R1MLKEM1024 => 97 + 1568,
        X25519 => 32,
        SECP256R1 => 65,
        SECP384R1 => 97,
        SECP521R1 => 133,
        other => panic!("no share length for group {other:04x}"),
    }
}

#[derive(Debug)]
struct AnyServer;

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls::verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        tls::verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // The fixture leaf is ECDSA P-256.
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn chain() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    (
        vec![CertificateDer::from(LEAF), CertificateDer::from(CA)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY)),
    )
}

/// A listener built through the facade.
fn listener() -> Arc<ServerConfig> {
    let (certs, key) = chain();
    tls::server_config(|b| b.with_no_client_auth().with_single_cert(certs, key))
        .expect("server config")
}

/// A client built through the facade (every outbound connection is built this way).
fn facade_client() -> Arc<ClientConfig> {
    tls::client_config(|b| {
        Ok(b.dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyServer))
            .with_no_client_auth())
    })
    .expect("client config")
}

/// The backend's provider with only `groups`, in that order.
fn provider_with(groups: &[u16]) -> Arc<CryptoProvider> {
    let mut provider = CryptoProvider::clone(listener().crypto_provider());
    let all = provider.kx_groups.clone();
    provider.kx_groups = groups
        .iter()
        .map(|want| {
            *all.iter()
                .find(|g| u16::from(g.name()) == *want)
                .unwrap_or_else(|| panic!("the backend has no group {want:04x}"))
        })
        .collect();
    Arc::new(provider)
}

/// A TLS 1.3 server, not the facade's, with only `groups`.
fn peer_server(groups: &[u16]) -> Arc<ServerConfig> {
    let (certs, key) = chain();
    let config = ServerConfig::builder_with_provider(provider_with(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("version")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("peer server");
    Arc::new(config)
}

/// A TLS 1.3 client, not the facade's, with only `groups`.
fn peer_client(groups: &[u16]) -> Arc<ClientConfig> {
    let config = ClientConfig::builder_with_provider(provider_with(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("version")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer))
        .with_no_client_auth();
    Arc::new(config)
}

fn drain_client(client: &mut ClientConnection) -> Vec<u8> {
    let mut out = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut out).expect("client write");
    }
    out
}

fn drain_server(server: &mut ServerConnection) -> Vec<u8> {
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("server write");
    }
    out
}

/// Run a full handshake in memory; returns the negotiated group and the handshake kind, as each
/// side saw them (they must agree).
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    case: &str,
) -> (u16, HandshakeKind) {
    let name = ServerName::try_from("localhost").expect("name");
    let mut client = ClientConnection::new(client, name).expect("client");
    let mut server = ServerConnection::new(server).expect("server");
    for _ in 0..10 {
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        let flight = drain_client(&mut client);
        let mut rd = &flight[..];
        while !rd.is_empty() {
            server.read_tls(&mut rd).expect("server read");
            server
                .process_new_packets()
                .unwrap_or_else(|e| panic!("{case}: server refused: {e}"));
        }
        let flight = drain_server(&mut server);
        let mut rd = &flight[..];
        while !rd.is_empty() {
            client.read_tls(&mut rd).expect("client read");
            client
                .process_new_packets()
                .unwrap_or_else(|e| panic!("{case}: client refused: {e}"));
        }
    }
    assert!(
        !client.is_handshaking() && !server.is_handshaking(),
        "{case}: the handshake finished"
    );
    let group = |g: Option<&'static dyn rustls::crypto::SupportedKxGroup>| {
        u16::from(g.expect("a negotiated group").name())
    };
    let client_group = group(client.negotiated_key_exchange_group());
    let server_group = group(server.negotiated_key_exchange_group());
    assert_eq!(
        client_group, server_group,
        "{case}: both sides agree on the group"
    );
    let kind = client.handshake_kind().expect("handshake kind");
    assert_eq!(
        Some(kind),
        server.handshake_kind(),
        "{case}: both sides agree on the handshake kind"
    );
    (client_group, kind)
}

/// The facade client's first ClientHello: its supported_groups, and its key shares as
/// (group, share length).
fn first_client_hello() -> (Vec<u16>, Vec<(u16, usize)>) {
    let name = ServerName::try_from("localhost").expect("name");
    let mut client = ClientConnection::new(facade_client(), name).expect("client");
    let wire = drain_client(&mut client);
    assert_eq!(wire[0], 0x16, "a handshake record");
    let record_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    assert_eq!(wire.len(), 5 + record_len, "the ClientHello is one record");
    let hs = &wire[5..];
    assert_eq!(hs[0], 1, "a ClientHello");
    let body = &hs[4..];
    let mut at = 2 + 32; // legacy_version, random
    at += 1 + usize::from(body[at]); // legacy_session_id
    at += 2 + usize::from(u16::from_be_bytes([body[at], body[at + 1]])); // cipher_suites
    at += 1 + usize::from(body[at]); // legacy_compression_methods
    let ext_end = at + 2 + usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 2;
    let (mut groups, mut shares) = (None, None);
    while at < ext_end {
        let typ = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        let ext = &body[at + 4..at + 4 + len];
        at += 4 + len;
        match typ {
            EXT_SUPPORTED_GROUPS => {
                groups = Some(
                    ext[2..]
                        .chunks(2)
                        .map(|g| u16::from_be_bytes([g[0], g[1]]))
                        .collect::<Vec<_>>(),
                );
            }
            EXT_KEY_SHARE => {
                let mut list = Vec::new();
                let mut i = 2;
                while i < ext.len() {
                    let group = u16::from_be_bytes([ext[i], ext[i + 1]]);
                    let n = usize::from(u16::from_be_bytes([ext[i + 2], ext[i + 3]]));
                    list.push((group, n));
                    i += 4 + n;
                }
                shares = Some(list);
            }
            _ => {}
        }
    }
    (
        groups.expect("a supported_groups extension"),
        shares.expect("a key_share extension"),
    )
}

#[test]
fn the_client_hello_offers_the_hybrids_first_and_shares_the_first_one() {
    let (groups, shares) = first_client_hello();
    let want = expected_groups();
    assert_eq!(groups, want, "supported_groups: {groups:04x?}");
    let first = want[0];
    assert_eq!(
        shares,
        vec![
            (first, client_share_len(first)),
            (first_component(), client_share_len(first_component())),
        ],
        "key_share: the first group's hybrid share first, then its classical element's: {shares:04x?}"
    );
}

#[test]
fn the_facade_client_and_listener_negotiate_the_first_hybrid_in_one_round_trip() {
    let (group, kind) = handshake(facade_client(), listener(), "facade to facade");
    assert_eq!(group, expected_groups()[0], "negotiated {group:04x}");
    assert_eq!(kind, HandshakeKind::Full, "no HelloRetryRequest");
}

#[test]
fn a_server_without_the_first_hybrid_retries_to_the_next_group() {
    let want = expected_groups();
    let (group, kind) = handshake(facade_client(), peer_server(&want[1..]), "no first hybrid");
    assert_eq!(group, want[1], "negotiated {group:04x}");
    assert_eq!(kind, HandshakeKind::FullWithHelloRetryRequest);
}

#[test]
fn the_facade_client_negotiates_with_a_server_that_has_only_one_group() {
    // Classical-only peers included: the fallback still works. The first group and its classical
    // element have shares in the first ClientHello; every other group takes a HelloRetryRequest.
    let want = expected_groups();
    for &only in &want {
        let case = format!("server with only {only:04x}");
        let (group, kind) = handshake(facade_client(), peer_server(&[only]), &case);
        assert_eq!(group, only, "{case}: negotiated {group:04x}");
        let direct = only == want[0] || only == first_component();
        let expected_kind = if direct {
            HandshakeKind::Full
        } else {
            HandshakeKind::FullWithHelloRetryRequest
        };
        assert_eq!(kind, expected_kind, "{case}");
    }
}

#[test]
fn the_listener_negotiates_with_a_client_that_has_only_one_group_or_only_classical_ones() {
    // Inbound: each hybrid, built here or by rustls, and each classical group alone.
    for &only in &expected_groups() {
        let case = format!("client with only {only:04x}");
        let (group, kind) = handshake(peer_client(&[only]), listener(), &case);
        assert_eq!(group, only, "{case}: negotiated {group:04x}");
        assert_eq!(kind, HandshakeKind::Full, "{case}");
    }
    // A client offering only the classical groups, in the backend's order, gets the first of them.
    let classical: Vec<u16> = expected_groups()
        .into_iter()
        .filter(|g| ![X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024].contains(g))
        .collect();
    let (group, kind) = handshake(peer_client(&classical), listener(), "classical-only client");
    assert_eq!(group, classical[0], "negotiated {group:04x}");
    assert_eq!(kind, HandshakeKind::Full);
}

#[test]
fn the_listener_takes_the_client_group_order() {
    // As a server rustls takes the client's order (the listener's list only filters): a client that
    // puts a classical group before a hybrid gets the classical group, in one round trip.
    let (group, kind) = handshake(
        peer_client(&[SECP384R1, SECP384R1MLKEM1024]),
        listener(),
        "classical first",
    );
    assert_eq!(group, SECP384R1, "negotiated {group:04x}");
    assert_eq!(kind, HandshakeKind::Full);
    let (group, kind) = handshake(
        peer_client(&[SECP384R1MLKEM1024, SECP384R1]),
        listener(),
        "hybrid first",
    );
    assert_eq!(group, SECP384R1MLKEM1024, "negotiated {group:04x}");
    assert_eq!(kind, HandshakeKind::Full);
}

#[test]
fn secp384r1mlkem1024_first_also_shares_its_ecdh_element() {
    // With SecP384r1MLKEM1024 first and P-384 also offered, the first ClientHello carries the P-384
    // element's share (hybrid_component), so a P-384-only server answers it without a
    // HelloRetryRequest and the client completes P-384 from the hybrid's own key exchange
    // (complete_hybrid_component).
    let (group, kind) = handshake(
        peer_client(&[SECP384R1MLKEM1024, SECP384R1]),
        peer_server(&[SECP384R1]),
        "P-384 server",
    );
    assert_eq!(group, SECP384R1, "negotiated {group:04x}");
    assert_eq!(kind, HandshakeKind::Full, "no HelloRetryRequest");
}

/// The backend provider's group `code`.
fn backend_group(code: u16) -> &'static dyn rustls::crypto::SupportedKxGroup {
    *listener()
        .crypto_provider()
        .kx_groups
        .iter()
        .find(|g| u16::from(g.name()) == code)
        .unwrap_or_else(|| panic!("the backend has no group {code:04x}"))
}

#[test]
fn secp384r1mlkem1024_puts_the_ecdh_element_first_in_shares_and_secret() {
    // The composed group against its two halves run on their own (draft-ietf-tls-ecdhe-mlkem), so a
    // layout mistake made on both sides of a self-handshake cannot pass: the client share is the
    // P-384 point (97) then the ML-KEM-1024 encapsulation key (1568), the server share the point
    // then the ciphertext (1568), the secret the ECDH secret (48) then the ML-KEM secret (32).
    let hybrid = backend_group(SECP384R1MLKEM1024);
    let ecdh = backend_group(SECP384R1);
    let mlkem = rustls::crypto::aws_lc_rs::kx_group::MLKEM1024;

    // As a client: the halves answer the hybrid's share.
    let client = hybrid.start().expect("hybrid start");
    assert_eq!(client.group(), rustls::NamedGroup::from(SECP384R1MLKEM1024));
    let share = client.pub_key().to_vec();
    assert_eq!(share.len(), 97 + 1568, "client share length");
    assert_eq!(share[0], 0x04, "an uncompressed P-384 point first");
    let e = ecdh.start_and_complete(&share[..97]).expect("P-384 half");
    let m = mlkem
        .start_and_complete(&share[97..])
        .expect("ML-KEM-1024 half");
    assert_eq!((e.pub_key.len(), m.pub_key.len()), (97, 1568));
    let want = [e.secret.secret_bytes(), m.secret.secret_bytes()].concat();
    assert_eq!(want.len(), 48 + 32);
    let got = client
        .complete(&[e.pub_key.as_slice(), m.pub_key.as_slice()].concat())
        .expect("hybrid complete");
    assert_eq!(got.secret_bytes(), want.as_slice(), "client secret");

    // As a server: the hybrid answers the halves' shares.
    let e = ecdh.start().expect("P-384 start");
    let m = mlkem.start().expect("ML-KEM-1024 start");
    let server = hybrid
        .start_and_complete(&[e.pub_key(), m.pub_key()].concat())
        .expect("hybrid start_and_complete");
    assert_eq!(server.group, rustls::NamedGroup::from(SECP384R1MLKEM1024));
    assert_eq!(server.pub_key.len(), 97 + 1568, "server share length");
    let (pe, pm) = server.pub_key.split_at(97);
    let want = [
        e.complete(pe).expect("P-384 complete").secret_bytes(),
        m.complete(pm).expect("ML-KEM-1024 complete").secret_bytes(),
    ]
    .concat();
    assert_eq!(
        server.secret.secret_bytes(),
        want.as_slice(),
        "server secret"
    );
}

#[test]
fn secp384r1mlkem1024_refuses_malformed_peer_shares() {
    // Each case fails on length or on the P-384 point, in both directions, without a panic.
    let hybrid = backend_group(SECP384R1MLKEM1024);
    let good = hybrid.start().expect("hybrid start").pub_key().to_vec();
    let swapped = [&good[97..], &good[..97]].concat();
    let mut not_a_point = good.clone();
    not_a_point[0] = 0x00;
    let cases = [
        ("empty", Vec::new()),
        ("one byte short", good[..good.len() - 1].to_vec()),
        ("one byte long", [good.as_slice(), &[0u8]].concat()),
        ("halves swapped", swapped),
        ("no P-384 point first", not_a_point),
    ];
    for (case, share) in cases {
        assert!(
            hybrid.start_and_complete(&share).is_err(),
            "the server took a client share: {case}"
        );
        assert!(
            hybrid
                .start()
                .expect("hybrid start")
                .complete(&share)
                .is_err(),
            "the client took a server share: {case}"
        );
    }
}
