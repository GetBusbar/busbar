// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade, against the TLSfuzzer probes transport-http still failed at
//! engine-green 5088c7ac (pipeline 77417, shards 1-4):
//! - test-fallback-scsv "FALLBACK - ...": a hello carrying TLS_FALLBACK_SCSV below the listener's
//!   highest version is inappropriate_fallback (RFC 7507 section 3), before anything else the hello
//!   lacks (upstream's fallback hellos carry no extensions, so no signature_algorithms).
//! - test-tls13-no-unknown-groups "long list of unknown (between 1 and 259)": a hello offering TLS 1.3
//!   and TLS 1.2 may list obsolete_RESERVED groups for TLS 1.2; they are skipped, not refused (only a
//!   TLS 1.3-only hello listing one is illegal_parameter, tls_alerts_b10.rs; tlslite-ng, TLSfuzzer's
//!   reference server, refuses them only "without advertising support for TLS 1.2").
//! - test-tls13-obsolete-curves "secp521r1 in supported_groups and key_share": the listener offers
//!   ECDH P-521, FIPS-approved (SP 800-56A rev3) and served by AWS-LC in and out of its FIPS module
//!   (owner ruling via the architect, 2 Dec: FIPS curves only, so no X448).
//! - test-tls13-keyupdate "multiple KeyUpdate messages" (--coalescing, PM ruling c5a): one KeyUpdate
//!   answers every update_requested read before the next application data record, also when the
//!   answer goes out on the read that asked for it (core-connector answer_read).
//! - test-ecdhe-rsa-key-exchange-with-bad-messages "truncated ecdh_Yc value": a ClientKeyExchange that
//!   does not decode is decode_error, never a close with no alert.

use std::io::{Read, Write};
use std::sync::Arc;

use busbar_contract::crypto::tls;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, ServerConfig, ServerConnection,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

// The fixture leaf is ECDSA P-256.
const ECDSA_P256_SHA256: u16 = 0x0403;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const SECP521R1: u16 = 0x0019;
const X25519: u16 = 0x001d;
const TLS13_AES_128_GCM_SHA256: u16 = 0x1301;

const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_DECODE_ERROR: u8 = 50;
const ALERT_INAPPROPRIATE_FALLBACK: u8 = 86;

/// An uncompressed point on P-256 (the generator).
const P256_POINT: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

/// An uncompressed point on P-521 (the generator, SEC 2 2.6.1).
const P521_POINT: [u8; 133] = [
    0x04, 0x00, 0xc6, 0x85, 0x8e, 0x06, 0xb7, 0x04, 0x04, 0xe9, 0xcd, 0x9e, 0x3e, 0xcb, 0x66, 0x23,
    0x95, 0xb4, 0x42, 0x9c, 0x64, 0x81, 0x39, 0x05, 0x3f, 0xb5, 0x21, 0xf8, 0x28, 0xaf, 0x60, 0x6b,
    0x4d, 0x3d, 0xba, 0xa1, 0x4b, 0x5e, 0x77, 0xef, 0xe7, 0x59, 0x28, 0xfe, 0x1d, 0xc1, 0x27, 0xa2,
    0xff, 0xa8, 0xde, 0x33, 0x48, 0xb3, 0xc1, 0x85, 0x6a, 0x42, 0x9b, 0xf9, 0x7e, 0x7e, 0x31, 0xc2,
    0xe5, 0xbd, 0x66, 0x01, 0x18, 0x39, 0x29, 0x6a, 0x78, 0x9a, 0x3b, 0xc0, 0x04, 0x5c, 0x8a, 0x5f,
    0xb4, 0x2c, 0x7d, 0x1b, 0xd9, 0x98, 0xf5, 0x44, 0x49, 0x57, 0x9b, 0x44, 0x68, 0x17, 0xaf, 0xbd,
    0x17, 0x27, 0x3e, 0x66, 0x2c, 0x97, 0xee, 0x72, 0x99, 0x5e, 0xf4, 0x26, 0x40, 0xc5, 0x50, 0xb9,
    0x01, 0x3f, 0xad, 0x07, 0x61, 0x35, 0x3c, 0x70, 0x86, 0xa2, 0x72, 0xc2, 0x40, 0x88, 0xbe, 0x94,
    0x76, 0x9f, 0xd1, 0x66, 0x50,
];

fn listener() -> Arc<ServerConfig> {
    tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![CertificateDer::from(LEAF), CertificateDer::from(CA)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY)),
        )
    })
    .expect("server config")
}

fn u16s(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn with_len8(body: Vec<u8>) -> Vec<u8> {
    let mut out = vec![u8::try_from(body.len()).expect("short")];
    out.extend(body);
    out
}

fn with_len16(body: Vec<u8>) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("short");
    let mut out = len.to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// A ClientHello at `legacy_version` offering `suites`, with `extensions` (type, body), as one
/// plaintext handshake record; with no extensions it carries no extensions block at all, as
/// tlslite-ng sends a hello whose extensions are None.
fn hello(legacy_version: u16, suites: &[u16], extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = legacy_version.to_be_bytes().to_vec();
    body.extend([0x11; 32]); // random
    body.push(0); // empty legacy_session_id
    body.extend(with_len16(u16s(suites)));
    body.extend([1, 0]); // null compression
    if !extensions.is_empty() {
        let mut ext_bytes = Vec::new();
        for (typ, ext) in extensions {
            ext_bytes.extend(typ.to_be_bytes());
            ext_bytes.extend(with_len16(ext.clone()));
        }
        body.extend(with_len16(ext_bytes));
    }
    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut handshake = vec![1, len[1], len[2], len[3]]; // ClientHello
    handshake.extend(body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend(with_len16(handshake));
    record
}

/// A TLS 1.3 hello (TLS_AES_128_GCM_SHA256, ecdsa_secp256r1_sha256) offering `versions` in
/// supported_versions, with supported_groups `groups` and key shares `shares`.
fn tls13_hello(versions: &[u16], groups: &[u16], shares: &[(u16, &[u8])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (group, key_exchange) in shares {
        list.extend(group.to_be_bytes());
        list.extend(with_len16(key_exchange.to_vec()));
    }
    hello(
        0x0303,
        &[TLS13_AES_128_GCM_SHA256],
        &[
            (0x000d, with_len16(u16s(&[ECDSA_P256_SHA256]))),
            (0x002b, with_len8(u16s(versions))),
            (0x000a, with_len16(u16s(groups))),
            (0x0033, with_len16(list)),
        ],
    )
}

/// Feed `record` to a fresh listener; returns whether it was accepted and what it wrote.
fn feed(record: &[u8]) -> (bool, Vec<u8>) {
    let mut server = ServerConnection::new(listener()).expect("server");
    server.read_tls(&mut &record[..]).expect("read");
    let accepted = server.process_new_packets().is_ok();
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("write");
    }
    (accepted, out)
}

/// The listener answers `record` with exactly one fatal plaintext alert `description`.
fn assert_refused(record: &[u8], description: u8, case: &str) {
    let (accepted, out) = feed(record);
    assert!(!accepted, "{case}: accepted");
    assert_eq!(
        out.len(),
        7,
        "{case}: one alert record only, not {:02x?}",
        &out[..out.len().min(8)]
    );
    assert_eq!(out[0], 0x15, "{case}: an alert record");
    assert_eq!(&out[5..], &[2, description], "{case}: fatal {description}");
}

/// The listener answers `record` with a ServerHello.
fn assert_taken(record: &[u8], case: &str) {
    let (accepted, out) = feed(record);
    assert!(
        accepted,
        "{case}: refused with {:02x?}",
        &out[..out.len().min(8)]
    );
    assert_eq!(out.first(), Some(&0x16), "{case}: a ServerHello record");
}

#[test]
fn a_fallback_hello_is_inappropriate_fallback_before_anything_else_it_lacks() {
    // test-fallback-scsv: TLS_RSA_WITH_AES_128_CBC_SHA, TLS_EMPTY_RENEGOTIATION_INFO_SCSV,
    // TLS_AES_128_GCM_SHA256 and TLS_FALLBACK_SCSV, no extensions, at TLS 1.2, TLS 1.1 and 0x0304.
    for version in [0x0303u16, 0x0302, 0x0304] {
        for scsv_first in [true, false] {
            let suites: &[u16] = if scsv_first {
                &[0x5600, 0x002f, 0x00ff, TLS13_AES_128_GCM_SHA256]
            } else {
                &[0x002f, 0x00ff, TLS13_AES_128_GCM_SHA256, 0x5600]
            };
            assert_refused(
                &hello(version, suites, &[]),
                ALERT_INAPPROPRIATE_FALLBACK,
                &format!("legacy_version {version:04x}, suites {suites:04x?}"),
            );
        }
    }
}

/// test-tls13-no-unknown-groups' first long list: 1..=259 without the listener's own groups.
fn unknown_groups() -> Vec<u16> {
    (1..=259u16)
        .filter(|g| ![SECP256R1, SECP384R1, SECP521R1, X25519].contains(g))
        .collect()
}

#[test]
fn obsolete_groups_in_a_hello_that_also_offers_tls12_are_skipped() {
    let both = [0x0304, 0x0303];
    // "long list of unknown (between 1 and 259)": no group in common, so handshake_failure.
    assert_refused(
        &tls13_hello(&both, &unknown_groups(), &[]),
        ALERT_HANDSHAKE_FAILURE,
        "unknown groups only",
    );
    // "... plus a recognised group": the handshake goes on.
    let mut groups = unknown_groups();
    groups.push(SECP256R1);
    assert_taken(
        &tls13_hello(&both, &groups, &[(SECP256R1, &P256_POINT)]),
        "unknown groups plus secp256r1",
    );
}

#[test]
fn the_listener_takes_secp521r1_key_exchange() {
    // test-tls13-obsolete-curves "secp521r1 in supported_groups and key_share".
    assert_taken(
        &tls13_hello(&[0x0304], &[SECP521R1], &[(SECP521R1, &P521_POINT)]),
        "secp521r1",
    );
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
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn client(
    server: &ServerConfig,
    version: &'static rustls::SupportedProtocolVersion,
) -> ClientConnection {
    let config = ClientConfig::builder_with_provider(server.crypto_provider().clone())
        .with_protocol_versions(&[version])
        .expect("version")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer))
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").expect("name");
    ClientConnection::new(Arc::new(config), name).expect("client")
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

#[test]
fn one_key_update_answers_every_request_read_before_the_next_application_data() {
    let config = listener();
    let mut client = client(&config, &rustls::version::TLS13);
    let mut server = ServerConnection::new(config).expect("server");
    for _ in 0..10 {
        let flight = drain_client(&mut client);
        server.read_tls(&mut &flight[..]).expect("server read");
        server.process_new_packets().expect("server");
        let flight = drain_server(&mut server);
        client.read_tls(&mut &flight[..]).expect("client read");
        client.process_new_packets().expect("client");
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
            break;
        }
    }
    assert!(!server.is_handshaking(), "the handshake finished");
    let tickets = drain_server(&mut server);
    client.read_tls(&mut &tickets[..]).expect("client read");
    client.process_new_packets().expect("client");

    // Three update_requested, each read on its own; after each read the answer is sent at once
    // with a zero-length write (core-connector answer_read). The client reads nothing meanwhile:
    // its requests were in flight.
    let mut answers = Vec::new();
    for _ in 0..3 {
        client.refresh_traffic_keys().expect("request");
        let flight = drain_client(&mut client);
        server.read_tls(&mut &flight[..]).expect("server read");
        server.process_new_packets().expect("server");
        assert_eq!(server.writer().write(&[]).expect("answer"), 0);
        answers.push(drain_server(&mut server));
    }
    assert!(!answers[0].is_empty(), "the first request is answered");
    assert!(
        answers[1].is_empty() && answers[2].is_empty(),
        "the later requests are covered by the first answer: {:?}",
        answers.iter().map(Vec::len).collect::<Vec<_>>()
    );

    server.writer().write_all(b"after").expect("app data");
    let mut wire = answers.concat();
    wire.extend(drain_server(&mut server));
    client.read_tls(&mut &wire[..]).expect("client read");
    client.process_new_packets().expect("client");
    let mut got = Vec::new();
    let _ = client.reader().read_to_end(&mut got);
    assert_eq!(got, b"after");

    // After application data, a new request is answered again.
    client.refresh_traffic_keys().expect("request");
    let flight = drain_client(&mut client);
    server.read_tls(&mut &flight[..]).expect("server read");
    server.process_new_packets().expect("server");
    assert_eq!(server.writer().write(&[]).expect("answer"), 0);
    assert!(
        !drain_server(&mut server).is_empty(),
        "answered after app data"
    );
}

#[test]
fn a_truncated_client_key_exchange_is_decode_error() {
    let config = listener();
    let mut client = client(&config, &rustls::version::TLS12);
    let mut server = ServerConnection::new(config).expect("server");
    // ClientHello, then the server's flight up to ServerHelloDone.
    let flight = drain_client(&mut client);
    server.read_tls(&mut &flight[..]).expect("server read");
    server.process_new_packets().expect("server");
    let flight = drain_server(&mut server);
    client.read_tls(&mut &flight[..]).expect("client read");
    client.process_new_packets().expect("client");
    // The client's ClientKeyExchange is its first record: drop the last byte of the public
    // value, fixing up the handshake and record lengths (TLSfuzzer truncate_handshake(..., 1)).
    let flight = drain_client(&mut client);
    assert_eq!(flight[0], 0x16, "a handshake record");
    let record_len = usize::from(u16::from_be_bytes([flight[3], flight[4]]));
    let mut ckx = flight[..5 + record_len].to_vec();
    assert_eq!(ckx[5], 16, "ClientKeyExchange");
    ckx.pop();
    let hs_len = (u32::from_be_bytes([0, ckx[6], ckx[7], ckx[8]]) - 1).to_be_bytes();
    ckx[6..9].copy_from_slice(&hs_len[1..]);
    let rec_len = u16::try_from(record_len - 1).expect("short").to_be_bytes();
    ckx[3..5].copy_from_slice(&rec_len);

    server.read_tls(&mut &ckx[..]).expect("server read");
    assert!(server.process_new_packets().is_err(), "refused");
    let out = drain_server(&mut server);
    assert_eq!(
        out,
        [0x15, 0x03, 0x03, 0x00, 0x02, 2, ALERT_DECODE_ERROR],
        "one fatal decode_error alert"
    );
}
