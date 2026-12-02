// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade answers, with the alert the RFCs name, the records
//! TLSfuzzer sends it to see refused (transport-http conformance, W-RUSTLS-C):
//! test-certificate-malformed (a zero-length certificate entry), test-tls13-finished-plaintext
//! (a plaintext Finished after protection starts), test-tls13-multiple-ccs-messages (a second
//! dummy change_cipher_spec), and test-ecdhe-rsa-key-exchange-with-bad-messages (ec_point_formats
//! answered in a TLS 1.2 ECDHE ServerHello).

use std::sync::Arc;

use busbar_contract::crypto::tls;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, ServerConfig, ServerConnection,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

const ALERT_DECODE_ERROR: u8 = 50;
const EC_POINT_FORMATS: u16 = 0x000b;
const CCS: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// An uncompressed point on P-256 (the generator).
const P256_POINT: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

/// Asks for a client certificate and never accepts one: the cases here fail before verification.
#[derive(Debug)]
struct RequestsAClientCertificate;

impl ClientCertVerifier for RequestsAClientCertificate {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Err(Error::General(
            "test verifier accepts no certificate".into(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("test verifier accepts no signature".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("test verifier accepts no signature".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn chain_and_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    (
        vec![CertificateDer::from(LEAF), CertificateDer::from(CA)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY)),
    )
}

fn listener() -> Arc<ServerConfig> {
    tls::server_config(|b| {
        let (chain, key) = chain_and_key();
        b.with_no_client_auth().with_single_cert(chain, key)
    })
    .expect("server config")
}

fn listener_requesting_client_certificates() -> Arc<ServerConfig> {
    tls::server_config(|b| {
        let (chain, key) = chain_and_key();
        b.with_client_cert_verifier(Arc::new(RequestsAClientCertificate))
            .with_single_cert(chain, key)
    })
    .expect("server config")
}

fn with_len16(body: Vec<u8>) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("short");
    let mut out = len.to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn with_len24(body: Vec<u8>) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut out = vec![len[1], len[2], len[3]];
    out.extend(body);
    out
}

/// A plaintext handshake record carrying one handshake message of type `typ`.
fn handshake_record(typ: u8, body: Vec<u8>) -> Vec<u8> {
    let mut message = vec![typ];
    message.extend(with_len24(body));
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend(with_len16(message));
    record
}

/// A ClientHello for TLS_AES_128_GCM_SHA256 (TLS 1.3) or, when `tls12`, for
/// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 with extended_master_secret and ec_point_formats.
fn client_hello(tls12: bool) -> Vec<u8> {
    let mut exts: Vec<(u16, Vec<u8>)> = vec![
        (0x000d, with_len16(vec![0x04, 0x03])), // ecdsa_secp256r1_sha256
        (0x000a, with_len16(vec![0x00, 0x17])), // secp256r1
    ];
    let suite = if tls12 {
        exts.push((0x0017, Vec::new())); // extended_master_secret
        exts.push((EC_POINT_FORMATS, vec![1, 0])); // uncompressed
        0xc02b_u16
    } else {
        exts.push((0x002b, vec![2, 0x03, 0x04])); // supported_versions: TLS 1.3
        let mut share = vec![0x00, 0x17];
        share.extend(with_len16(P256_POINT.to_vec()));
        exts.push((0x0033, with_len16(share)));
        0x1301_u16
    };
    let mut ext_bytes = Vec::new();
    for (typ, body) in exts {
        ext_bytes.extend(typ.to_be_bytes());
        ext_bytes.extend(with_len16(body));
    }
    let mut body = vec![0x03, 0x03];
    body.extend([0x11; 32]); // random
    body.push(0); // empty legacy_session_id
    body.extend(with_len16(suite.to_be_bytes().to_vec()));
    body.extend([1, 0]); // null compression
    body.extend(with_len16(ext_bytes));
    handshake_record(1, body)
}

/// Feed `record` to `server`; returns its result and what it wrote.
fn feed(server: &mut ServerConnection, record: &[u8]) -> (Result<(), Error>, Vec<u8>) {
    server.read_tls(&mut &record[..]).expect("read");
    let result = server.process_new_packets().map(|_| ());
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("write");
    }
    (result, out)
}

/// The output ends in one protected alert: an application_data record of 2 alert bytes, the
/// inner content type and a 16-byte AEAD tag.
fn assert_ends_in_protected_alert(out: &[u8], case: &str) {
    assert!(out.len() >= 24, "{case}: {} bytes", out.len());
    assert_eq!(
        &out[out.len() - 24..out.len() - 19],
        &[0x17, 0x03, 0x03, 0x00, 0x13],
        "{case}: no protected alert at the end of {} bytes",
        out.len()
    );
}

#[test]
fn a_tls12_ecdhe_server_hello_answers_ec_point_formats() {
    // RFC 8422 5.2.
    let mut server = ServerConnection::new(listener()).unwrap();
    let (result, out) = feed(&mut server, &client_hello(true));
    result.unwrap();
    assert_eq!(&out[..1], &[0x16]);
    assert_eq!(out[5], 2, "a ServerHello first");
    // record (5) + handshake (4) headers, version (2), random (32), session id, suite (2),
    // compression (1), then the extensions block.
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(out[at]) + 2 + 1;
    let end = at + 2 + usize::from(u16::from_be_bytes([out[at], out[at + 1]]));
    at += 2;
    let mut types = Vec::new();
    while at < end {
        types.push(u16::from_be_bytes([out[at], out[at + 1]]));
        at += 4 + usize::from(u16::from_be_bytes([out[at + 2], out[at + 3]]));
    }
    assert!(types.contains(&EC_POINT_FORMATS), "{types:04x?}");
}

#[test]
fn a_zero_length_client_certificate_entry_is_a_decode_error() {
    // RFC 5246 7.4.2 ASN.1Cert<1..2^24-1>, RFC 8446 6.2 decode_error.
    let empty: &[u8] = &[];
    let cases: [&[&[u8]]; 2] = [&[empty], &[&[0x30, 0x00], empty]];
    for entries in cases {
        let mut server = ServerConnection::new(listener_requesting_client_certificates()).unwrap();
        let (result, _) = feed(&mut server, &client_hello(true));
        result.unwrap();
        let mut list = Vec::new();
        for entry in entries {
            list.extend(with_len24(entry.to_vec()));
        }
        let (result, out) = feed(&mut server, &handshake_record(11, with_len24(list)));
        assert!(result.is_err(), "{entries:02x?}");
        assert_eq!(
            out,
            [0x15, 0x03, 0x03, 0x00, 0x02, 2, ALERT_DECODE_ERROR],
            "{entries:02x?}"
        );
    }
}

#[test]
fn a_plaintext_finished_after_protection_starts_is_an_unexpected_message() {
    // RFC 8446 5.2 (protected records are application_data) and 5 (unexpected record type).
    let mut server = ServerConnection::new(listener()).unwrap();
    let (result, _) = feed(&mut server, &client_hello(false));
    result.unwrap();
    let (result, out) = feed(&mut server, &handshake_record(20, vec![0; 32]));
    let error = result.unwrap_err();
    assert!(
        format!("{error:?}").contains("UnprotectedHandshakeRecord"),
        "{error:?}"
    );
    assert_ends_in_protected_alert(&out, "plaintext Finished");
}

#[test]
fn one_dummy_change_cipher_spec_is_dropped_and_a_second_draws_an_alert() {
    // RFC 8446 appendix D.4 (one dummy CCS per client) and 5 (unexpected_message).
    let mut server = ServerConnection::new(listener()).unwrap();
    let mut wire = client_hello(false);
    wire.extend(CCS);
    let (result, _) = feed(&mut server, &wire);
    result.unwrap();

    let mut server = ServerConnection::new(listener()).unwrap();
    let mut wire = client_hello(false);
    wire.extend(CCS);
    wire.extend(CCS);
    let (result, out) = feed(&mut server, &wire);
    assert!(result.is_err());
    assert_ends_in_protected_alert(&out, "second CCS");
}
