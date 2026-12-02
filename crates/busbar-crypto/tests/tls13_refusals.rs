// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade refuses, before any ServerHello and with the alert RFC 8446
//! names, the TLS 1.3 ClientHellos TLSfuzzer sends it to see them refused (transport-http
//! conformance, W-ENGINE-TLS): test-tls13-legacy-version, test-tls13-pkcs-signature /
//! -rsa-signatures / -eddsa / -ecdsa-support / -signature-algorithms, test-tls13-obsolete-curves
//! (inconsistent extensions) and test-tls13-shuffled-extentions (HRR reversed order). The
//! well-formed hello and an in-order retry still complete.

use std::sync::Arc;

use busbar_contract::crypto::tls;
use rustls::{ServerConfig, ServerConnection};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

// The fixture leaf is ECDSA P-256.
const ECDSA_P256_SHA256: u16 = 0x0403;
const ECDSA_SHA1: u16 = 0x0203;
const RSA_PKCS1_SHA256: u16 = 0x0401;
const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
const SECP256R1: u16 = 0x0017;
const X25519: u16 = 0x001d;

const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_ILLEGAL_PARAMETER: u8 = 47;
const ALERT_PROTOCOL_VERSION: u8 = 70;

/// An uncompressed point on P-256 (the generator).
const P256_POINT: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

/// One secp256r1 key share; and one for x25519, a group the hellos here do not list.
const P256_SHARE: &[(u16, &[u8])] = &[(SECP256R1, &P256_POINT)];
const X25519_SHARE: &[(u16, &[u8])] = &[(X25519, &[0x42; 32])];

fn listener() -> Arc<ServerConfig> {
    tls::server_config(|b| {
        let chain = vec![CertificateDer::from(LEAF), CertificateDer::from(CA)];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY));
        b.with_no_client_auth().with_single_cert(chain, key)
    })
    .expect("server config")
}

fn u16s(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn with_len16(body: Vec<u8>) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("short");
    let mut out = len.to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn ext(typ: u16, body: Vec<u8>) -> (u16, Vec<u8>) {
    (typ, body)
}

/// The hello's parts: legacy_version, signature schemes, supported groups and the key shares
/// (group, point); `reversed` writes the extensions in reverse order.
struct Hello<'a> {
    legacy_version: u16,
    schemes: &'a [u16],
    groups: &'a [u16],
    shares: &'a [(u16, &'a [u8])],
    reversed: bool,
}

impl Hello<'_> {
    const fn new() -> Self {
        Self {
            legacy_version: 0x0303,
            schemes: &[ECDSA_P256_SHA256],
            groups: &[SECP256R1],
            shares: P256_SHARE,
            reversed: false,
        }
    }

    /// The ClientHello as one plaintext handshake record.
    fn record(&self) -> Vec<u8> {
        let mut shares = Vec::new();
        for (group, point) in self.shares {
            shares.extend(group.to_be_bytes());
            shares.extend(with_len16(point.to_vec()));
        }
        let mut exts = vec![
            ext(0x000d, with_len16(u16s(self.schemes))),
            ext(0x000a, with_len16(u16s(self.groups))),
            // supported_versions: TLS 1.3 only
            ext(0x002b, vec![2, 0x03, 0x04]),
            ext(0x0033, with_len16(shares)),
        ];
        if self.reversed {
            exts.reverse();
        }
        let mut ext_bytes = Vec::new();
        for (typ, body) in exts {
            ext_bytes.extend(typ.to_be_bytes());
            ext_bytes.extend(with_len16(body));
        }

        let mut body = self.legacy_version.to_be_bytes().to_vec();
        body.extend([0x11; 32]); // random
        body.push(0); // empty legacy_session_id
        body.extend(with_len16(u16s(&[0x1301]))); // TLS_AES_128_GCM_SHA256
        body.extend([1, 0]); // null compression
        body.extend(with_len16(ext_bytes));

        let len = u32::try_from(body.len()).expect("short").to_be_bytes();
        let mut handshake = vec![1, len[1], len[2], len[3]]; // ClientHello
        handshake.extend(body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend(with_len16(handshake));
        record
    }
}

/// Feed `record` to `server`; returns whether it was accepted and what the server wrote.
fn feed(server: &mut ServerConnection, record: &[u8]) -> (bool, Vec<u8>) {
    server.read_tls(&mut &record[..]).expect("read");
    let accepted = server.process_new_packets().is_ok();
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("write");
    }
    (accepted, out)
}

/// The server's answer is exactly one fatal plaintext alert with `description`: no ServerHello.
fn assert_refused(out: &[u8], description: u8, case: &str) {
    assert_eq!(
        out.first(),
        Some(&0x15),
        "{case}: the server answered {:02x?}, not an alert",
        &out[..out.len().min(8)]
    );
    assert_eq!(out.len(), 7, "{case}: one alert record only: {out:02x?}");
    assert_eq!(&out[5..], &[2, description], "{case}: fatal {description}");
}

#[test]
fn a_well_formed_tls13_hello_gets_a_server_hello() {
    let mut server = ServerConnection::new(listener()).unwrap();
    let (accepted, out) = feed(&mut server, &Hello::new().record());
    assert!(accepted);
    assert_eq!(out.first(), Some(&0x16), "a ServerHello record");
}

#[test]
fn a_legacy_version_at_or_below_ssl3_is_a_protocol_version_alert() {
    // RFC 8446 appendix D.5.
    for legacy_version in [0x0300, 0x0000, 0x0102, 0x0200] {
        let mut server = ServerConnection::new(listener()).unwrap();
        let hello = Hello {
            legacy_version,
            ..Hello::new()
        };
        let (accepted, out) = feed(&mut server, &hello.record());
        assert!(!accepted);
        assert_refused(
            &out,
            ALERT_PROTOCOL_VERSION,
            &format!("{legacy_version:#06x}"),
        );
    }
}

#[test]
fn no_usable_signature_scheme_is_a_handshake_failure_before_the_server_hello() {
    // RFC 8446 4.2.3 / 4.4.3: SHA-1 and PKCS#1 v1.5 never sign a TLS 1.3 CertificateVerify, and
    // an RSA scheme cannot sign with the ECDSA leaf.
    for schemes in [
        &[ECDSA_SHA1][..],
        &[RSA_PKCS1_SHA256][..],
        &[RSA_PSS_RSAE_SHA256][..],
    ] {
        let mut server = ServerConnection::new(listener()).unwrap();
        let hello = Hello {
            schemes,
            ..Hello::new()
        };
        let (accepted, out) = feed(&mut server, &hello.record());
        assert!(!accepted);
        assert_refused(&out, ALERT_HANDSHAKE_FAILURE, &format!("{schemes:04x?}"));
    }
}

#[test]
fn a_key_share_outside_supported_groups_is_an_illegal_parameter() {
    // RFC 8446 4.2.8.
    let mut server = ServerConnection::new(listener()).unwrap();
    let hello = Hello {
        shares: X25519_SHARE,
        ..Hello::new()
    };
    let (accepted, out) = feed(&mut server, &hello.record());
    assert!(!accepted);
    assert_refused(
        &out,
        ALERT_ILLEGAL_PARAMETER,
        "x25519 share, secp256r1 group",
    );
}

/// A first hello with no key share (a HelloRetryRequest answers it), then the retry.
fn retry(reversed: bool) -> (bool, Vec<u8>) {
    let mut server = ServerConnection::new(listener()).unwrap();
    let first = Hello {
        shares: &[],
        ..Hello::new()
    };
    let (accepted, out) = feed(&mut server, &first.record());
    assert!(accepted);
    assert_eq!(out.first(), Some(&0x16), "a HelloRetryRequest");
    let second = Hello {
        reversed,
        ..Hello::new()
    };
    feed(&mut server, &second.record())
}

#[test]
fn an_in_order_retry_completes() {
    let (accepted, out) = retry(false);
    assert!(accepted);
    assert_eq!(out.first(), Some(&0x16), "a ServerHello record");
}

#[test]
fn a_retry_with_reordered_extensions_is_an_illegal_parameter() {
    // RFC 8446 4.1.2: the retry is the first hello with only the listed changes.
    let (accepted, out) = retry(true);
    assert!(!accepted);
    assert_refused(&out, ALERT_ILLEGAL_PARAMETER, "reversed retry");
}
