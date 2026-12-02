// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade answers the TLS 1.3 ClientHellos of two TLSfuzzer
//! scripts with exactly the alert they expect, before any ServerHello (transport-http
//! conformance, W-RUSTLS-B; fork carrier on busbar/pin-tlsfuzzer-rc1):
//! - test-tls13-keyshare-omitted: supported_groups without key_share (and the reverse) is
//!   missing_extension (RFC 8446 9.2);
//! - test-tls13-crfg-curves: an empty key_exchange in a key share is illegal_parameter
//!   (RFC 8446 4.2.8).
//!
//! Hellos with only current groups still get a ServerHello.

use std::sync::Arc;

use busbar_contract::crypto::tls;
use rustls::{ServerConfig, ServerConnection};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

// The fixture leaf is ECDSA P-256.
const ECDSA_P256_SHA256: u16 = 0x0403;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const SECP521R1: u16 = 0x0019;
const X25519: u16 = 0x001d;
const X448: u16 = 0x001e;

const ALERT_ILLEGAL_PARAMETER: u8 = 47;
const ALERT_MISSING_EXTENSION: u8 = 109;

/// An uncompressed point on P-256 (the generator).
const P256_POINT: [u8; 65] = [
    0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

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

/// A TLS 1.3-only ClientHello (TLS_AES_128_GCM_SHA256, ecdsa_secp256r1_sha256) as one plaintext
/// handshake record, with supported_groups `groups` and key shares `shares` (group,
/// key_exchange); each extension is left out when `None`.
fn hello(groups: Option<&[u16]>, shares: Option<&[(u16, &[u8])]>) -> Vec<u8> {
    let mut exts = vec![
        (0x000d_u16, with_len16(u16s(&[ECDSA_P256_SHA256]))),
        // supported_versions: TLS 1.3 only
        (0x002b, vec![2, 0x03, 0x04]),
    ];
    if let Some(groups) = groups {
        exts.push((0x000a, with_len16(u16s(groups))));
    }
    if let Some(shares) = shares {
        let mut list = Vec::new();
        for (group, key_exchange) in shares {
            list.extend(group.to_be_bytes());
            list.extend(with_len16(key_exchange.to_vec()));
        }
        exts.push((0x0033, with_len16(list)));
    }
    let mut ext_bytes = Vec::new();
    for (typ, body) in exts {
        ext_bytes.extend(typ.to_be_bytes());
        ext_bytes.extend(with_len16(body));
    }

    let mut body = 0x0303_u16.to_be_bytes().to_vec();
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

/// Feed `record` to a fresh listener; returns whether it was accepted and what it wrote.
fn feed(record: &[u8]) -> (bool, Vec<u8>) {
    let mut server = ServerConnection::new(listener()).unwrap();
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
        out.first(),
        Some(&0x15),
        "{case}: the server answered {:02x?}, not an alert",
        &out[..out.len().min(8)]
    );
    assert_eq!(out.len(), 7, "{case}: one alert record only: {out:02x?}");
    assert_eq!(&out[5..], &[2, description], "{case}: fatal {description}");
}

/// The listener answers `record` with a ServerHello.
fn assert_taken(record: &[u8], case: &str) {
    let (accepted, out) = feed(record);
    assert!(accepted, "{case}: refused");
    assert_eq!(out.first(), Some(&0x16), "{case}: a ServerHello record");
}

#[test]
fn hellos_with_current_groups_get_a_server_hello() {
    let share: &[(u16, &[u8])] = &[(SECP256R1, &P256_POINT)];
    for groups in [
        &[SECP256R1][..],
        &[SECP256R1, SECP384R1][..],
        &[SECP256R1, SECP521R1][..],
        &[SECP256R1, X25519, X448][..],
    ] {
        assert_taken(&hello(Some(groups), Some(share)), &format!("{groups:04x?}"));
    }
}

#[test]
fn supported_groups_without_key_share_is_missing_extension() {
    // RFC 8446 9.2 (TLSfuzzer test-tls13-keyshare-omitted "key_share extension omitted").
    assert_refused(
        &hello(Some(&[SECP256R1]), None),
        ALERT_MISSING_EXTENSION,
        "no key_share",
    );
}

#[test]
fn key_share_without_supported_groups_is_missing_extension() {
    // RFC 8446 9.2, "and vice versa".
    assert_refused(
        &hello(None, Some(&[(SECP256R1, &P256_POINT)])),
        ALERT_MISSING_EXTENSION,
        "no supported_groups",
    );
}

#[test]
fn an_empty_key_exchange_is_an_illegal_parameter() {
    // RFC 8446 4.2.8 (TLSfuzzer test-tls13-crfg-curves "empty x25519 key share", "empty x448 key
    // share").
    for (groups, shares) in [
        (&[X25519][..], &[(X25519, &[][..])][..]),
        (&[X448][..], &[(X448, &[][..])][..]),
        (
            &[SECP256R1, X25519][..],
            &[(SECP256R1, &P256_POINT[..]), (X25519, &[][..])][..],
        ),
    ] {
        assert_refused(
            &hello(Some(groups), Some(shares)),
            ALERT_ILLEGAL_PARAMETER,
            &format!("{groups:04x?}"),
        );
    }
}
