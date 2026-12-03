// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade, against TLSfuzzer test-tls13-large-number-of-extensions
//! "unassigned extensions with random payload, ids in range from 64536 to 65535" (transport-http
//! p78578 job 334462, subject log TrailingData("ClientExtensions")): the listener implements no
//! Encrypted Client Hello, so encrypted_client_hello (0xfe0d) and ech_outer_extensions (0xfd00) are
//! unrecognized to it and "MUST [be ignored]" (RFC 8446 section 4.2) whatever their bodies, also a
//! random body whose prefix happens to decode and leaves bytes over.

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
const TLS13_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS13: u16 = 0x0304;
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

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

/// A TLS 1.3 hello (TLS_AES_128_GCM_SHA256, ecdsa_secp256r1_sha256, a P-256 key share) carrying
/// `extra` extensions (type, body) after its own, as one plaintext handshake record.
fn tls13_hello(extra: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut share = SECP256R1.to_be_bytes().to_vec();
    share.extend(with_len16(P256_POINT.to_vec()));
    let mut extensions = vec![
        (0x000d, with_len16(u16s(&[ECDSA_P256_SHA256]))),
        (0x002b, with_len8(u16s(&[TLS13]))),
        (0x000a, with_len16(u16s(&[SECP256R1]))),
        (0x0033, with_len16(share)),
    ];
    extensions.extend(extra.iter().cloned());
    let mut ext_bytes = Vec::new();
    for (typ, ext) in &extensions {
        ext_bytes.extend(typ.to_be_bytes());
        ext_bytes.extend(with_len16(ext.clone()));
    }
    let mut body = 0x0303u16.to_be_bytes().to_vec();
    body.extend([0x11; 32]); // random
    body.push(0); // empty legacy_session_id
    body.extend(with_len16(u16s(&[TLS13_AES_128_GCM_SHA256])));
    body.extend([1, 0]); // null compression
    body.extend(with_len16(ext_bytes));
    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut handshake = vec![1, len[1], len[2], len[3]]; // ClientHello
    handshake.extend(body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend(with_len16(handshake));
    record
}

/// The listener answers `record` with a ServerHello.
fn assert_taken(record: &[u8], case: &str) {
    let mut server = ServerConnection::new(listener()).expect("server");
    server.read_tls(&mut &record[..]).expect("read");
    let accepted = server.process_new_packets();
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("write");
    }
    assert!(
        accepted.is_ok(),
        "{case}: refused ({accepted:?}) with {:02x?}",
        &out[..out.len().min(8)]
    );
    assert_eq!(out.first(), Some(&0x16), "{case}: a ServerHello record");
}

#[test]
fn ech_extensions_whose_bodies_decode_with_bytes_over_are_ignored() {
    // encrypted_client_hello: type inner (1), then a stray byte.
    assert_taken(
        &tls13_hello(&[(ENCRYPTED_CLIENT_HELLO, vec![0x01, 0xaa])]),
        "encrypted_client_hello inner + 1 byte",
    );
    // ech_outer_extensions: a one-type list [supported_groups], then a stray byte.
    assert_taken(
        &tls13_hello(&[(ECH_OUTER_EXTENSIONS, vec![0x02, 0x00, 0x0a, 0xbb])]),
        "ech_outer_extensions [0x000a] + 1 byte",
    );
}
