// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade ignores Encrypted Client Hello extensions it cannot parse
//! (it implements no ECH, so they are unrecognized to it: RFC 8446 section 4.2 "MUST ignore"), and
//! keeps refusing malformed bodies of extensions it does implement with decode_error (RFC 8446
//! section 6.2). TLSfuzzer test-tls13-large-number-of-extensions and
//! test-tls13-shuffled-extentions (transport-http conformance, W-RUSTLS-C class 9).

use std::sync::Arc;

use busbar_contract::crypto::tls;
use rustls::{ServerConfig, ServerConnection};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const ECH_OUTER_EXTENSIONS: u16 = 0xfd00;
const EXTENDED_MASTER_SECRET: u16 = 0x0017;
const TICKET_REQUEST: u16 = 0x003a;
const ALERT_DECODE_ERROR: u8 = 50;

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

fn with_len16(body: Vec<u8>) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("short");
    let mut out = len.to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// A TLS 1.3 ClientHello (TLS_AES_128_GCM_SHA256, ecdsa_secp256r1_sha256, secp256r1 and its key
/// share) as one plaintext record, with `extra` extensions appended.
fn client_hello(extra: &[(u16, &[u8])]) -> Vec<u8> {
    let mut share = vec![0x00, 0x17];
    share.extend(with_len16(P256_POINT.to_vec()));
    let mut exts: Vec<(u16, Vec<u8>)> = vec![
        (0x000d, with_len16(vec![0x04, 0x03])),
        (0x000a, with_len16(vec![0x00, 0x17])),
        (0x002b, vec![2, 0x03, 0x04]),
        (0x0033, with_len16(share)),
    ];
    for (typ, body) in extra {
        exts.push((*typ, body.to_vec()));
    }
    let mut ext_bytes = Vec::new();
    for (typ, body) in exts {
        ext_bytes.extend(typ.to_be_bytes());
        ext_bytes.extend(with_len16(body));
    }
    let mut body = vec![0x03, 0x03];
    body.extend([0x11; 32]); // random
    body.push(0); // empty legacy_session_id
    body.extend(with_len16(vec![0x13, 0x01]));
    body.extend([1, 0]); // null compression
    body.extend(with_len16(ext_bytes));

    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut handshake = vec![1, len[1], len[2], len[3]];
    handshake.extend(body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend(with_len16(handshake));
    record
}

/// Feed `record` to a fresh listener; returns whether it was accepted and what the server wrote.
fn answer(record: &[u8]) -> (bool, Vec<u8>) {
    let mut server = ServerConnection::new(listener()).unwrap();
    server.read_tls(&mut &record[..]).expect("read");
    let accepted = server.process_new_packets().is_ok();
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("write");
    }
    (accepted, out)
}

#[test]
fn unparseable_ech_extensions_are_ignored_and_the_hello_gets_a_server_hello() {
    // RFC 8446 4.2: the listener implements no ECH, so these extensions are unrecognized to it.
    let empty: &[u8] = &[];
    let garbage: &[u8] = &[0x07, 0x01, 0x02];
    for body in [empty, garbage] {
        for typ in [ENCRYPTED_CLIENT_HELLO, ECH_OUTER_EXTENSIONS] {
            let (accepted, out) = answer(&client_hello(&[(typ, body)]));
            assert!(accepted, "{typ:#06x} {body:02x?}");
            assert_eq!(
                out.first(),
                Some(&0x16),
                "{typ:#06x} {body:02x?}: a ServerHello"
            );
            assert_eq!(
                out.get(5),
                Some(&2),
                "{typ:#06x} {body:02x?}: a ServerHello"
            );
        }
    }
    // Both at once, as TLSfuzzer sends them.
    let (accepted, out) = answer(&client_hello(&[
        (ECH_OUTER_EXTENSIONS, empty),
        (ENCRYPTED_CLIENT_HELLO, empty),
    ]));
    assert!(accepted);
    assert_eq!(out.get(5), Some(&2), "a ServerHello");
}

#[test]
fn malformed_bodies_of_implemented_extensions_stay_a_decode_error() {
    // RFC 8446 6.2: RFC 7627 5.1 extended_master_secret has an empty body; RFC 9149 3
    // ticket_request is two bytes.
    let one: &[u8] = &[0x00];
    let empty: &[u8] = &[];
    for (typ, body) in [(EXTENDED_MASTER_SECRET, one), (TICKET_REQUEST, empty)] {
        let (accepted, out) = answer(&client_hello(&[(typ, body)]));
        assert!(!accepted, "{typ:#06x}");
        assert_eq!(
            out,
            [0x15, 0x03, 0x03, 0x00, 0x02, 2, ALERT_DECODE_ERROR],
            "{typ:#06x}: exactly one fatal decode_error"
        );
    }
}
