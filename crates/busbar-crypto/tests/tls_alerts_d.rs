// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade caps a ClientHello on its own size, never on the record
//! framing it arrives in, refuses a hello over that cap with a fatal decode_error rather than a
//! bare close, and refuses a plaintext record over 2^14 with record_overflow (RFC 8446 5.1,
//! RFC 5246 6.2.1). TLSfuzzer test-large-hello, test-record-layer-fragmentation,
//! test-truncating-of-client-hello and test-tls13-record-layer-limits against transport-http
//! (!125 p75413; fork carrier on MattJackson/rustls busbar/tls-new-bugs).
//!
//! Every case drives the listener the way the async acceptor does: one `read_tls`, then
//! `process_new_packets`, until the input is consumed or refused.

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

const ALERT_RECORD_OVERFLOW: u8 = 22;
const ALERT_DECODE_ERROR: u8 = 50;

/// The largest well-formed ClientHello body (RFC 5246 7.4.1.2, RFC 8446 4.1.2).
const MAX_CLIENT_HELLO: usize = 2 + 32 + 1 + 32 + 2 + 0xfffe + 1 + 0xff + 2 + 0xffff;

/// Bytes of the hello's extensions other than extension 80 (see `hello`).
const OTHER_EXTS: usize = 8 + 7 + 8 + 75;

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

/// A TLS 1.3 ClientHello handshake message (header included): TLS_AES_128_GCM_SHA256 then
/// `grease_suites` copies of the GREASE suite 0x0a0a, and an extension of unallocated type 80
/// with `ext80_len` zero bytes after the usual ones (the shapes TLSfuzzer test-large-hello uses
/// to grow a hello).
fn hello(grease_suites: usize, ext80_len: usize) -> Vec<u8> {
    let mut key_share = SECP256R1.to_be_bytes().to_vec();
    key_share.extend(with_len16(P256_POINT.to_vec()));
    let exts = [
        (0x000d_u16, with_len16(u16s(&[ECDSA_P256_SHA256]))),
        // supported_versions: TLS 1.3 only
        (0x002b, vec![2, 0x03, 0x04]),
        (0x000a, with_len16(u16s(&[SECP256R1]))),
        (0x0033, with_len16(key_share)),
        (80, vec![0; ext80_len]),
    ];
    let mut ext_bytes = Vec::new();
    for (typ, body) in exts {
        ext_bytes.extend(typ.to_be_bytes());
        ext_bytes.extend(with_len16(body));
    }
    assert_eq!(ext_bytes.len(), OTHER_EXTS + 4 + ext80_len);

    let mut suites = vec![0x1301];
    suites.extend(std::iter::repeat_n(0x0a0a, grease_suites));

    let mut body = 0x0303_u16.to_be_bytes().to_vec();
    body.extend([0x11; 32]); // random
    body.push(0); // empty legacy_session_id
    body.extend(with_len16(u16s(&suites)));
    body.extend([1, 0]); // null compression
    body.extend(with_len16(ext_bytes));

    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut handshake = vec![1, len[1], len[2], len[3]]; // ClientHello
    handshake.extend(body);
    handshake
}

/// A hello whose handshake message is exactly `total` bytes, header included.
fn hello_of(total: usize) -> Vec<u8> {
    let base = hello(0, 0).len();
    let out = hello(0, total - base);
    assert_eq!(out.len(), total);
    out
}

/// `message` as plaintext handshake records of at most `fragment` bytes each.
fn records(message: &[u8], fragment: usize) -> Vec<u8> {
    let mut wire = Vec::new();
    for chunk in message.chunks(fragment) {
        wire.extend([0x16, 0x03, 0x01]);
        wire.extend(with_len16(chunk.to_vec()));
    }
    wire
}

/// Feed `wire` to a fresh listener (one `read_tls`, then `process_new_packets`, as the async
/// acceptor does); returns whether it was accepted and what the listener wrote.
fn feed(wire: &[u8]) -> (bool, Vec<u8>) {
    let mut server = ServerConnection::new(listener()).unwrap();
    let mut rd = wire;
    let mut accepted = true;
    while !rd.is_empty() {
        server.read_tls(&mut rd).expect("read");
        if server.process_new_packets().is_err() {
            accepted = false;
            break;
        }
    }
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("write");
    }
    (accepted, out)
}

/// The listener answers `wire` with a ServerHello.
fn assert_taken(wire: &[u8], case: &str) {
    let (accepted, out) = feed(wire);
    assert!(
        accepted,
        "{case}: refused, wrote {:02x?}",
        &out[..out.len().min(8)]
    );
    assert_eq!(out.first(), Some(&0x16), "{case}: a handshake record");
    assert_eq!(out.get(5), Some(&0x02), "{case}: a ServerHello");
}

/// The listener answers `wire` with exactly one fatal plaintext alert `description`.
fn assert_refused(wire: &[u8], description: u8, case: &str) {
    let (accepted, out) = feed(wire);
    assert!(!accepted, "{case}: accepted");
    assert_eq!(out.len(), 7, "{case}: one alert record, not {out:02x?}");
    assert_eq!(out[0], 0x15, "{case}: an alert record");
    assert_eq!(&out[5..], &[2, description], "{case}: fatal {description}");
}

#[test]
fn a_hello_under_64k_in_full_records_gets_a_server_hello() {
    // test-large-hello "ext #80, 65413 bytes": a 65512-byte body (under 0xffff) whose five
    // record headers take the wire bytes over 0xffff.
    for total in [0xff00, 0xffff - 1, 0xffff, 0xffff + 4] {
        assert_taken(&records(&hello_of(total), 16384), &format!("{total} bytes"));
    }
}

#[test]
fn a_hello_under_64k_in_two_byte_records_gets_a_server_hello() {
    // test-large-hello "fragmented padding ext": two bytes of hello per record.
    assert_taken(&records(&hello_of(0xff00), 2), "2-byte records");
    assert_taken(&records(&hello_of(0x9000), 1), "1-byte records");
}

#[test]
fn the_largest_well_formed_hello_gets_a_server_hello() {
    // test-large-hello "huge hello": cipher_suites and extensions both filled to their u16 caps.
    let huge = hello(0xfffe / 2 - 1, 0xffff - OTHER_EXTS - 4);
    assert!(huge.len() - 4 > 0x1ffff && huge.len() - 4 <= MAX_CLIENT_HELLO);
    assert_taken(&records(&huge, 16384), "huge hello");
}

#[test]
fn a_hello_over_its_structural_maximum_is_a_decode_error() {
    // test-truncating-of-client-hello "huge pad" / "max pad": a hello declaring a body no
    // well-formed ClientHello can have is refused with decode_error, never a bare close.
    for declared in [MAX_CLIENT_HELLO + 1, MAX_CLIENT_HELLO + 512, 0xff_ffff] {
        let mut message = hello(0, 16);
        message[1..4].copy_from_slice(&u32::try_from(declared).unwrap().to_be_bytes()[1..]);
        message.resize(4 + declared.min(MAX_CLIENT_HELLO + 512), 0);
        assert_refused(
            &records(&message, 16384),
            ALERT_DECODE_ERROR,
            &format!("declared {declared}"),
        );
    }
}

#[test]
fn a_plaintext_record_over_2_14_is_a_record_overflow() {
    // RFC 8446 5.1, RFC 5246 6.2.1 (test-tls13-record-layer-limits "too big ClientHello msg",
    // test-record-layer-fragmentation "over fragmentation limit").
    for len in [16385, 16384 + 2047] {
        assert_refused(
            &records(&hello_of(len), len),
            ALERT_RECORD_OVERFLOW,
            &format!("{len}-byte record"),
        );
    }
    // The control: a 2^14-byte plaintext record is legal.
    assert_taken(&records(&hello_of(16384), 16384), "16384-byte record");
}

#[test]
fn a_record_over_every_record_limit_is_a_record_overflow() {
    // A record header length of 2^14 + 2048 or more is over every record limit (RFC 5246 6.2.3,
    // RFC 8446 5.1/5.2): record_overflow, not decode_error.
    for len in [16384 + 2048, 0xffff] {
        let mut wire = vec![0x16, 0x03, 0x01];
        wire.extend(u16::try_from(len).unwrap().to_be_bytes());
        wire.extend(hello_of(len));
        assert_refused(&wire, ALERT_RECORD_OVERFLOW, &format!("{len}-byte record"));
    }
}
