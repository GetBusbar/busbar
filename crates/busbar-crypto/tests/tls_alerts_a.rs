// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A listener built through the facade answers TLSfuzzer's record-layer probes with the alert the
//! RFCs name (transport-http conformance, W-RUSTLS-FORK classes 1 and 2):
//! - test-tls13-record-layer-limits "too big ciphertext": a TLS 1.3 record longer than
//!   2^14 + 256 bytes is record_overflow before decryption (RFC 8446 5.2), not bad_record_mac;
//! - test-tls13-empty-alert: an encrypted Alert record with no alert in it is unexpected_message
//!   (RFC 8446 5.1), not decode_error;
//! - test-ccs "two bytes long CCS": a ChangeCipherSpec that is not the single byte 1 is
//!   unexpected_message (RFC 5246 7.1), not decode_error;
//! - test-invalid-client-hello-w-record-overflow "Client Hello type fuzz": a first handshake
//!   message that is not a ClientHello is unexpected_message, not decode_error.

use std::sync::Arc;

use busbar_contract::crypto::tls;
use rustls::crypto::cipher::{
    InboundOpaqueMessage, MessageDecrypter, MessageEncrypter, OutboundChunks, OutboundPlainMessage,
};
use rustls::{
    ClientConnection, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion, ServerConfig,
    ServerConnection,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

const CA: &[u8] = include_bytes!("../fixtures/ca.der");
const LEAF: &[u8] = include_bytes!("../fixtures/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../fixtures/leaf.key.der");

const ALERT_UNEXPECTED_MESSAGE: u8 = 10;
const ALERT_BAD_RECORD_MAC: u8 = 20;
const ALERT_RECORD_OVERFLOW: u8 = 22;

/// The largest TLS 1.3 encrypted record (RFC 8446 5.2).
const MAX_TLS13_CIPHERTEXT: usize = 16384 + 256;

fn listener() -> Arc<ServerConfig> {
    tls::server_config(|b| {
        let chain = vec![CertificateDer::from(LEAF), CertificateDer::from(CA)];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY));
        b.with_no_client_auth().with_single_cert(chain, key)
    })
    .expect("server config")
}

/// A facade client that lets the test take its traffic secrets once connected.
fn client() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA)).unwrap();
    let verifier = tls::server_verifier(Arc::new(roots)).unwrap();
    tls::client_config(|b| {
        let mut c = b.with_webpki_verifier(verifier).with_no_client_auth();
        c.enable_secret_extraction = true;
        Ok(c)
    })
    .unwrap()
}

/// A connected TLS 1.3 server, with record protection for the client's side: an encrypter for
/// what the client sends next and a decrypter for what the server sends next, each with its
/// sequence number.
struct Connected {
    server: ServerConnection,
    tx: (u64, Box<dyn MessageEncrypter>),
    rx: (u64, Box<dyn MessageDecrypter>),
}

fn connect() -> Connected {
    let name = ServerName::try_from("localhost").unwrap();
    let mut c = ClientConnection::new(client(), name).unwrap();
    let mut s = ServerConnection::new(listener()).unwrap();
    for _ in 0..20 {
        let mut moved = false;
        if c.wants_write() {
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            s.read_tls(&mut &buf[..]).unwrap();
            s.process_new_packets().unwrap();
            moved = true;
        }
        if s.wants_write() {
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            c.read_tls(&mut &buf[..]).unwrap();
            c.process_new_packets().unwrap();
            moved = true;
        }
        if !moved && !c.is_handshaking() && !s.is_handshaking() {
            break;
        }
    }
    assert!(!c.is_handshaking() && !s.is_handshaking());
    assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    let suite = c
        .negotiated_cipher_suite()
        .and_then(|s| s.tls13())
        .expect("a TLS 1.3 suite");
    let secrets = c.dangerous_extract_secrets().expect("secrets");
    let split = |secrets: ConnectionTrafficSecrets| match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
        | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (key, iv),
        _ => unreachable!("a TLS 1.3 AEAD suite"),
    };
    let (tx_seq, tx) = secrets.tx;
    let (rx_seq, rx) = secrets.rx;
    let (tx_key, tx_iv) = split(tx);
    let (rx_key, rx_iv) = split(rx);
    Connected {
        server: s,
        tx: (tx_seq, suite.aead_alg.encrypter(tx_key, tx_iv)),
        rx: (rx_seq, suite.aead_alg.decrypter(rx_key, rx_iv)),
    }
}

impl Connected {
    /// Feed `wire` to the server; return its error and the alert it sent, decrypted.
    fn refusal(&mut self, wire: &[u8]) -> (Error, Vec<u8>) {
        let mut rd = wire;
        while !rd.is_empty() {
            self.server.read_tls(&mut rd).expect("read");
        }
        let err = self
            .server
            .process_new_packets()
            .expect_err("the server refuses the record");
        let mut out = Vec::new();
        while self.server.wants_write() {
            self.server.write_tls(&mut out).expect("write");
        }
        assert_eq!(out.first(), Some(&0x17), "one protected record: {out:02x?}");
        let len = usize::from(u16::from_be_bytes([out[3], out[4]]));
        assert_eq!(out.len(), 5 + len, "one record only");
        let (seq, decrypter) = &mut self.rx;
        let plain = decrypter
            .decrypt(
                InboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    &mut out[5..],
                ),
                *seq,
            )
            .expect("the server's alert decrypts");
        assert_eq!(plain.typ, ContentType::Alert);
        (err, plain.payload.to_vec())
    }

    /// The client's next record: `payload` of type `typ`, protected.
    fn seal(&mut self, typ: ContentType, payload: &[u8]) -> Vec<u8> {
        let (seq, encrypter) = &mut self.tx;
        let sealed = encrypter
            .encrypt(
                OutboundPlainMessage {
                    typ,
                    version: ProtocolVersion::TLSv1_2,
                    payload: OutboundChunks::Single(payload),
                },
                *seq,
            )
            .expect("seal");
        *seq += 1;
        sealed.encode()
    }
}

/// An application_data record of `len` bytes of noise.
fn opaque_record(len: usize) -> Vec<u8> {
    let mut wire = vec![0x17, 0x03, 0x03];
    wire.extend(u16::try_from(len).expect("short").to_be_bytes());
    wire.extend(vec![0x5a; len]);
    wire
}

#[test]
fn a_tls13_ciphertext_over_the_limit_is_a_record_overflow_before_decryption() {
    let mut conn = connect();
    let (err, alert) = conn.refusal(&opaque_record(MAX_TLS13_CIPHERTEXT + 1));
    assert_eq!(err, Error::PeerSentOversizedRecord);
    assert_eq!(alert, [2, ALERT_RECORD_OVERFLOW]);
}

#[test]
fn a_tls13_ciphertext_at_the_limit_with_a_bad_tag_is_a_bad_record_mac() {
    // The control: at the limit the record is decrypted, and the noise fails its tag.
    let mut conn = connect();
    let (err, alert) = conn.refusal(&opaque_record(MAX_TLS13_CIPHERTEXT));
    assert_eq!(err, Error::DecryptError);
    assert_eq!(alert, [2, ALERT_BAD_RECORD_MAC]);
}

#[test]
fn an_empty_encrypted_alert_is_an_unexpected_message() {
    let mut conn = connect();
    let record = conn.seal(ContentType::Alert, &[]);
    let (_, alert) = conn.refusal(&record);
    assert_eq!(alert, [2, ALERT_UNEXPECTED_MESSAGE]);
}

#[test]
fn an_encrypted_close_notify_still_closes() {
    // The control: an alert with its two bytes is still an alert.
    let mut conn = connect();
    let record = conn.seal(ContentType::Alert, &[1, 0]);
    conn.server.read_tls(&mut &record[..]).expect("read");
    let state = conn.server.process_new_packets().expect("close_notify");
    assert!(state.peer_has_closed());
}

/// Feed `record` to a fresh listener; returns whether it was accepted and what it wrote.
fn feed_fresh(record: &[u8]) -> (bool, Vec<u8>) {
    let mut server = ServerConnection::new(listener()).unwrap();
    server.read_tls(&mut &record[..]).expect("read");
    let accepted = server.process_new_packets().is_ok();
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).expect("write");
    }
    (accepted, out)
}

fn assert_plain_alert(out: &[u8], description: u8, case: &str) {
    assert_eq!(out.len(), 7, "{case}: one alert record only: {out:02x?}");
    assert_eq!(out[0], 0x15, "{case}: an alert record: {out:02x?}");
    assert_eq!(&out[5..], &[2, description], "{case}: fatal {description}");
}

#[test]
fn a_change_cipher_spec_that_is_not_the_single_byte_1_is_an_unexpected_message() {
    let (accepted, out) = feed_fresh(&[0x14, 0x03, 0x03, 0x00, 0x02, 0x01, 0x01]);
    assert!(!accepted);
    assert_plain_alert(&out, ALERT_UNEXPECTED_MESSAGE, "two-byte CCS");
}

/// A ClientHello-shaped body (TLS 1.3, P-256 share of the generator) under handshake type `typ`.
fn handshake_record(typ: u8) -> Vec<u8> {
    fn with_len16(body: Vec<u8>) -> Vec<u8> {
        let mut out = u16::try_from(body.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        out.extend(body);
        out
    }
    const P256_GENERATOR: [u8; 65] = [
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    let mut share = 0x0017u16.to_be_bytes().to_vec();
    share.extend(with_len16(P256_GENERATOR.to_vec()));
    let exts: [(u16, Vec<u8>); 4] = [
        (0x000d, with_len16(0x0403u16.to_be_bytes().to_vec())),
        (0x000a, with_len16(0x0017u16.to_be_bytes().to_vec())),
        (0x002b, vec![2, 0x03, 0x04]),
        (0x0033, with_len16(share)),
    ];
    let mut ext_bytes = Vec::new();
    for (ext, body) in exts {
        ext_bytes.extend(ext.to_be_bytes());
        ext_bytes.extend(with_len16(body));
    }
    let mut body = vec![0x03, 0x03];
    body.extend([0x11; 32]);
    body.push(0);
    body.extend(with_len16(0x1301u16.to_be_bytes().to_vec()));
    body.extend([1, 0]);
    body.extend(with_len16(ext_bytes));
    let len = u32::try_from(body.len()).expect("short").to_be_bytes();
    let mut handshake = vec![typ, len[1], len[2], len[3]];
    handshake.extend(body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend(with_len16(handshake));
    record
}

#[test]
fn the_client_hello_body_under_its_own_type_gets_a_server_hello() {
    // The control for the type fuzz below.
    let (accepted, out) = feed_fresh(&handshake_record(1));
    assert!(accepted);
    assert_eq!(out.first(), Some(&0x16), "a ServerHello record");
}

#[test]
fn a_first_handshake_message_that_is_not_a_client_hello_is_an_unexpected_message() {
    for typ in [2u8, 4, 5, 6, 8, 11, 13, 14, 15, 22, 24, 25, 254] {
        let (accepted, out) = feed_fresh(&handshake_record(typ));
        assert!(!accepted, "type {typ}");
        assert_plain_alert(&out, ALERT_UNEXPECTED_MESSAGE, &format!("type {typ}"));
    }
}
