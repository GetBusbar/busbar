// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A failed server handshake ends with its one alert and a clean close, never a reset under a peer
//! that is still sending. TLSfuzzer test-tls13-finished "padding ... pad_right 131072" (and 196608,
//! 16777183; transport-http p77417 job 327702): the client sends a Finished padded past the
//! handshake cap in 2^14-byte records without waiting. The listener refused it at the first record
//! with one decode_error and dropped the socket; the records still in flight drew a TCP reset, the
//! client's send failed, and the alert it had not yet read was taken for a second message.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::crypto::testing::rcgen;
use busbar_contract::crypto::{self, tls};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, DigitallySignedStruct, Error, KeyLog,
    ServerConfig, SignatureScheme,
};

use super::Tls;
use busbar_contract::transport::wire::ConnectionSecurity;

/// A P-256 self-signed listener for `localhost`, with the funded output a listener's binding selects.
fn listener() -> Arc<ServerConfig> {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("certificate");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    tls::server_config(|b| {
        crate::off_path::tls::select_server_output(
            b.with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key)?,
        )
    })
    .expect("server config")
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

/// Keeps the client's handshake traffic secret.
#[derive(Debug, Default)]
struct Secrets(Mutex<Option<Vec<u8>>>);

impl KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == "CLIENT_HANDSHAKE_TRAFFIC_SECRET" {
            *self.0.lock().expect("secrets") = Some(secret.to_vec());
        }
    }

    fn will_log(&self, _label: &str) -> bool {
        true
    }
}

/// HKDF-Expand-Label (RFC 8446 7.1) with SHA-256 and an empty context, for up to 32 bytes: the
/// first HMAC block of HKDF-Expand (RFC 5869 2.3).
fn expand_label(secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = u16::try_from(len).expect("len").to_be_bytes().to_vec();
    info.push(u8::try_from(full.len()).expect("label"));
    info.extend(full.as_bytes());
    info.push(0);
    info.push(1);
    crypto::hmac_sha256(secret, &info).expect("hmac")[..len].to_vec()
}

/// What the client saw: whether every record of its Finished went out, then the records it read
/// up to the end of the connection, or how reading failed.
#[derive(Debug, PartialEq)]
struct Seen {
    sent_all: bool,
    answer: Result<Vec<u8>, std::io::ErrorKind>,
}

/// Over TCP to `addr`: the handshake up to the server's Finished, then a client Finished padded
/// with `pad_right` zero bytes, sent in 2^14-byte records without reading, then a half-close and
/// a read to the end. Returns the content type of each record read.
fn padded_finished(addr: SocketAddr, server: &ServerConfig, pad_right: usize) -> Seen {
    let secrets = Arc::new(Secrets::default());
    let mut provider = (**server.crypto_provider()).clone();
    provider
        .cipher_suites
        .retain(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256);
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer))
        .with_no_client_auth();
    config.key_log = secrets.clone();
    let name = ServerName::try_from("localhost").expect("name");
    let mut client = ClientConnection::new(Arc::new(config), name).expect("client");
    let mut socket = TcpStream::connect(addr).expect("connect");
    socket
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("read timeout");
    socket
        .set_write_timeout(Some(Duration::from_secs(60)))
        .expect("write timeout");

    // ClientHello, then the server's flight through its Finished; the client's own Finished is
    // never sent.
    while client.wants_write() {
        client.write_tls(&mut socket).expect("client hello");
    }
    while client.is_handshaking() {
        let read = client.read_tls(&mut socket).expect("server flight");
        assert_ne!(read, 0, "the server's flight ended early");
        client.process_new_packets().expect("server flight");
    }
    let secret = secrets
        .0
        .lock()
        .expect("secrets")
        .clone()
        .expect("handshake secret");
    let key: [u8; 16] = expand_label(&secret, "key", 16).try_into().expect("key");
    let iv = expand_label(&secret, "iv", 12);
    let aead = crypto::Aes128Gcm::new(&key).expect("aead");

    // Finished: 32 bytes of verify_data, then the padding.
    let body = 32 + pad_right;
    let len = u32::try_from(body).expect("len").to_be_bytes();
    let mut message = vec![20, len[1], len[2], len[3]];
    message.resize(4 + body, 0);
    let mut sent_all = true;
    for (seq, fragment) in message.chunks(1 << 14).enumerate() {
        let mut inner = fragment.to_vec();
        inner.push(0x16);
        let sealed = u16::try_from(inner.len() + 16)
            .expect("record")
            .to_be_bytes();
        let header = [0x17, 0x03, 0x03, sealed[0], sealed[1]];
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        for (n, s) in nonce[4..].iter_mut().zip((seq as u64).to_be_bytes()) {
            *n ^= s;
        }
        let tag = aead
            .seal_in_place(&nonce, &header, &mut inner)
            .expect("seal");
        let mut record = header.to_vec();
        record.extend(inner);
        record.extend(tag);
        if socket.write_all(&record).is_err() {
            sent_all = false;
            break;
        }
    }
    // A reset may already have closed the socket; the read below reports it.
    let _half_closed: std::io::Result<()> = socket.shutdown(Shutdown::Write);
    let mut wire = Vec::new();
    let answer = socket
        .read_to_end(&mut wire)
        .map(|_| {
            let mut types = Vec::new();
            let mut at = 0;
            while at + 5 <= wire.len() {
                types.push(wire[at]);
                at += 5 + usize::from(u16::from_be_bytes([wire[at + 3], wire[at + 4]]));
            }
            types
        })
        .map_err(|e| e.kind());
    Seen { sent_all, answer }
}

/// The over-cap Finished is refused with its one (encrypted) alert record; the listener then reads
/// the client's remaining records to their end and closes cleanly, so every record goes out and
/// the client reads the alert and then the end of the stream, not a reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_over_cap_finished_draws_one_alert_then_a_clean_close_not_a_reset() {
    for pad_right in [0x20000, 0xff_ffff - 32] {
        let config = listener();
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = socket.local_addr().expect("addr");
        let served = config.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = socket.accept().await.expect("accept");
            let io = crate::raw_progress::connection(
                crate::raw_progress::tcp(stream),
                super::tests::storage(),
            );
            Tls::new(served).wrap(io).await.is_err()
        });
        let seen = tokio::task::spawn_blocking(move || padded_finished(addr, &config, pad_right))
            .await
            .expect("client");
        assert!(
            server.await.expect("server"),
            "pad_right {pad_right:#x}: the handshake is refused"
        );
        assert_eq!(
            seen,
            Seen {
                sent_all: true,
                answer: Ok(vec![0x17]),
            },
            "pad_right {pad_right:#x}: one alert record, then a clean close"
        );
    }
}
