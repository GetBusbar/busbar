// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rejected TLS 1.3 early data on the listener's own TLS stack (tlsfuzzer test-tls13-0rtt-garbage).

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::crypto::{testing::rcgen, tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Move every queued record between an in-memory client and server until both are idle.
fn pump(client: &mut rustls::ClientConnection, server: &mut rustls::ServerConnection) {
    for _ in 0..16 {
        let mut bytes = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut bytes).unwrap();
        }
        let mut input = &bytes[..];
        while !input.is_empty() {
            server.read_tls(&mut input).unwrap();
            server.process_new_packets().unwrap();
        }
        bytes.clear();
        while server.wants_write() {
            server.write_tls(&mut bytes).unwrap();
        }
        let mut input = &bytes[..];
        while !input.is_empty() {
            client.read_tls(&mut input).unwrap();
            client.process_new_packets().unwrap();
        }
    }
}

/// tlsfuzzer "handshake with invalid 0-RTT" drew bad_record_mac after a completed handshake. The
/// server rejects the early data (RFC 8446 section 4.2.10) and skips the records it cannot decrypt,
/// up to its limit. The early data arrives with the ClientHello and the client's Finished only in a
/// later read, after the server's flight. rustls charged the skipped record against the limit
/// again on that later read, ran out, and failed the Finished's read with bad_record_mac.
#[tokio::test]
async fn rejected_early_data_that_ends_a_read_is_skipped_once() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let key: rustls_pki_types::PrivateKeyDer<'static> =
        rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();
    let server_config = tls::server_config(|builder| {
        crate::off_path::tls::select_server_output(
            builder
                .with_no_client_auth()
                .with_single_cert(vec![certificate.clone()], key.clone_key())?,
        )
    })
    .unwrap();
    let provider = server_config.crypto_provider().clone();

    // Another server, on the same provider, issues the client a ticket that allows early data.
    // The listener does not know that ticket, so it rejects the early data the client sends.
    let mut issuer = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    issuer.max_early_data_size = 16384;
    let mut client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut first = rustls::ClientConnection::new(client_config.clone(), name.clone()).unwrap();
    let mut issuing = rustls::ServerConnection::new(Arc::new(issuer)).unwrap();
    pump(&mut first, &mut issuing);
    assert!(!first.is_handshaking() && !issuing.is_handshaking());

    let mut client = rustls::ClientConnection::new(client_config, name).unwrap();
    // More than half the skip limit: a second charge for the same record overruns it.
    let early = vec![0x55; 12 * 1024];
    client
        .early_data()
        .expect("the issued ticket must allow early data")
        .write_all(&early)
        .unwrap();
    let mut hello = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut hello).unwrap();
    }

    let (mut client_io, server_io) = tokio::io::duplex(65536);
    let plan = tls::write_progress::server_plan(&server_config).unwrap();
    let credit = super::tests::storage()
        .try_reserve(plan.requested_bytes())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
    let (server, client) = tokio::time::timeout(Duration::from_secs(10), async {
        let peer = async {
            // The ClientHello and its early data in one write: the server reads them together.
            client_io.write_all(&hello).await.unwrap();
            let mut bytes = vec![0u8; 65536];
            while client.is_handshaking() {
                let n = client_io.read(&mut bytes).await.unwrap();
                assert!(n > 0, "the server closed during the handshake");
                let mut input = &bytes[..n];
                while !input.is_empty() {
                    client.read_tls(&mut input).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
            assert!(!client.is_early_data_accepted());
            client.writer().write_all(b"GET").unwrap();
            let mut finished = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut finished).unwrap();
            }
            client_io.write_all(&finished).await.unwrap();
            client
        };
        tokio::join!(
            super::write_progress::handshake(credit, || acceptor.accept(server_io)),
            peer
        )
    })
    .await
    .expect("the early-data handshake must complete");
    drop(client);
    let server = server
        .expect("the listener must skip rejected early data once and accept the client's Finished");
    let (mut tracked, _reader) = super::write_progress::TrackedTls::new(server, plan).unwrap();
    let mut request = [0u8; 3];
    tokio::time::timeout(Duration::from_secs(5), tracked.read_exact(&mut request))
        .await
        .expect("the request after rejected early data must arrive")
        .expect("the request after rejected early data must decrypt");
    assert_eq!(&request, b"GET");
}
