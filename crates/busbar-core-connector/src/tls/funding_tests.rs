// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! TLS output is funded per phase: a connection's handshake and every call into its session hold
//! the whole output plan, and an idle connection holds only the plan's fixed part. So the
//! connection storage admits every idle connection whose fixed part fits, where a whole plan held
//! for each connection's life admits only as many as whole plans fit; and a call the storage
//! cannot fund is refused before the session allocates.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use busbar_contract::crypto::{testing::rcgen, tls};
use busbar_contract::transport::wire::{ConnectionSecurity, SecuredIo};
use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
use futures::io::{AsyncRead, AsyncWriteExt};
use tokio::io::{AsyncReadExt, DuplexStream};
use tokio_rustls::client::TlsStream;
use tokio_util::compat::TokioAsyncReadCompatExt;

use super::{Secured, Tls};

/// A server connection a test accepted over one end of an in-memory duplex.
type Server =
    SecuredIo<Secured<crate::raw_progress::TestCarrier<tokio_util::compat::Compat<DuplexStream>>>>;

/// Idle connections opened on storage that holds two whole output plans: four times the two that
/// charging the whole plan for each connection's life admits.
const CONNECTIONS: usize = 8;

/// The bytes a test write carries.
const PING: &[u8] = b"ping";

fn configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();
    let server = tls::server_config(|builder| {
        crate::off_path::tls::select_server_output(
            builder
                .with_no_client_auth()
                .with_single_cert(vec![certificate], key)?,
        )
    })
    .unwrap();
    let client = tls::client_config(|builder| {
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
    })
    .unwrap();
    (server, client)
}

/// One accept through `security` on a connection account of `budget`, with its client.
async fn accept(
    security: &Tls,
    client: &Arc<rustls::ClientConfig>,
    budget: &Arc<ProcessAdmission>,
) -> io::Result<(Server, TlsStream<DuplexStream>)> {
    let (server_io, client_io) = tokio::io::duplex(65536);
    let raw = server_io.compat();
    let storage = budget.connection_storage(AdmissionClass::Data);
    let connector = tokio_rustls::TlsConnector::from(client.clone());
    tokio::try_join!(
        security.wrap(crate::raw_progress::test_io(raw, storage)),
        connector.connect(
            rustls_pki_types::ServerName::try_from("localhost").unwrap(),
            client_io
        ),
    )
}

/// What the wrap charges for the handshake's facts it keeps (ALPN, SNI, the peer's leaf).
fn facts(server: &Server) -> usize {
    let handshake = server
        .tls_handshake
        .as_ref()
        .expect("a TLS accept records its handshake");
    handshake.alpn().map_or(0, <[u8]>::len)
        + handshake.server_name().map_or(0, str::len)
        + server.peer_certificate.len()
}

/// Poll the server's read once with nothing sent: the connection waits for its peer.
async fn rest(server: &mut Server) {
    let mut byte = [0u8; 1];
    let polled =
        std::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut server.io).poll_read(cx, &mut byte)))
            .await;
    assert!(
        polled.is_pending(),
        "an idle connection has nothing to read: {polled:?}"
    );
}

#[tokio::test]
async fn idle_tls_connections_hold_only_the_fixed_output_part_and_all_are_admitted() {
    tokio::time::timeout(Duration::from_secs(10), assert_idle_tls_funding())
        .await
        .expect("the in-memory TLS funding fixture must complete");
}

async fn assert_idle_tls_funding() {
    let (server_config, client_config) = configs();
    let plan = tls::write_progress::server_plan(&server_config).unwrap();
    let whole = plan.requested_bytes();
    let output = tls::write_progress::output_backing_bytes(&plan).unwrap();
    let fixed = whole - output;
    let security = Tls::new(server_config);
    let budget = ProcessAdmission::with_limits(0, u32::try_from(2 * whole).unwrap(), 0);

    let mut held = Vec::new();
    let mut idle = 0;
    for n in 0..CONNECTIONS {
        let (mut server, client) = accept(&security, &client_config, &budget)
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "idle TLS connection {n} of {CONNECTIONS} refused ({error}); charged {} of \
                     {} B, whole plan {whole} B, fixed part {fixed} B",
                    budget.used().0,
                    2 * whole
                )
            });
        let facts = facts(&server);
        // Handshaken and waited on for its first record (the listener opens nothing more until
        // then), the connection has made no read into its session: its handshake's end returned
        // the output part already.
        idle += fixed + facts;
        assert_eq!(
            budget.used().0,
            idle,
            "handshaken, connection {n} holds only the plan's fixed part {fixed} B and its facts"
        );
        rest(&mut server).await;
        assert_eq!(
            budget.used().0,
            idle,
            "resting, connection {n} holds only the plan's fixed part {fixed} B and its facts"
        );
        held.push((server, client));
    }

    // A write is funded with the whole output part and returns it once flushed.
    let (server, client) = &mut held[0];
    server.io.write_all(PING).await.unwrap();
    server.io.flush().await.unwrap();
    let mut got = [0u8; PING.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, PING);
    assert_eq!(
        budget.used().0,
        idle,
        "a flushed connection returns its output part"
    );

    // Storage one byte short of the output part refuses the write before the session runs.
    let room = 2 * whole - budget.used().0;
    let hog = budget
        .connection_storage(AdmissionClass::Data)
        .try_reserve(room - (output - 1))
        .unwrap();
    let refused = server.io.write_all(PING).await.unwrap_err();
    assert!(
        refused
            .get_ref()
            .is_some_and(|inner| inner.is::<busbar_contract::storage::StorageDenied>()),
        "refused as a storage denial: {refused:?}"
    );
    assert_eq!(
        budget.used().0,
        idle + hog.len(),
        "a refused write charges nothing"
    );
    drop(hog);
    server.io.write_all(PING).await.unwrap();
    server.io.flush().await.unwrap();
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, PING, "the refused write left the session whole");
    assert_eq!(budget.used().0, idle);

    drop(held);
    assert_eq!(
        budget.used(),
        (0, 0),
        "all of it is released with the connections"
    );
}
