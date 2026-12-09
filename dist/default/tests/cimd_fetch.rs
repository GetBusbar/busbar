// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT METADATA DOCUMENT FETCH AGAINST A FAR END (`busbar-core-oauth2` `cimd::fetch_document`).
//! The fetch rides the connection table the root builds: a connector handed the default
//! distribution's own http transport image as its HTTP carrier (`Connector::carry_natively`, as the
//! root does at boot), trusting the operator's private anchor. Each document host is a loopback TLS
//! far end serving under that anchor.
//!
//! - the `client_id` is opened exactly as spelled: `GET <path>` on the wire, the document read whole;
//! - every destination is the connector's guard to refuse, never judged by the fetch itself;
//! - a redirect, a non-200 answer and a document over the 5 KiB ceiling are refused, and a document
//!   at the ceiling is kept;
//! - a far end that never answers lets its fetch go at the answer deadline, and the connection is
//!   closed.
//!
//! The need's shape and the fail-closed refusals before any dial (no carrier, no table) are the
//! crate's own tests (`crates/busbar-core-oauth2/src/tests/cimd_tests.rs`).

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

use busbar_contract::conn::{ConnError, InstanceId};
use busbar_contract::services::codes::DEST_UNRESOLVABLE;
use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use busbar_contract::transport::trust::EgressTrust;
use busbar_core_connector::native_dial::NativeCarrier;
use busbar_core_connector::{Connector, DialJudge, Judged, Verdict};
use busbar_core_oauth2::cimd::fetch_document;
use busbar_core_oauth2::Table;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_ports::plane::core_carrier;

/// The longest any one far end waits on the fetch.
const PATIENCE: Duration = Duration::from_secs(20);

/// Long enough for a request head already sent to reach the far end.
const SETTLE: Duration = Duration::from_millis(200);

/// The document ceiling the fetch holds (`cimd::MAX_DOCUMENT_BYTES`, pinned by the crate's tests).
const CEILING: usize = 5 * 1024;

/// The document every answering host here serves.
const DOCUMENT: &[u8] = br#"{"client_id":"x"}"#;

/// THE PROCESS'S ONE RUNTIME, installed once as the connector's reactor (as the root installs its
/// own at boot) and kept for the life of the test process.
fn runtime() -> &'static tokio::runtime::Runtime {
    static ONE: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    ONE.get_or_init(|| {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        busbar_core_connector::io::install_process_reactor(runtime.handle().clone());
        runtime
    })
}

/// THE OPERATOR'S PRIVATE ANCHOR the document hosts serve under and the fetch's connector trusts:
/// the certificate's DER and its key's DER, for `localhost` and `127.0.0.1`.
fn anchor() -> &'static (Vec<u8>, Vec<u8>) {
    static ONE: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    ONE.get_or_init(|| {
        let certified = busbar_contract::crypto::testing::rcgen::generate_simple_self_signed(vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
        ])
        .expect("the private anchor");
        (
            certified.cert.der().to_vec(),
            certified.signing_key.serialize_der(),
        )
    })
}

/// A storage account that admits every reservation.
struct Unmetered;

impl StorageAccount for Unmetered {
    fn try_reserve(&self, _: usize) -> Result<(), StorageDenied> {
        Ok(())
    }
    fn release(&self, _: usize) {}
}

/// The fetch's table over the connector the root builds, judging every dial through `judge`; the
/// linked image is held for the table's life.
struct Host {
    table: Table,
    _harness: Harness,
}

fn host(judge: Arc<dyn DialJudge>) -> Host {
    runtime();
    let harness = Harness::admit_linked(&busbar_transport_http::PLUGIN, FakeNeeds::new())
        .expect("the linked http image admits");
    let port = harness
        .open_transport("busbar-transport-http", b"{}")
        .expect("the linked http image opens");
    let trust = EgressTrust {
        extra_anchors: vec![anchor().0.clone()],
        ..EgressTrust::default()
    };
    let connector = Arc::new(
        Connector::serving_with_trust(judge, trust, Arc::new(|_, _| {}))
            .expect("the private anchor builds the fetch's TLS configuration"),
    );
    connector
        .carry_natively(
            vec![NativeCarrier {
                instance: Arc::from("busbar-transport-http"),
                messages: port.messages(),
                owned_head: Arc::from(port.owned_head()),
                port,
                carrier: core_carrier::HTTP,
                stall_ms: None,
            }],
            StorageSource::new(Arc::new(Unmetered) as Arc<dyn StorageAccount>),
        )
        .expect("the boot hand-over");
    Host {
        table: Table {
            owner: InstanceId(0),
            connector,
        },
        _harness: harness,
    }
}

/// A judge admitting every loopback address literal and nothing else (a guard that admits the
/// loopback document host).
fn loopback(target: &str, _: u32, _: Judged) -> Option<Result<SocketAddr, Verdict>> {
    Some(
        target
            .parse::<SocketAddr>()
            .ok()
            .filter(|address| address.ip().is_loopback())
            .ok_or(DEST_UNRESOLVABLE),
    )
}

/// The deployment's own dial judge under the owner default (`block_private_addresses`): the one
/// destination guard, as the root builds it.
fn guarded() -> Arc<dyn DialJudge> {
    let destinations = busbar_kernel::config::Destinations {
        block_private_addresses: busbar_kernel::config::sections::DEFAULT_BLOCK_PRIVATE_ADDRESSES,
        blocked: Vec::new(),
        listens: Vec::new(),
    };
    busbar_core_connector::process::judge(
        busbar_core_connector::process::dest_judge(&destinations).expect("a valid guard"),
        &[],
    )
}

/// The TLS configuration every document host serves under the [`anchor`].
fn server_tls() -> Arc<rustls::ServerConfig> {
    let (cert, key) = anchor();
    let mut config = Arc::unwrap_or_clone(
        busbar_contract::crypto::tls::server_config(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![rustls_pki_types::CertificateDer::from(cert.clone())],
                rustls_pki_types::PrivateKeyDer::try_from(key.clone()).expect("the anchor's key"),
            )
        })
        .expect("the document host's TLS"),
    );
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// A loopback TLS document host under the [`anchor`] that reads one request head and answers
/// `response` whole: its address, and the head it read.
fn serve_tls(response: Vec<u8>) -> (SocketAddr, mpsc::Receiver<String>) {
    let config = server_tls();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the document host");
    let far = listener.local_addr().expect("its address");
    let (seen_tx, seen_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((socket, _)) = listener.accept() else {
            return;
        };
        socket.set_read_timeout(Some(PATIENCE)).ok();
        socket.set_write_timeout(Some(PATIENCE)).ok();
        let session = rustls::ServerConnection::new(config).expect("a TLS session");
        let mut stream = rustls::StreamOwned::new(session, socket);
        let mut request = Vec::new();
        let mut byte = [0_u8];
        while !request.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => request.push(byte[0]),
                _ => return,
            }
        }
        let _ = seen_tx.send(String::from_utf8_lossy(&request).into_owned());
        let _ = stream.write_all(&response);
        let _ = stream.flush();
        stream.conn.send_close_notify();
        let _ = stream.flush();
    });
    (far, seen_rx)
}

/// An answer of `status` carrying `body` whole.
fn answer(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\n\
         connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

/// One fetch of `/oauth-client` over `host` from a TLS document host answering `response`: what it
/// got, the URL it fetched, and the request head the host read (empty when none arrived).
fn fetch_over(host: &Host, response: Vec<u8>) -> (Result<Vec<u8>, String>, String, String) {
    let (far, seen) = serve_tls(response);
    let url = format!("https://{far}/oauth-client");
    let got = runtime().block_on(fetch_document(&host.table, &url));
    let head = seen.recv_timeout(SETTLE).unwrap_or_default();
    (got, url, head)
}

/// THE CLIENT ID IS OPENED AS SPELLED: the document need is declared on the table's connector, the
/// far end is asked `GET /oauth-client`, and the document comes back whole.
#[test]
fn the_fetch_opens_the_client_id_on_the_table_and_reads_its_document() {
    let host = host(Arc::new(loopback));
    let (got, _, head) = fetch_over(&host, answer("200 OK", "", DOCUMENT));
    assert_eq!(got.as_deref(), Ok(DOCUMENT), "{head}");
    assert!(
        head.starts_with("GET /oauth-client HTTP/1.1\r\n"),
        "the URL is opened exactly as the request spelled it: {head}"
    );
}

/// EVERY DESTINATION IS THE CONNECTOR'S TO REFUSE: under the deployment's own guard, a loopback,
/// link-local metadata, internal-name or shared-address `client_id` is refused by the connector,
/// in its words, the fetch judging none of them itself.
#[test]
fn every_destination_is_the_connectors_to_refuse() {
    let host = host(guarded());
    for client_id in [
        "https://localhost/oauth-client",
        "https://127.0.0.1/oauth-client",
        "https://[::1]/oauth-client",
        "https://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://\x3100.64.1.1/oauth-client",
    ] {
        let why = runtime()
            .block_on(fetch_document(&host.table, client_id))
            .expect_err("the connector refused the open");
        assert!(
            why.starts_with(&format!("fetching `{client_id}` failed: ")),
            "{client_id}: {why}"
        );
        assert!(
            why.contains(ConnError::Refused.text()),
            "`{client_id}` must be put to the connector's guard, not judged here: {why}"
        );
    }
}

/// A redirect is never followed, a non-200 answer is refused, a document over the ceiling is
/// refused and one at the ceiling is kept whole.
#[test]
fn redirects_failures_and_oversized_documents_are_refused() {
    let host = host(Arc::new(loopback));
    let big = vec![b'x'; CEILING + 1];
    for (response, expected) in [
        (
            answer(
                "302 Found",
                "location: https://127.0.0.1:9/elsewhere\r\n",
                b"",
            ),
            "a redirect",
        ),
        (answer("404 Not Found", "", b""), "HTTP 404"),
        (answer("200 OK", "", &big), "document ceiling"),
    ] {
        let (got, _, head) = fetch_over(&host, response);
        let why = got.expect_err("refused");
        assert!(
            why.contains(expected),
            "expected `{expected}`: {why}; {head}"
        );
    }

    let at = vec![b'x'; CEILING];
    let (got, _, head) = fetch_over(&host, answer("200 OK", "", &at));
    assert_eq!(got.map(|body| body.len()), Ok(CEILING), "{head}");
}

/// A FAR END THAT NEVER ANSWERS LETS ITS FETCH GO EARLY: a host that takes the connect and never
/// speaks fails the fetch at the answer deadline, well inside five seconds, and the connection is
/// closed.
#[test]
fn a_far_end_that_never_answers_lets_its_fetch_go_early() {
    let host = host(Arc::new(loopback));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the silent host");
    let far = listener.local_addr().expect("its address");
    let (closed_tx, closed_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else {
            return;
        };
        socket.set_read_timeout(Some(PATIENCE)).ok();
        let mut sink = [0_u8; 256];
        // Only the fetch's hang-up (end of stream or a reset) counts as closed, never this read's
        // own timeout.
        loop {
            match socket.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return;
                }
                Err(_) => break,
            }
        }
        let _ = closed_tx.send(());
    });
    let url = format!("https://{far}/oauth-client");
    let started = Instant::now();
    let got = runtime().block_on(fetch_document(&host.table, &url));
    let took = started.elapsed();
    got.expect_err("nothing was answered");
    assert!(
        took < Duration::from_secs(5),
        "a far end that never answers lets the fetch go within five seconds: {took:?}"
    );
    closed_rx
        .recv_timeout(PATIENCE)
        .expect("the connection is closed");
}

/// THE ANSWER DEADLINE IS 3 S (`cimd::ANSWER_DEADLINE`): a host that takes the connect and never
/// answers fails the fetch with the answer deadline's words once 3 s have passed, not before, and
/// within the next second (long before the fetch's 10 s timeout).
#[test]
fn answer_deadline_fires_at_its_published_value() {
    const ANSWER_DEADLINE: Duration = Duration::from_secs(3);
    let host = host(Arc::new(loopback));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the silent host");
    let far = listener.local_addr().expect("its address");
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else {
            return;
        };
        socket.set_read_timeout(Some(PATIENCE)).ok();
        let mut sink = [0_u8; 256];
        while matches!(socket.read(&mut sink), Ok(n) if n > 0) {}
    });
    let url = format!("https://{far}/oauth-client");
    let started = Instant::now();
    let got = runtime().block_on(fetch_document(&host.table, &url));
    let took = started.elapsed();
    let why = got.expect_err("nothing was answered");
    assert!(
        why.contains("did not answer within the answer deadline"),
        "the answer deadline let the fetch go: {why}"
    );
    assert!(
        took >= ANSWER_DEADLINE,
        "the fetch was let go before its 3 s answer deadline: {took:?}"
    );
    assert!(
        took < ANSWER_DEADLINE + Duration::from_secs(1),
        "the fetch was let go at its 3 s answer deadline: {took:?}"
    );
}
