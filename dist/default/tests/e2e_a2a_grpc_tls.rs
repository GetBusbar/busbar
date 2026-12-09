// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GRPC-SVC-003 (A2A SPEC 10.1, MUST): "Protocol: gRPC over HTTP/2 with TLS". The A2A gRPC binding
//! (`/lf.a2a.v1.A2AService/{method}`) is served on the data listener, so a deployment that gives the
//! data listener its `tls:` serves the binding over TLS through the real listener path: the real
//! binary, the configured certificate and key, the listener's TLS accept and its ALPN offer.
//!
//! One node, its data listener on TLS with a leaf its own CA signed:
//! - a caller trusting only that CA completes the TLS handshake, is shown exactly the configured
//!   leaf, agrees `h2` by ALPN, and its authenticated gRPC call is answered as gRPC (HTTP 200,
//!   `application/grpc`, a `grpc-status` that is not UNAUTHENTICATED);
//! - the same call in plaintext (HTTP/2 with prior knowledge on the same port) is not served, and
//!   neither is a plaintext HTTP/1.1 request.

#![cfg(unix)]
#![cfg(linked_section_agents)]

use crate::e2e_support;

use std::sync::Arc;
use std::time::Duration;

use busbar_contract::json::json;
use bytes::Bytes;
use e2e_support::{bearer, closed_port, Deployment, Node};
use rustls::pki_types::{pem::PemObject as _, CertificateDer, ServerName};

/// The registered agent's name.
const AGENT: &str = "grpc-tls-agent";

/// How long the caller waits for any part of an answer.
const PATIENCE: Duration = Duration::from_secs(20);

/// One gRPC message of length zero: the compression flag, then a four-byte length.
const EMPTY_MESSAGE: [u8; 5] = [0, 0, 0, 0, 0];

/// The method called: an A2A method of the service the binding serves.
const PATH: &str = "/lf.a2a.v1.A2AService/GetTask";

/// gRPC's UNAUTHENTICATED status code.
const UNAUTHENTICATED: &str = "16";

/// A CA and a leaf for 127.0.0.1 it signed: (CA PEM, leaf PEM, leaf key PEM).
fn ca_and_leaf() -> (String, String, String) {
    use busbar_contract::crypto::testing::rcgen;
    let ca_key = rcgen::KeyPair::generate().expect("a CA key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("CA parameters");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_pem = ca_params.self_signed(&ca_key).expect("the CA").pem();
    let issuer = rcgen::Issuer::from_params(&ca_params, ca_key);
    let leaf_key = rcgen::KeyPair::generate().expect("a leaf key");
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("leaf parameters")
        .signed_by(&leaf_key, &issuer)
        .expect("the leaf");
    (ca_pem, leaf.pem(), leaf_key.serialize_pem())
}

/// The DER of the one certificate in `pem`.
fn der_of(pem: &str) -> Vec<u8> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()
        .expect("a certificate in the PEM")
        .expect("the certificate PEM parses")
        .as_ref()
        .to_vec()
}

/// A TLS client config trusting `ca_pem` alone and offering `h2` by ALPN, as a gRPC client does,
/// built through the crypto facade.
fn grpc_client(ca_pem: &str) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.expect("CA PEM")).expect("a root");
    }
    busbar_contract::crypto::tls::client_config(|builder| {
        let mut config = builder.with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec()];
        Ok(config)
    })
    .expect("a client config")
}

/// What one gRPC call over TLS saw: the handshake's facts and the answer.
#[derive(Debug)]
struct TlsAnswer {
    /// The protocol ALPN agreed.
    alpn: Option<Vec<u8>>,
    /// The leaf the listener presented (DER).
    leaf: Vec<u8>,
    http_status: u16,
    content_type: Option<String>,
    /// `grpc-status` from the head (trailers-only answer) or the closing trailers.
    grpc_status: Option<String>,
}

/// One gRPC call to [`PATH`] over TLS on the data listener, with `token`.
async fn call_over_tls(
    port: u16,
    config: Arc<rustls::ClientConfig>,
    token: &str,
) -> Result<TlsAnswer, String> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let name = ServerName::try_from("127.0.0.1").map_err(|error| format!("name: {error}"))?;
    let tls = tokio::time::timeout(
        PATIENCE,
        tokio_rustls::TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .map_err(|_| format!("no TLS handshake within {PATIENCE:?}"))?
    .map_err(|error| format!("the TLS handshake: {error}"))?;
    let (alpn, leaf) = {
        let session = tls.get_ref().1;
        (
            session.alpn_protocol().map(<[u8]>::to_vec),
            session
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| leaf.as_ref().to_vec())
                .unwrap_or_default(),
        )
    };
    let (client, connection) = h2::client::handshake(tls)
        .await
        .map_err(|error| format!("the HTTP/2 handshake: {error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.map_err(|error| error.to_string())?;
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("https://127.0.0.1:{port}{PATH}"))
        .header("authorization", bearer(token))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|error| format!("the request head: {error}"))?;
    let (response, mut stream) = client
        .send_request(request, false)
        .map_err(|error| format!("open the call: {error}"))?;
    stream
        .send_data(Bytes::from_static(&EMPTY_MESSAGE), true)
        .map_err(|error| format!("send the message: {error}"))?;
    let response = tokio::time::timeout(PATIENCE, response)
        .await
        .map_err(|_| format!("no answer within {PATIENCE:?}"))?
        .map_err(|error| format!("the connection was cut before an answer: {error}"))?;
    let header = |map: &http::HeaderMap, name: &str| {
        map.get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let http_status = response.status().as_u16();
    let content_type = header(response.headers(), "content-type");
    let head_status = header(response.headers(), "grpc-status");
    let mut body = response.into_body();
    while let Some(data) = tokio::time::timeout(PATIENCE, body.data())
        .await
        .map_err(|_| format!("the answer's body stopped within {PATIENCE:?}"))?
    {
        let data = data.map_err(|error| format!("the answer's body was cut: {error}"))?;
        body.flow_control()
            .release_capacity(data.len())
            .map_err(|error| format!("release the answer's window: {error}"))?;
    }
    let trailers = tokio::time::timeout(PATIENCE, body.trailers())
        .await
        .map_err(|_| format!("the answer's trailers stopped within {PATIENCE:?}"))?
        .map_err(|error| format!("the answer's trailers were cut: {error}"))?;
    let trailer_status = trailers.as_ref().and_then(|t| header(t, "grpc-status"));
    Ok(TlsAnswer {
        alpn,
        leaf,
        http_status,
        content_type,
        grpc_status: trailer_status.or(head_status),
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

fn boot(cert_pem: &str, key_pem: &str) -> Node {
    Deployment::new("a2a-grpc-tls")
        .data_tls(cert_pem, key_pem)
        .section(&format!(
            "agents:\n  format: 2\n  agents:\n    {AGENT}:\n      \
             url: \"http://127.0.0.1:{}/a2a\"\n      pin: unpinned\n",
            closed_port()
        ))
        .boot()
}

#[test]
fn e2e_a2a_grpc_tls_served_over_tls_not_plaintext() {
    let (ca, leaf, key) = ca_and_leaf();
    let node = boot(&leaf, &key);
    // The plane's audience is `<public_url>/a2a`, and the TLS deployment publishes `https://`.
    let token = node
        .mint(&json!({
            "name": "e2e-a2a-grpc-tls",
            "audience": format!("https://127.0.0.1:{}/a2a", node.data),
        }))
        .token;

    // Over TLS: the handshake completes against the configured certificate, agrees HTTP/2, and the
    // binding answers the call as gRPC.
    let answer = runtime()
        .block_on(call_over_tls(node.data, grpc_client(&ca), &token))
        .unwrap_or_else(|why| panic!("the gRPC call over TLS failed: {why}"));
    assert_eq!(
        answer.leaf,
        der_of(&leaf),
        "the listener presents exactly the configured certificate: {answer:?}"
    );
    assert_eq!(
        answer.alpn.as_deref(),
        Some(&b"h2"[..]),
        "gRPC over TLS agrees HTTP/2 by ALPN: {answer:?}"
    );
    assert_eq!(
        answer.http_status, 200,
        "gRPC answers are HTTP 200: {answer:?}"
    );
    assert!(
        answer
            .content_type
            .as_deref()
            .is_some_and(|t| t.starts_with("application/grpc")),
        "the answer over TLS is gRPC: {answer:?}"
    );
    let status = answer
        .grpc_status
        .as_deref()
        .unwrap_or_else(|| panic!("the answer over TLS carries no grpc-status: {answer:?}"));
    assert!(
        status.parse::<u8>().is_ok_and(|code| code <= 16),
        "grpc-status is a gRPC status code: {answer:?}"
    );
    assert_ne!(
        status, UNAUTHENTICATED,
        "the authenticated call over TLS is admitted by the binding: {answer:?}"
    );

    // In plaintext: the same gRPC call (HTTP/2 with prior knowledge) on the same port is not served.
    let plaintext = runtime().block_on(e2e_support::grpc_call(
        node.data,
        PATH,
        &[("authorization".to_owned(), bearer(&token))],
        &[EMPTY_MESSAGE.to_vec()],
    ));
    assert!(
        plaintext.is_err(),
        "a plaintext gRPC call to the TLS data listener must not be served: {plaintext:?}"
    );
    // Nor is plaintext HTTP/1.1.
    assert!(
        !crate::common::boot::healthz_answers(node.data),
        "a plaintext HTTP/1.1 request to the TLS data listener must not be served"
    );
}
