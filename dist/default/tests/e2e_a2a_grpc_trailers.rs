// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A gRPC binding on the data listener (`/lf.a2a.v1.A2AService/{method}`): a gRPC call is
//! an HTTP/2 request whose body ends in trailers, and its answer ends in trailers too
//! (`grpc-status`). A caller that sends request trailers keeps its connection, and every answer,
//! even a refusal, closes with a `grpc-status` the caller can read (gRPC over HTTP/2: a status
//! in the closing trailers, or in the head of a trailers-only answer).

#![cfg(unix)]
#![cfg(linked_section_agents)]

mod common;
mod e2e_support;

use std::time::Duration;

use busbar_contract::json::json;
use bytes::Bytes;
use e2e_support::{bearer, closed_port, Deployment, Node};

/// The registered agent's name.
const AGENT: &str = "grpc-agent";

/// How long the caller waits for any part of an answer.
const PATIENCE: Duration = Duration::from_secs(20);

/// One gRPC message of length zero: the compression flag, then a four-byte length.
const EMPTY_MESSAGE: [u8; 5] = [0, 0, 0, 0, 0];

fn boot(tag: &str) -> Node {
    Deployment::new(tag)
        .section(&format!(
            "agents:\n  format: 2\n  agents:\n    {AGENT}:\n      \
             url: \"http://127.0.0.1:{}/a2a\"\n      pin: unpinned\n",
            closed_port()
        ))
        .boot()
}

/// The plane's audience, `<public_url>/a2a` (docs/a2a.md "The audience"): the gRPC leg's tokens are
/// audience-checked too, so the caller's key is bound to it.
fn audience(node: &Node) -> String {
    format!("http://127.0.0.1:{}/a2a", node.data)
}

/// What a gRPC call came back as.
#[derive(Debug)]
struct Answer {
    http_status: u16,
    content_type: Option<String>,
    /// `grpc-status` from the head (trailers-only answer) or the closing trailers.
    grpc_status: Option<String>,
    /// The answer's body, as text (a refusal in the wrong representation shows here).
    #[allow(dead_code)] // TODO(lint-debt): captured for diagnosis, not asserted on
    body: String,
}

/// Call `method` of the A2A service with one empty message; the request ends in trailers when
/// `request_trailers` is set, else in an empty data frame.
async fn call(
    port: u16,
    token: &str,
    method: &str,
    request_trailers: bool,
) -> Result<Answer, String> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|error| format!("connect: {error}"))?;
    let (client, connection) = h2::client::handshake(tcp)
        .await
        .map_err(|error| format!("the HTTP/2 handshake: {error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut client = client.ready().await.map_err(|error| error.to_string())?;
    let request = http::Request::builder()
        .method("POST")
        .uri(format!(
            "http://127.0.0.1:{port}/lf.a2a.v1.A2AService/{method}"
        ))
        .header("authorization", bearer(token))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|error| format!("the request head: {error}"))?;
    let (response, mut stream) = client
        .send_request(request, false)
        .map_err(|error| format!("open the call: {error}"))?;
    if request_trailers {
        stream
            .send_data(Bytes::from_static(&EMPTY_MESSAGE), false)
            .map_err(|error| format!("send the message: {error}"))?;
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-e2e-trailer", http::HeaderValue::from_static("1"));
        stream
            .send_trailers(trailers)
            .map_err(|error| format!("send the request trailers: {error}"))?;
    } else {
        stream
            .send_data(Bytes::from_static(&EMPTY_MESSAGE), true)
            .map_err(|error| format!("send the message: {error}"))?;
    }

    let response = tokio::time::timeout(PATIENCE, response)
        .await
        .map_err(|_| format!("no answer within {PATIENCE:?}"))?
        .map_err(|error| format!("the connection was cut before an answer: {error}"))?;
    let http_status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let head_status = response
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut body = response.into_body();
    let mut text = Vec::new();
    while let Some(data) = tokio::time::timeout(PATIENCE, body.data())
        .await
        .map_err(|_| format!("the answer's body stopped within {PATIENCE:?}"))?
    {
        let data = data.map_err(|error| format!("the answer's body was cut: {error}"))?;
        text.extend_from_slice(&data);
        body.flow_control()
            .release_capacity(data.len())
            .map_err(|error| format!("release the answer's window: {error}"))?;
    }
    let trailers = tokio::time::timeout(PATIENCE, body.trailers())
        .await
        .map_err(|_| format!("the answer's trailers stopped within {PATIENCE:?}"))?
        .map_err(|error| format!("the answer's trailers were cut: {error}"))?;
    let trailer_status = trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    Ok(Answer {
        http_status,
        content_type,
        grpc_status: trailer_status.or(head_status),
        body: String::from_utf8_lossy(&text).into_owned(),
    })
}

fn run(node: &Node, token: &str, method: &str, request_trailers: bool) -> Answer {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(call(node.data, token, method, request_trailers))
        .unwrap_or_else(|why| {
            panic!("{method} (request trailers: {request_trailers}) failed: {why}")
        })
}

fn assert_closes_with_status(answer: &Answer, what: &str) {
    assert_eq!(
        answer.http_status, 200,
        "{what}: gRPC answers are HTTP 200: {answer:?}"
    );
    assert!(
        answer
            .content_type
            .as_deref()
            .is_some_and(|t| t.starts_with("application/grpc")),
        "{what}: the answer is gRPC: {answer:?}"
    );
    let status = answer
        .grpc_status
        .as_deref()
        .unwrap_or_else(|| panic!("{what}: the answer carries no grpc-status: {answer:?}"));
    assert!(
        status.parse::<u8>().is_ok_and(|code| code <= 16),
        "{what}: grpc-status is a gRPC status code: {answer:?}"
    );
}

#[test]
fn e2e_a2a_grpc_trailers_call_whose_request_ends_in_trailers_is_answered_with_a_grpc_status() {
    let node = boot("a2a-grpc-trailers");
    let key = node.mint(&json!({ "name": "e2e-a2a-grpc", "audience": audience(&node) }));

    let with = run(&node, &key.token, "GetTask", true);
    assert_closes_with_status(&with, "a request with trailers");

    let without = run(&node, &key.token, "GetTask", false);
    assert_closes_with_status(&without, "a request without trailers");
    assert_eq!(
        with.grpc_status, without.grpc_status,
        "request trailers change nothing about the answer: {with:?} vs {without:?}"
    );
}

#[test]
fn e2e_a2a_grpc_trailers_refused_call_still_closes_with_a_grpc_status_in_trailers() {
    let node = boot("a2a-grpc-refusal");
    let key = node.mint(&json!({ "name": "e2e-a2a-grpc-refusal", "audience": audience(&node) }));

    // A method the service does not have: refused, and refused in gRPC's own representation.
    let answer = run(&node, &key.token, "NoSuchMethod", true);
    assert_closes_with_status(&answer, "an unknown method");
    assert_ne!(
        answer.grpc_status.as_deref(),
        Some("0"),
        "an unknown method is not OK: {answer:?}"
    );
}
