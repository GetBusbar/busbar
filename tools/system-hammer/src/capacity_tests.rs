// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A gateway that runs out of room is never a green run ([`crate::capacity`]).

use crate::capacity;
use crate::driver::{self, Plan, Proto, Req, Shape};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const JOURNAL: &str =
    r#"{"error":{"message":"audit journal is at capacity; durability unavailable"}}"#;
const PLANE: &str = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"plane audit evidence queue is at capacity; durability unavailable"}}"#;
/// What a caller reads when the plane audit queue fills after its request was admitted.
const GENERIC: &str = r#"{"error":{"code":"unavailable","message":"The gateway is at capacity. Please retry shortly."}}"#;

/// A server whose n-th answer (from 0) is `answer(n)`.
async fn serve(answer: fn(u64) -> (u16, &'static str)) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = Arc::new(AtomicU64::new(0));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let served = Arc::clone(&served);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |_req| {
                    let (status, body) = answer(served.fetch_add(1, Ordering::Relaxed));
                    let mut reply = http::Response::new(http_body_util::Full::new(
                        bytes::Bytes::from_static(body.as_bytes()),
                    ));
                    *reply.status_mut() = http::StatusCode::from_u16(status).unwrap();
                    async move { Ok::<_, std::convert::Infallible>(reply) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// Ten arrivals in every 100 ms, on one connection: each is sent, in order, however slow the machine is.
fn arrivals(addr: SocketAddr, warmup: Duration) -> Plan {
    Plan {
        addr,
        proto: Proto::H1,
        reqs: vec![Req {
            method: http::Method::GET,
            path: "/".into(),
            headers: Vec::new(),
            body: bytes::Bytes::new(),
            expect_status: 200,
            expect_contains: None,
            form_begin: None,
            weight: 1,
            sign: None,
        }],
        shape: Shape::Open {
            rate: 100.0,
            connections: 1,
        },
        start: Instant::now(),
        warmup,
        measure: Duration::from_millis(100),
        timeout: Duration::from_secs(30),
        h2_inflight: 1,
    }
}

#[tokio::test]
async fn a_capacity_503_is_counted_apart_from_every_other_failure() {
    let addr = serve(|n| match n % 5 {
        0 => (503, JOURNAL),
        1 => (503, PLANE),
        2 => (503, GENERIC),
        3 => (503, r#"{"error":{"message":"the upstream is overloaded"}}"#),
        _ => (200, "ok"),
    })
    .await;
    let (out, first) = driver::run(arrivals(addr, Duration::ZERO)).await;
    let count = |cause: &str| out.errors.get(cause).copied().unwrap_or(0);
    assert_eq!(
        (count("capacity 503"), count("status 503"), out.ok),
        (6, 2, 2),
        "{:?} {first:?}",
        out.errors
    );
}

#[tokio::test]
async fn a_capacity_503_of_the_warmup_is_counted_too() {
    let addr = serve(|n| if n == 0 { (503, JOURNAL) } else { (200, "ok") }).await;
    let (out, first) = driver::run(arrivals(addr, Duration::from_millis(100))).await;
    assert_eq!(
        out.errors.get("capacity 503"),
        Some(&1),
        "{:?} {first:?}",
        out.errors
    );
}

#[test]
fn only_a_503_that_names_its_capacity_is_the_gateway_out_of_room() {
    for body in [JOURNAL, PLANE, GENERIC] {
        assert!(capacity::refused(503, Some(body.as_bytes())), "{body}");
        assert!(!capacity::refused(429, Some(body.as_bytes())), "{body}");
    }
    assert!(!capacity::refused(503, Some(b"the upstream is overloaded")));
    assert!(!capacity::refused(503, None));
}

#[tokio::test]
async fn a_later_502_keeps_its_response_evidence_after_the_first_503() {
    let addr = serve(|n| match n {
        0 => (503, JOURNAL),
        1 => (502, r#"{"error":"the upstream response was invalid"}"#),
        _ => (200, "ok"),
    })
    .await;
    let (out, first) = driver::run(arrivals(addr, Duration::ZERO)).await;
    assert!(first.unwrap().contains("status 503"));
    assert_eq!(out.errors.get("capacity 503"), Some(&1));
    assert_eq!(out.errors.get("status 502"), Some(&1));
    assert_eq!(
        out.status_samples[&503],
        "GET other -> status 503 (capacity)"
    );
    assert_eq!(
        out.status_samples[&502],
        "GET other -> status 502 (unclassified)"
    );
}

#[test]
fn a_counted_refusal_or_a_logged_full_queue_is_saturation_and_nothing_else_is() {
    let log = std::env::temp_dir().join(format!("hammer-capacity-{}.log", std::process::id()));
    let errors = |cause: &str| BTreeMap::from([(cause.to_owned(), 3u64)]);
    let (load, other) = (errors("probe capacity 503"), errors("status 503"));

    std::fs::write(&log, " WARN busbar: something else\n").unwrap();
    assert_eq!(capacity::saturated(&[&other], &log), None);
    let why = capacity::saturated(&[&other, &load], &log).expect("the refusals");
    assert!(why.contains("3 x capacity 503"), "{why}");

    // An answer cut half way leaves only the gateway's own line.
    for (line, kind) in [
        (
            "exchange failed: plane audit evidence queue is at capacity; private-customer",
            "plane audit evidence queue is at capacity",
        ),
        (
            "audit: the uncommitted journal is full; private-token",
            "the uncommitted journal is full",
        ),
    ] {
        std::fs::write(&log, format!(" WARN busbar: up\n WARN busbar: {line}\n")).unwrap();
        let why = capacity::saturated(&[&other], &log).expect("the logged line");
        assert_eq!(why, format!("the gateway ran out of room: {kind}"));
    }

    std::fs::remove_file(&log).unwrap();
    assert!(
        capacity::saturated(&[], &log).is_some(),
        "a log that cannot be read proves nothing"
    );
}
