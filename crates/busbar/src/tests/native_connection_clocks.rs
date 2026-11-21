// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTION'S REQUEST DEADLINE, ON THE WIRE. A request whose body stops coming is ended at
//! its deadline (`limits.request_body_read_timeout_secs` after its arrival): the connection's
//! supervisor ends the connection (CR_TIMEOUT). The supervisor holds ONE clock for its requests'
//! deadlines across its loop passes, so on a kept-alive connection the deadline a later request
//! is held to must be its OWN: a request that arrives after an earlier one was answered is ended
//! at its own arrival plus the limit, never at the answered request's deadline, and it is ended.
//!
//! Driven end to end on the shared native-listener fixture (`native_listener_fixture.rs`): a real
//! socket, the real native data listener and its supervisor.

use super::*;

use crate::native_listener_fixture::{with_native_fixture, Deployment, RateCard};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The deployment's request deadline (`limits.request_body_read_timeout_secs`).
const LIMIT: Duration = Duration::from_secs(1);
/// How long any one step may take before the test names it stuck.
const STEP: Duration = Duration::from_secs(10);

/// The bare deployment (core's own public routes, the anonymous caller) with a one-second
/// request deadline.
fn deployment() -> Deployment {
    let mut deployment = Deployment::bare(RateCard {
        lanes: busbar_contract::json::json!({}),
        per_request_fee: 0,
    });
    deployment.sections.push_str(&format!(
        "limits:\n  request_body_read_timeout_secs: {}\n",
        LIMIT.as_secs()
    ));
    deployment
}

/// Read one whole HTTP/1.1 answer from `conn` (its length stated or its chunks ended) and hand
/// back its status.
async fn answer(conn: &mut tokio::net::TcpStream) -> u16 {
    let mut seen = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = tokio::time::timeout(STEP, conn.read(&mut chunk))
            .await
            .expect("the answer arrives within a step")
            .expect("the answer reads");
        assert!(
            read > 0,
            "the connection closed before its answer was whole"
        );
        seen.extend_from_slice(&chunk[..read]);
        let Some(end) = seen.windows(4).position(|window| window == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&seen[..end]).into_owned();
        let body = &seen[end + 4..];
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("the answer has a status line: {head}"));
        let field = |name: &str| {
            head.lines().skip(1).find_map(|line| {
                let (field, value) = line.split_once(':')?;
                field
                    .trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_ascii_lowercase())
            })
        };
        let whole = match field("content-length") {
            Some(length) => {
                body.len()
                    >= length
                        .parse::<usize>()
                        .unwrap_or_else(|_| panic!("a numeric content-length: {head}"))
            }
            None if field("transfer-encoding").as_deref() == Some("chunked") => {
                body.ends_with(b"0\r\n\r\n")
            }
            None => panic!("a kept-alive answer states its length or chunks: {head}"),
        };
        if whole {
            return status;
        }
    }
}

/// Wait until the server ends `conn` (end of stream, or a reset), at most a step.
async fn ended(conn: &mut tokio::net::TcpStream) {
    let mut chunk = [0_u8; 4096];
    tokio::time::timeout(STEP, async {
        loop {
            match conn.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                // Whatever the transport writes as the connection ends is not judged here.
                Ok(_) => {}
            }
        }
    })
    .await
    .expect("the connection is ended at its request's deadline, within a step");
}

/// A stalled request on a kept-alive connection is ended at ITS OWN deadline: the connection's
/// first request is answered and the connection kept; a second request arrives later and its
/// body stops coming; the connection is ended no sooner than the limit after the second
/// request's arrival (the first request's deadline, which passes earlier, ends nothing), and
/// it is ended (a clock that never passes would leave it open).
#[tokio::test]
async fn a_kept_alive_connections_stalled_request_is_ended_at_its_own_deadline() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    with_native_fixture(deployment(), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let mut conn = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the native listener");
        conn.set_nodelay(true).expect("TCP_NODELAY");

        // The first request: answered, and the connection kept.
        conn.write_all(
            format!(
                "GET {} HTTP/1.1\r\nHost: fixture\r\n\r\n",
                busbar_kernel::auth::LIVEZ_PATH
            )
            .as_bytes(),
        )
        .await
        .expect("send the first request");
        assert_eq!(
            answer(&mut conn).await,
            200,
            "the liveness probe is answered"
        );

        // Past half the limit: the first request's deadline would pass before the second's.
        tokio::time::sleep(LIMIT * 6 / 10).await;

        // The second request: its head and part of its body, then nothing more.
        let sent = Instant::now();
        conn.write_all(
            b"POST /fixture-stalled-body HTTP/1.1\r\nHost: fixture\r\n\
              Content-Type: application/octet-stream\r\nContent-Length: 64\r\n\r\n01234567",
        )
        .await
        .expect("send the stalled request");
        ended(&mut conn).await;
        let after = sent.elapsed();
        assert!(
            after >= LIMIT - Duration::from_millis(50),
            "the connection was ended {after:?} after the stalled request arrived: before its own \
             deadline ({LIMIT:?}), at the answered request's"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(STEP, serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
