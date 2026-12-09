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
    let mut deployment = Deployment::bare(RateCard::unpriced());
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

/// A RUNNING UPLOAD IS NEVER CUT AS IDLE: on a kept-alive connection whose first request was
/// answered, a second request whose body keeps coming (2 KiB a second, above the throughput
/// floor, under a 120 s request deadline) for 36 seconds is read to its end and answered: the
/// connection holds a request the whole time, whatever the idle close after the first request.
#[tokio::test]
async fn a_kept_alive_connections_running_upload_is_not_cut_as_idle() {
    const CHUNK: usize = 2048;
    const CHUNKS: usize = 36;
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let mut deployment = Deployment::bare(RateCard::unpriced());
    deployment
        .sections
        .push_str("limits:\n  request_body_read_timeout_secs: 120\n");
    with_native_fixture(deployment, |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let mut conn = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect to the native listener");
        conn.set_nodelay(true).expect("TCP_NODELAY");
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
        let answered = Instant::now();
        tokio::time::sleep(Duration::from_secs(5)).await;
        conn.write_all(
            format!(
                "POST /fixture-running-upload HTTP/1.1\r\nHost: fixture\r\n\
                 Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                CHUNK * CHUNKS
            )
            .as_bytes(),
        )
        .await
        .expect("send the upload's head");
        let chunk = [b'u'; CHUNK];
        for _ in 0..CHUNKS {
            conn.write_all(&chunk)
                .await
                .expect("the upload is still read: its connection was not cut");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(answered.elapsed() > Duration::from_secs(35));
        let mut seen = Vec::new();
        let mut buffer = [0_u8; 4096];
        while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = tokio::time::timeout(STEP, conn.read(&mut buffer))
                .await
                .expect("the upload is answered within a step")
                .expect("the answer reads");
            assert!(read > 0, "the connection was cut during its running upload");
            seen.extend_from_slice(&buffer[..read]);
        }
        assert!(
            seen.starts_with(b"HTTP/1.1 "),
            "the upload is answered: {}",
            String::from_utf8_lossy(&seen)
        );
        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(STEP, serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// AN IDLE HTTP/1.1 KEEP-ALIVE CONNECTION is closed 30 seconds after its last request: the
/// connection's first request is answered and kept, then nothing more is sent; it is ended by
/// 35 seconds after the answer (whatever is written as it ends is not judged).
#[tokio::test]
async fn an_idle_http1_keep_alive_connection_is_closed_30_seconds_after_its_last_request() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    with_native_fixture(
        Deployment::bare(RateCard::unpriced()),
        |fixture| async move {
            let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
            let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
            let mut conn = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connect to the native listener");
            conn.set_nodelay(true).expect("TCP_NODELAY");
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
            let answered = Instant::now();
            // Still open at 29 s: nothing to read, and not ended (an early close fails here).
            tokio::time::sleep(Duration::from_secs(29)).await;
            let mut probe = [0_u8; 1];
            match conn.try_read(&mut probe) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                other => panic!("the idle connection is not open at 29 s: {other:?}"),
            }
            ended(&mut conn).await;
            assert!(
                answered.elapsed() <= Duration::from_secs(36),
                "the idle keep-alive connection was not closed by 35 s"
            );
            shutdown_tx.send(()).expect("signal the listener to stop");
            tokio::time::timeout(STEP, serving)
                .await
                .expect("the listener stops once shutdown fires")
                .expect("the listener task joins");
        },
    )
    .await;
}

/// One HTTP/2 frame: its type, flags, stream and payload.
type Frame = (u8, u8, u32, Vec<u8>);

/// Write one HTTP/2 frame.
async fn send_frame(
    conn: &mut tokio::net::TcpStream,
    kind: u8,
    flags: u8,
    stream: u32,
    payload: &[u8],
) {
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags]);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    conn.write_all(&frame).await.expect("write an HTTP/2 frame");
}

/// Read the next HTTP/2 frame; `None` once the server ended the connection (end of stream or a
/// reset). A server SETTINGS is acknowledged as it is read.
async fn next_frame(conn: &mut tokio::net::TcpStream) -> Option<Frame> {
    let mut head = [0_u8; 9];
    conn.read_exact(&mut head).await.ok()?;
    let length = usize::try_from(u32::from_be_bytes([0, head[0], head[1], head[2]])).unwrap();
    let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    let mut payload = vec![0_u8; length];
    conn.read_exact(&mut payload).await.ok()?;
    if head[3] == 0x4 && head[4] & 0x1 == 0 {
        // SETTINGS ACK; a connection the server is ending may refuse it, and that is not judged.
        let _ = conn.write_all(&[0, 0, 0, 0x4, 0x1, 0, 0, 0, 0]).await;
    }
    Some((head[3], head[4], stream, payload))
}

/// Open an HTTP/2 prior-knowledge connection: its preface and a SETTINGS of `settings`.
async fn http2_open(addr: std::net::SocketAddr, settings: &[u8]) -> tokio::net::TcpStream {
    let mut conn = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect to the native listener");
    conn.set_nodelay(true).expect("TCP_NODELAY");
    conn.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .expect("send the HTTP/2 preface");
    send_frame(&mut conn, 0x4, 0, 0, settings).await;
    conn
}

/// Send the liveness probe's request on `stream` of `conn` (HEADERS, END_STREAM | END_HEADERS).
async fn http2_ask_livez(conn: &mut tokio::net::TcpStream, stream: u32) {
    // HPACK: :method GET, :scheme http, :path and :authority as literals of indexed names.
    let path = busbar_kernel::auth::LIVEZ_PATH.as_bytes();
    let mut block = vec![0x82, 0x86, 0x04, u8::try_from(path.len()).unwrap()];
    block.extend_from_slice(path);
    block.extend_from_slice(b"\x01\x07fixture");
    send_frame(conn, 0x1, 0x5, stream, &block).await;
}

/// A SLOW READER'S ANSWER IS NEVER CUT AS IDLE: an HTTP/2 client that grants no flow-control
/// window (SETTINGS_INITIAL_WINDOW_SIZE 0) receives its answer's head and none of its body for 36
/// seconds; the connection is not ended in that time, and once the client opens the window the
/// body ("ok") arrives whole.
#[tokio::test]
async fn a_slow_readers_unfinished_http2_answer_is_not_cut_as_idle() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    // The answer is held past the default 30 s request deadline: the deadline is raised so only
    // an idle close could end it.
    let mut deployment = Deployment::bare(RateCard::unpriced());
    deployment
        .sections
        .push_str("limits:\n  request_body_read_timeout_secs: 120\n");
    with_native_fixture(deployment, |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        // SETTINGS_INITIAL_WINDOW_SIZE (0x4) = 0.
        let mut conn = http2_open(addr, &[0, 0x4, 0, 0, 0, 0]).await;
        http2_ask_livez(&mut conn, 1).await;
        loop {
            let (kind, flags, stream, payload) = tokio::time::timeout(STEP, next_frame(&mut conn))
                .await
                .expect("the answer's head arrives within a step")
                .expect("the connection stays open");
            assert_ne!(kind, 0x7, "the server went away: {payload:?}");
            if stream == 1 && kind == 0x1 {
                assert_eq!(flags & 0x1, 0, "the answer has a body still to send");
                break;
            }
        }
        let held = tokio::time::Instant::now();
        let until = held + Duration::from_secs(36);
        while let Ok(frame) = tokio::time::timeout_at(until, next_frame(&mut conn)).await {
            let (kind, _, stream, payload) = frame
                .expect("the slow reader's connection was cut while its answer was unfinished");
            assert_ne!(
                kind, 0x7,
                "the server went away while the answer was unfinished"
            );
            assert!(
                !(stream == 1 && kind == 0x0 && !payload.is_empty()),
                "body sent past a closed window"
            );
        }
        // WINDOW_UPDATE on stream 1, 1024 bytes.
        send_frame(&mut conn, 0x8, 0, 1, &1024_u32.to_be_bytes()).await;
        let mut body = Vec::new();
        loop {
            let (kind, flags, stream, payload) = tokio::time::timeout(STEP, next_frame(&mut conn))
                .await
                .expect("the body arrives within a step once the window opens")
                .expect("the connection stays open until the body ended");
            assert_ne!(kind, 0x7, "the server went away before the body ended");
            if stream != 1 {
                continue;
            }
            if kind == 0x0 {
                body.extend_from_slice(&payload);
            }
            if (kind == 0x0 || kind == 0x1) && flags & 0x1 != 0 {
                break;
            }
        }
        assert_eq!(body, b"ok", "the held answer arrives whole");
        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(STEP, serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// THE IDLE CLOSE AFTER THE FIRST REQUEST (THREAT_MODEL, HTTP/2): an HTTP/2 connection with no
/// active handler and no unfinished request or response body is closed 30 seconds after its
/// last request ended, and control frames (a PING) do not extend that.
const IDLE: Duration = Duration::from_secs(30);

/// Have the liveness probe answered on `stream` of `conn`: hands back when its answer ended.
async fn http2_get(conn: &mut tokio::net::TcpStream, stream: u32) -> tokio::time::Instant {
    http2_ask_livez(conn, stream).await;
    let mut status = None;
    loop {
        let (kind, flags, on, payload) = tokio::time::timeout(STEP, next_frame(conn))
            .await
            .expect("the answer arrives within a step")
            .expect("the connection stays open until its answer ended");
        assert_ne!(
            kind, 0x7,
            "the server went away before its answer: {payload:?}"
        );
        if on != stream {
            continue;
        }
        if kind == 0x1 && status.is_none() {
            status = payload.first().copied();
        }
        if (kind == 0x0 || kind == 0x1) && flags & 0x1 != 0 {
            break;
        }
    }
    // HPACK static index 8: `:status 200`.
    assert_eq!(status, Some(0x88), "the liveness probe is answered 200");
    tokio::time::Instant::now()
}

/// Send a PING and read until its acknowledgement: the connection is still served.
async fn pinged(conn: &mut tokio::net::TcpStream) {
    send_frame(conn, 0x6, 0, 0, b"idle-png").await;
    loop {
        let (kind, flags, _, payload) = tokio::time::timeout(STEP, next_frame(conn))
            .await
            .expect("the PING is answered within a step")
            .expect("the connection is still open");
        assert_ne!(
            kind, 0x7,
            "the server went away while the connection was live"
        );
        if kind == 0x6 && flags & 0x1 != 0 && payload == b"idle-png" {
            return;
        }
    }
}

/// Whether the server ends `conn` before `until` (whatever it writes as it ends is not judged).
async fn ends_before(conn: &mut tokio::net::TcpStream, until: tokio::time::Instant) -> bool {
    tokio::time::timeout_at(until, async { while next_frame(conn).await.is_some() {} })
        .await
        .is_ok()
}

/// Spawn the listener of `deployment`, answer one HTTP/2 request, then hold the connection idle
/// with control frames only (`pings` of them, evenly spread over the first 29 seconds; each is
/// answered while the connection stands): it is closed by 35 seconds after its answer all the
/// same (30 s, plus a margin for the test's own scheduling).
async fn an_idle_http2_connection_is_closed_after_30_seconds(deployment: Deployment, pings: u32) {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    with_native_fixture(deployment, move |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let mut conn = http2_open(addr, &[]).await;
        let answered = http2_get(&mut conn, 1).await;
        let last = IDLE - Duration::from_secs(1);
        for ping in 1..=pings {
            tokio::time::sleep_until(answered + last * ping / pings).await;
            pinged(&mut conn).await;
        }
        assert!(
            ends_before(&mut conn, answered + IDLE + Duration::from_secs(5)).await,
            "an idle HTTP/2 connection is still open {:?} after its last request ended; control \
             frames must not hold it past {IDLE:?}",
            answered.elapsed()
        );
        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(STEP, serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}

/// THE PARKED PATH: a plain connection gone quiet is parked at the housekeeping tick (the
/// default 100 ms), with no timer of its own after its first request. One PING at 29 seconds
/// wakes it and it parks again; it is closed by 35 seconds all the same.
#[tokio::test]
async fn a_parked_idle_http2_connection_is_closed_30_seconds_after_its_last_request() {
    an_idle_http2_connection_is_closed_after_30_seconds(Deployment::bare(RateCard::unpriced()), 1)
        .await;
}

/// THE ACTIVE SUPERVISOR'S CLOCK, on a plain connection held unparked: the housekeeping tick is
/// set past the test's end, so the connection is never parked and only the supervisor's request
/// clock can close it. A PING every second does not extend it. (A TLS connection always takes
/// this path, but no fixture serves a TLS listener, so none is driven here.)
#[tokio::test]
async fn an_unparked_idle_http2_connection_is_closed_30_seconds_after_its_last_request_whatever_its_pings(
) {
    let mut deployment = Deployment::bare(RateCard::unpriced());
    deployment
        .sections
        .push_str("advanced:\n  usage_flush_interval_ms: 120000\n");
    an_idle_http2_connection_is_closed_after_30_seconds(deployment, 29).await;
}

/// A NEW REQUEST RESETS THE IDLE CLOCK: a second request at 20 seconds is answered, a PING at 25
/// seconds after its answer (about 45 s after the first) is still answered, and the connection
/// is closed by 35 seconds after the second answer (about 55 s after the first).
#[tokio::test]
async fn a_second_http2_request_restarts_the_idle_close_from_its_own_answer() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    with_native_fixture(
        Deployment::bare(RateCard::unpriced()),
        |fixture| async move {
            let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
            let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
            let mut conn = http2_open(addr, &[]).await;
            let first = http2_get(&mut conn, 1).await;
            tokio::time::sleep_until(first + Duration::from_secs(20)).await;
            let second = http2_get(&mut conn, 3).await;
            tokio::time::sleep_until(second + Duration::from_secs(25)).await;
            pinged(&mut conn).await;
            assert!(
                ends_before(&mut conn, second + IDLE + Duration::from_secs(5)).await,
                "the connection is still open {:?} after its second request ended",
                second.elapsed()
            );
            shutdown_tx.send(()).expect("signal the listener to stop");
            tokio::time::timeout(STEP, serving)
                .await
                .expect("the listener stops once shutdown fires")
                .expect("the listener task joins");
        },
    )
    .await;
}
