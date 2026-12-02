// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's native listener cases recovered from transport-http's deleted
//! tests/root/listener_framed.rs (merge 33652d3): they tested core's listener, not the plugin.
//! Each states the behaviour its original stated, on the current native listener: over the real
//! admitted HTTP image (`crate::tests::native_listener`, BUSBAR_NATIVE_LISTENER_FIXTURE), on the
//! connection's input ledger (`NativeIngress`), or on the response producer (`ResponsePieces`).
//! Original cases not recovered here are named in the card report with what they wait on.

use super::*;
use busbar_plugin_sdk::records::Records;

#[cfg(unix)]
#[path = "native_listener_observer.rs"]
mod native_listener_observer;

#[cfg(unix)]
use native_listener_observer::{IngestFailure, Input, ObservedNativeHttp};
#[cfg(unix)]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Serve the real fixture with its actual HTTP port behind the observer.
#[cfg(unix)]
async fn with_observed<F, Fut>(exercise: F)
where
    F: FnOnce(std::net::SocketAddr, Arc<ObservedNativeHttp>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
    let observed = Arc::new(std::sync::Mutex::new(None));
    let wrapped = observed.clone();
    crate::tests::native_listener::with_real_http(
        move |port| {
            let port = ObservedNativeHttp::new(port);
            *wrapped.lock().unwrap() = Some(port.clone());
            let port: Arc<dyn TransportPort> = port;
            Some(port)
        },
        move |addr| async move {
            let port = observed.lock().unwrap().as_ref().unwrap().clone();
            exercise(addr, port).await;
        },
    )
    .await
    .expect("the listener serves and drains its actual workers");
}

/// One HTTP/1.1 answer, read until its stated content length is in.
#[cfg(unix)]
async fn answer(s: &mut tokio::net::TcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&got).into_owned();
        if let Some(at) = text.find("\r\n\r\n") {
            let len = text[..at]
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if got.len() >= at + 4 + len {
                return text;
            }
        }
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf))
            .await
            .expect("the answer arrives")
            .expect("the socket reads");
        assert_ne!(
            n, 0,
            "the socket closed before the complete response arrived: {text:?}"
        );
        got.extend_from_slice(&buf[..n]);
    }
}

/// Everything the peer writes until it closes, bounded.
#[cfg(unix)]
async fn to_close(s: &mut tokio::net::TcpStream, within: Duration) -> Vec<u8> {
    let mut wire = Vec::new();
    tokio::time::timeout(within, (&mut *s).take(16 * 1024 + 1).read_to_end(&mut wire))
        .await
        .expect("the server closes the connection")
        .expect("the socket reads to its end");
    assert!(wire.len() <= 16 * 1024, "bounded answer");
    wire
}

/// Wait until the real port has taken `count` ingests since its last `arm`.
#[cfg(unix)]
async fn ingested(port: &ObservedNativeHttp, count: usize) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while port.ingests() < count {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the written bytes reach the actual port");
}

#[cfg(unix)]
fn heads(inputs: &[Input]) -> Vec<(u64, String, String)> {
    inputs
        .iter()
        .filter_map(|input| match input {
            Input::Head {
                stream,
                method,
                target,
                ..
            } => Some((*stream, method.clone(), target.clone())),
            _ => None,
        })
        .collect()
}

#[cfg(unix)]
fn body_of(inputs: &[Input], of: u64) -> Vec<u8> {
    inputs
        .iter()
        .filter_map(|input| match input {
            Input::Body { stream, bytes } if *stream == of => Some(bytes.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

#[cfg(unix)]
fn ended(inputs: &[Input], of: u64) -> bool {
    inputs.contains(&Input::End(of))
        || inputs
            .iter()
            .any(|input| matches!(input, Input::Head { stream, end: true, .. } if *stream == of))
}

// ---- the real admitted HTTP image on the native listener ----

#[cfg(unix)]
#[tokio::test]
async fn the_data_listener_is_served_through_its_framers_accept_side() {
    with_observed(|addr, observed| async move {
        let mut s = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connects");
        s.write_all(b"GET /livez HTTP/1.1\r\nhost: t\r\n\r\n")
            .await
            .expect("writes");
        let got = answer(&mut s).await;
        assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got:?}");
        assert!(got.contains("content-length: 2\r\n"), "{got:?}");
        assert_eq!(got.split_once("\r\n\r\n").unwrap().1, "ok");
        assert_eq!(
            observed.response_heads(200),
            1,
            "the response head went down through the actual framer exactly once"
        );
        assert_eq!(
            observed.accepting_begins(),
            1,
            "the actual native framing begins on the accepting side exactly once"
        );
        s.write_all(b"GET /livez HTTP/1.1\r\nhost: t\r\n\r\n")
            .await
            .unwrap();
        let second = answer(&mut s).await;
        assert!(second.starts_with("HTTP/1.1 200 OK\r\n"), "{second:?}");
        assert!(second.contains("content-length: 2\r\n"), "{second:?}");
        assert_eq!(second.split_once("\r\n\r\n").unwrap().1, "ok");
        assert_eq!(observed.response_heads(200), 2);
        assert_eq!(
            observed.accepting_begins(),
            1,
            "keepalive reuses the original accepted session"
        );
    })
    .await;
}

/// `telemetry.response_headers` security headers on a plaintext listener: every answer (a served
/// route and the refusal of a path no route has, as testssl.sh's `GET /` receives) carries
/// `x-content-type-options: nosniff`, and none carries `strict-transport-security`, which is
/// stated only over TLS (RFC 6797 §7.2).
#[cfg(unix)]
#[tokio::test]
async fn a_plaintext_answer_carries_nosniff_and_never_hsts() {
    with_observed(|addr, _observed| async move {
        for request in [
            b"GET /livez HTTP/1.1\r\nhost: t\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nhost: t\r\n\r\n".as_slice(),
        ] {
            let mut s = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connects");
            s.write_all(request).await.expect("writes");
            let got = answer(&mut s).await;
            let head = got.split_once("\r\n\r\n").map_or(got.as_str(), |(h, _)| h);
            let head = head.to_ascii_lowercase();
            assert!(
                head.contains("\r\nx-content-type-options: nosniff"),
                "{got:?}"
            );
            assert!(!head.contains("strict-transport-security"), "{got:?}");
        }
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn a_data_listener_without_an_accepting_framer_refuses_before_serving_http() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let routed = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&routed);
    // An empty supplier table is refused by native planning before anything binds or serves:
    // no HTTP fallback exists.
    let result = crate::tests::native_listener::with_real_http(
        |_| None,
        move |_| async move {
            seen.fetch_add(1, Ordering::SeqCst);
        },
    )
    .await;
    let error = result.expect_err("a missing data framer must refuse, not select a core HTTP loop");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(
        error
            .to_string()
            .contains("no native transport declares this initial listener slot"),
        "{error}"
    );
    assert_eq!(routed.load(Ordering::SeqCst), 0, "nothing was served");
}

#[cfg(unix)]
#[tokio::test]
async fn actual_http_refuses_complete_malformed_heads_without_waiting_for_more_bytes() {
    with_observed(|addr, observed| async move {
        for request in [
            b"POST / HTTP/1.1\r\nHost: t\r\nbroken-field\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: t\r\ncontent-length: nope\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: t\r\ncontent-length: 18446744073709551616\r\n\r\n"
                .as_slice(),
        ] {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(request).await.unwrap();
            // The client sends nothing more and keeps its side open.
            let wire = to_close(&mut client, Duration::from_secs(10)).await;
            assert!(
                wire.is_empty() || wire.starts_with(b"HTTP/1.1 400"),
                "{}",
                String::from_utf8_lossy(&wire)
            );
        }
        assert!(
            heads(&observed.inputs()).is_empty(),
            "malformed heads publish no request to core: {:?}",
            observed.inputs()
        );
        assert_eq!(observed.response_heads(200), 0);
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn actual_http_streams_a_request_larger_than_its_lent_frame_capacity() {
    with_observed(|addr, observed| async move {
        // Larger than the window core lends a request's input (PLAINTEXT_WINDOW).
        let body = vec![b'x'; PLAINTEXT_WINDOW + 1];
        let mut request = format!(
            "POST /capture HTTP/1.1\r\nHost: t\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(&request).await.unwrap();
        let got = answer(&mut s).await;
        assert!(
            got.starts_with("HTTP/1.1 "),
            "the request is completed and answered: {got:?}"
        );
        let inputs = observed.inputs();
        let heads = heads(&inputs);
        assert_eq!(heads.len(), 1, "one request publishes exactly one head");
        let (stream, method, target) = &heads[0];
        assert_eq!(method, "POST");
        assert_eq!(target, "/capture");
        assert!(
            body_of(&inputs, *stream) == body,
            "the capacity boundary loses or duplicates no payload"
        );
        assert!(ended(&inputs, *stream), "the body reaches its end");
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn actual_http_keeps_fragmented_headers_and_body_until_their_complete_end() {
    with_observed(|addr, observed| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        observed.arm(None);
        s.write_all(b"POST /capture HTTP/1.1\r\nHost: t\r\ncontent-length: 3\r\n")
            .await
            .unwrap();
        ingested(&observed, 1).await;
        assert!(
            observed.inputs().is_empty(),
            "an incomplete header is not published"
        );
        s.write_all(b"\r\na").await.unwrap();
        ingested(&observed, 2).await;
        let inputs = observed.inputs();
        let stream = heads(&inputs)
            .first()
            .map(|(stream, ..)| *stream)
            .expect("the complete head is published");
        assert!(
            !ended(&inputs, stream),
            "an incomplete body has no complete end"
        );
        s.write_all(b"bc").await.unwrap();
        ingested(&observed, 3).await;
        let inputs = observed.inputs();
        assert_eq!(
            body_of(&inputs, stream),
            b"abc",
            "fragmentation neither loses nor duplicates body bytes"
        );
        let heads = heads(&inputs);
        assert_eq!(
            heads.len(),
            1,
            "only one complete request head is published"
        );
        assert_eq!(heads[0].1, "POST");
        assert_eq!(heads[0].2, "/capture");
        assert!(ended(&inputs, stream), "the whole body has its end");
        let got = answer(&mut s).await;
        assert!(got.starts_with("HTTP/1.1 "), "{got:?}");
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn eof_errors_an_unfinished_body_without_invalidating_a_piece_end_body() {
    with_observed(|addr, observed| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"POST /capture HTTP/1.1\r\nHost: t\r\ncontent-length: 5\r\n\r\nwhole")
            .await
            .unwrap();
        // D121: a peer EOF cancels an answer still in flight, so the whole answer is read first.
        let first = answer(&mut s).await;
        s.write_all(b"POST /capture HTTP/1.1\r\nHost: t\r\ncontent-length: 10\r\n\r\ncut")
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let wire = to_close(&mut s, Duration::from_secs(10)).await;
        let wire = String::from_utf8_lossy(&wire);
        let inputs = observed.inputs();
        let heads = heads(&inputs);
        assert_eq!(heads.len(), 2, "{inputs:?}");
        let (whole, cut) = (heads[0].0, heads[1].0);
        assert_eq!(body_of(&inputs, whole), b"whole");
        assert!(ended(&inputs, whole), "the first body reached its end");
        assert_eq!(body_of(&inputs, cut), b"cut");
        assert!(
            !ended(&inputs, cut),
            "the unfinished body never reaches an end: {inputs:?}"
        );
        assert_eq!(
            first.matches("HTTP/1.1 ").count() + wire.matches("HTTP/1.1 ").count(),
            1,
            "EOF leaves the whole request answered once and the unfinished one unanswered: {wire:?}"
        );
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn a_silent_connection_is_closed_at_the_first_byte_bound() {
    with_observed(|addr, observed| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        // The listener's request bound (`limits.request_body_read_timeout_secs`, the fixture's
        // default): a connection that sends nothing is closed by then.
        let bound = Duration::from_secs(
            busbar_kernel::config::limits::DEFAULT_REQUEST_BODY_READ_TIMEOUT_SECS + 1,
        );
        let wire = to_close(&mut s, bound).await;
        assert!(
            !wire.starts_with(b"HTTP/1.1 2"),
            "nothing is served to a connection that asked nothing"
        );
        // T65 (709a708405): a plain connection is made at its peer's first byte, not at accept, so
        // one that sends nothing never begins a framing session.
        assert_eq!(
            observed.accepting_begins(),
            0,
            "a connection that sent nothing began no framing session"
        );
        assert!(heads(&observed.inputs()).is_empty());
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn framer_results_retire_failed_continuations_independent_of_response_head_state() {
    with_observed(|addr, observed| async move {
        for failure in [
            None,
            Some(IngestFailure::Refused),
            Some(IngestFailure::Failed),
        ] {
            for head_sent in [false, true] {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                // The failing call is the request after the answered one, or the first.
                let at = if head_sent { 2 } else { 1 };
                observed.arm(failure.map(|failure| (at, failure)));
                if head_sent {
                    s.write_all(b"GET /livez HTTP/1.1\r\nhost: t\r\n\r\n")
                        .await
                        .unwrap();
                    let first = answer(&mut s).await;
                    assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first:?}");
                }
                s.write_all(b"GET /livez HTTP/1.1\r\nhost: t\r\n\r\n")
                    .await
                    .unwrap();
                match failure {
                    None => {
                        let next = answer(&mut s).await;
                        assert!(
                            next.starts_with("HTTP/1.1 200 OK\r\n"),
                            "a ready result keeps the connection: {next:?}"
                        );
                        s.write_all(b"GET /livez HTTP/1.1\r\nhost: t\r\n\r\n")
                            .await
                            .unwrap();
                        let again = answer(&mut s).await;
                        assert!(again.starts_with("HTTP/1.1 200 OK\r\n"), "{again:?}");
                    }
                    Some(failure) => {
                        let rest = to_close(&mut s, Duration::from_secs(10)).await;
                        assert!(
                            !String::from_utf8_lossy(&rest).contains("HTTP/1.1 200"),
                            "{failure:?}, head_sent={head_sent}: the failed bytes are never \
                             answered as a request"
                        );
                    }
                }
            }
        }
        observed.arm(None);
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn a_final_body_emit_remains_alive_through_graceful_drain() {
    let observed = Arc::new(std::sync::Mutex::new(None));
    let wrapped = observed.clone();
    crate::tests::native_listener::with_real_server(
        move |port| {
            let port = ObservedNativeHttp::new(port);
            *wrapped.lock().unwrap() = Some(port.clone());
            let port: Arc<dyn TransportPort> = port;
            Some(port)
        },
        move |server| async move {
            let observed = observed.lock().unwrap().as_ref().unwrap().clone();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let (addr, serving) = server.spawn(async move {
                let _ = stopped.await;
            });
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /livez HTTP/1.1\r\nhost: t\r\n\r\n")
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                while observed.response_heads(200) == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("the actual answer is handed to the framer");
            // Graceful drain starts while the peer has read nothing of the answer.
            stop.send(()).unwrap();
            let wire = to_close(&mut s, Duration::from_secs(10)).await;
            tokio::time::timeout(Duration::from_secs(10), serving)
                .await
                .expect("the drained listener stops")
                .unwrap();
            let got = String::from_utf8(wire).unwrap();
            assert!(got.starts_with("HTTP/1.1 200 OK\r\n"), "{got:?}");
            assert_eq!(
                got.split_once("\r\n\r\n").unwrap().1,
                "ok",
                "the final body survives the drain whole and once"
            );
            assert_eq!(got.matches("HTTP/1.1 ").count(), 1);
            assert_eq!(observed.response_heads(200), 1);
        },
    )
    .await
    .expect("the listener serves and drains its actual workers");
}

// ---- the connection's input ledger ----

fn body_piece(
    source: &busbar_contract::storage::StorageSource,
    stream: u64,
    bytes: &[u8],
) -> Inbound {
    Inbound::Body {
        stream,
        flags: 0,
        bytes: busbar_core_connector::framed_stream::session::Payload::copy(source, bytes).unwrap(),
    }
}

#[tokio::test]
async fn an_unread_body_continuation_queues_one_refusal_without_retiring_its_sibling() {
    use busbar_kernel::auth::admission_table::Refusal;
    let (mut ingress, source) = super::tests::ingress_fixture().await;
    // The app states its own cap (32 MiB); a route bound under it is what this case reads to.
    let bound: BodyBound = Arc::new(|_: &busbar_kernel::inbound::native::RequestBinding| Some(8));
    ingress.bound = Some(bound);
    for stream in [3, 5] {
        assert!(ingress
            .accept(super::tests::public_head(&source, stream, false), None)
            .unwrap()
            .is_none());
    }
    assert!(ingress
        .accept(body_piece(&source, 3, &[b'x'; 8]), None)
        .unwrap()
        .is_none());
    let slot = ingress.slots.iter().find(|slot| slot.stream == 3).unwrap();
    assert_eq!(slot.refused, None, "exactly the ceiling is accepted");
    for more in [b"x", b"y"] {
        assert!(
            ingress
                .accept(body_piece(&source, 3, more), None)
                .unwrap()
                .is_none(),
            "one oversized stream does not fail the multiplexed connection"
        );
    }
    let slot = ingress.slots.iter().find(|slot| slot.stream == 3).unwrap();
    assert_eq!(slot.refused, Some(Refusal::BodyTooLarge));
    assert_eq!(
        slot.body.as_ref().map(|body| body.bytes.len()),
        Some(0),
        "the oversized stream releases what it held"
    );
    // The sibling remains readable and is answered with its own body.
    assert!(ingress
        .accept(body_piece(&source, 5, b"sibling"), None)
        .unwrap()
        .is_none());
    let sibling = ingress.accept(Inbound::End(5), None).unwrap().unwrap();
    assert_eq!(sibling.refused, None, "the sibling is served, not refused");
    let execution = sibling.request.complete_public().unwrap();
    let response = execution.http_response().await.unwrap();
    assert_eq!(response.status(), axum::http::StatusCode::OK);
    // The oversized stream completes once, carrying its one refusal: no later success.
    let refused = ingress.accept(Inbound::End(3), None).unwrap().unwrap();
    assert_eq!(refused.refused, Some(Refusal::BodyTooLarge));
    ingress.retire(&sibling.owner).unwrap();
    ingress.retire(&refused.owner).unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn abort_before_first_poll_retires_the_inflow_while_its_sibling_stays_live() {
    use busbar_kernel::auth::admission_table::Refusal;
    for reset in [false, true] {
        let (mut ingress, source) = super::tests::ingress_fixture().await;
        let bound: BodyBound =
            Arc::new(|_: &busbar_kernel::inbound::native::RequestBinding| Some(1));
        ingress.bound = Some(bound);
        for stream in [3, 5] {
            assert!(ingress
                .accept(super::tests::public_head(&source, stream, false), None)
                .unwrap()
                .is_none());
        }
        let mut refusals = 0;
        if reset {
            // Reset before anything of the request was served.
            assert!(ingress
                .accept(Inbound::Reset { stream: 3, code: 0 }, None)
                .unwrap()
                .is_none());
            let slot = ingress.slots.iter().find(|slot| slot.stream == 3).unwrap();
            assert!(
                slot.pending.is_none() && slot.body.is_none(),
                "the reset retires the inflow, nothing of it is handed on"
            );
            let owner = slot.owner.clone();
            ingress.retire(&owner).unwrap();
        } else {
            assert!(ingress
                .accept(body_piece(&source, 3, b"xx"), None)
                .unwrap()
                .is_none());
            let ready = ingress.accept(Inbound::End(3), None).unwrap().unwrap();
            if ready.refused == Some(Refusal::BodyTooLarge) {
                refusals += 1;
            }
            ingress.retire(&ready.owner).unwrap();
        }
        assert_eq!(
            refusals,
            usize::from(!reset),
            "only a size failure carries a refusal to answer"
        );
        assert!(!ingress.slots.iter().any(|slot| slot.stream == 3));
        // The sibling is still live and is served.
        let sibling = ingress.accept(Inbound::End(5), None).unwrap().unwrap();
        assert_eq!(sibling.refused, None);
        assert!(sibling.request.binding().check_live().is_ok());
        ingress.retire(&sibling.owner).unwrap();
        // The connection itself is live: it takes its next request.
        assert!(ingress
            .accept(super::tests::public_head(&source, 7, true), None)
            .unwrap()
            .is_some());
    }
}

// ---- the response producer ----

#[tokio::test]
async fn final_fields_follow_data_and_are_acknowledged_before_the_producer_returns() {
    use axum::http::{HeaderMap, HeaderValue};
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    use busbar_plugin_sdk::transport::{E_BODY, E_HEAD, E_TRAILERS};
    use bytes::Bytes;

    struct Frames(std::collections::VecDeque<http_body::Frame<Bytes>>);
    impl http_body::Body for Frames {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Ready(self.get_mut().0.pop_front().map(Ok))
        }
    }

    for final_status in ["0", "7", "13", "1"] {
        let budget = ProcessAdmission::with_limits(2, 1024 * 1024, 0);
        let request = budget.try_enter(AdmissionClass::Data).unwrap();
        let mut trailers = HeaderMap::new();
        trailers.append("final-status", HeaderValue::from_static(final_status));
        trailers.append("final-detail", HeaderValue::from_static("one"));
        trailers.append("final-detail", HeaderValue::from_static("two"));
        let body = Frames(
            [
                http_body::Frame::data(Bytes::from_static(b"reply")),
                http_body::Frame::trailers(trailers.clone()),
            ]
            .into(),
        );
        let mut pieces = super::response::ResponsePieces::new(
            axum::http::Response::new(axum::body::Body::new(body)),
            request.storage(),
        )
        .unwrap();
        let head = pieces.next().await.unwrap().expect("head precedes body");
        assert_eq!(head.piece, E_HEAD);
        let data = pieces.next().await.unwrap().expect("data precedes fields");
        assert_eq!(data.piece, E_BODY);
        assert_eq!(data.bytes.as_slice(), b"reply");
        let fields = pieces
            .next()
            .await
            .unwrap()
            .expect("the terminal frame remains fields");
        assert_eq!(fields.piece, E_TRAILERS);
        let stated: Vec<(String, Vec<u8>)> = Records::new(fields.bytes.as_slice())
            .map(|record| {
                let (name, value) = record.unwrap().pair().unwrap();
                (name.to_owned(), value.to_vec())
            })
            .collect();
        let expected: Vec<(String, Vec<u8>)> = trailers
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect();
        assert_eq!(stated, expected, "{final_status}");
        assert!(
            !pieces.eof(),
            "the fields are taken before the producer returns"
        );
        assert!(
            pieces.next().await.unwrap().is_none(),
            "no successful empty data ending follows the fields"
        );
        assert!(pieces.eof());
    }
}

#[tokio::test]
async fn an_early_closing_field_declaration_keeps_an_exact_body_from_becoming_sized() {
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    let budget = ProcessAdmission::with_limits(2, 1024 * 1024, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let mut response = axum::http::Response::new(axum::body::Body::from("12345"));
    response.headers_mut().insert(
        "trailer",
        axum::http::HeaderValue::from_static("final-status"),
    );
    let mut pieces = super::response::ResponsePieces::new(response, request.storage()).unwrap();
    let head = pieces.next().await.unwrap().unwrap();
    let fields: Vec<(String, Vec<u8>)> = Records::new(head.bytes.as_slice())
        .filter_map(|record| {
            let record = record.unwrap();
            (record.tag == busbar_plugin_sdk::records::tag::PAIR).then(|| {
                let (name, value) = record.pair().unwrap();
                (name.to_owned(), value.to_vec())
            })
        })
        .collect();
    assert_eq!(
        fields,
        vec![("trailer".to_owned(), b"final-status".to_vec())],
        "a head that declares closing fields is not given a size by core"
    );
}
