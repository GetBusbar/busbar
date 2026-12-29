// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Q24 HTTP/1.1 carrier + crates.io `http 1.6.0` freed-memory canary on raw `tikv_jemallocator::Jemalloc`.
//!
//! Proves that a caller or upstream `Authorization: Bearer <canary>` credential leaves zero bytes in
//! freed heap memory across:
//! 1. HTTP/1.1 keep-alive fast path (`busbar-transport-http` `Fast`) + `Inbox::recycle` spare reuse;
//! 2. HTTP/1.1 chunked `Connection: close` split-read across `serve_conn`'s 16 KiB read buffer,
//!    `InputBuf`, `Request`, `hyper::server::conn::http1`, and crates.io `http 1.6.0` `HeaderMap`/`HeaderValue`;
//! 3. Outbound HTTP/1.1 streaming `Upstream` (`open`/`send_body`/`end_stream`) across
//!    `busbar-host/src/kinds.rs` wire copy (`out`), `busbar-transport-http` `client.rs`, `hyper`,
//!    and crates.io `http 1.6.0` `HeaderMap`/`HeaderValue`.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[path = "common/canary_scan.rs"]
mod canary_scan;

use canary_scan::{WipeProof, CANARY_LEN};
use busbar_host::carriers::{bind, serve, Exchange, Request, Respond, Upstream};
use busbar_host::kinds::{Event, Transport};
use busbar_host::{admit, Linked};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::transport as t;

/// Raw shipped `tikv_jemallocator::Jemalloc` (0.8) so `WipeProof` proves Q24 directly against
/// raw jemalloc without relying on a process-wide zeroizing allocator wrapper.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct OkExchange {
    seen: Arc<AtomicUsize>,
}

impl Exchange for OkExchange {
    async fn serve<R: Respond>(&self, request: &Request, out: &mut R) {
        let saw_auth = Records::new(&request.head).flatten().any(|rec| {
            rec.tag == g::PAIR
                && rec.pair().is_ok_and(|(name, value)| {
                    name.eq_ignore_ascii_case("authorization")
                        && value.starts_with(b"Bearer ")
                        && value.len() >= 7 + CANARY_LEN
                })
        });
        if saw_auth {
            self.seen.fetch_add(1, Ordering::Release);
        }
        let mut head = Reply::new();
        head.put_pod(g::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .and_then(|()| head.put_pair(g::PAIR, "content-length", b"2"))
            .expect("response head fits");
        let _ = out.emit(
            t::E_HEAD | t::E_BODY | t::E_END,
            0,
            &[head.as_bytes(), b"ok", &[]],
        );
        let _ = out.flush().await;
    }
}

fn open_http_transport() -> Arc<Transport> {
    let image = admit(
        Linked {
            alias: "transport-http",
            plugin: &busbar_transport_http::PLUGIN,
        },
        0,
    )
    .expect("linked transport-http image admits");
    Arc::new(Transport::open(&image, "listen").expect("linked transport-http opens"))
}

fn build_h1_request(canary: &[u8], chunked: bool) -> SecureVec {
    let mut req = SecureVec::with_capacity(512).expect("staging");
    if chunked {
        req.extend_from_slice(
            b"POST /v1/chat/completions HTTP/1.1\r\nhost: gateway.example\r\n\
              connection: close\r\ncontent-type: application/json\r\n\
              transfer-encoding: chunked\r\nauthorization: Bearer ",
        );
        req.extend_from_slice(canary);
        req.extend_from_slice(b"\r\n\r\n2\r\n{}\r\n0\r\n\r\n");
    } else {
        req.extend_from_slice(
            b"POST /v1/chat/completions HTTP/1.1\r\nhost: gateway.example\r\n\
              content-type: application/json\r\ncontent-length: 2\r\nauthorization: Bearer ",
        );
        req.extend_from_slice(canary);
        req.extend_from_slice(b"\r\n\r\n{}");
    }
    req
}

fn read_h1_ok(stream: &mut TcpStream) {
    let mut buf = [0u8; 512];
    let mut total = 0;
    while total < buf.len() {
        let n = stream.read(&mut buf[total..]).expect("read H1 response");
        assert!(n > 0, "unexpected EOF before complete H1 response");
        total += n;
        if buf[..total].windows(6).any(|w| w == b"\r\n\r\nok") {
            break;
        }
    }
    assert!(
        buf[..total].starts_with(b"HTTP/1.1 200"),
        "expected HTTP/1.1 200 response"
    );
}

#[test]
fn freed_memory_holds_no_credential() {
    let transport = open_http_transport();
    let seen = Arc::new(AtomicUsize::new(0));
    let listener = bind("127.0.0.1:0", transport, 1, None).expect("bind loopback H1");
    let addr = listener.addr();
    let running = serve(
        vec![listener],
        Arc::new(OkExchange {
            seen: Arc::clone(&seen),
        }),
    )
    .expect("serve loopback H1");

    let proof = WipeProof::text();
    {
        let mut canary = SecureVec::zeroed(CANARY_LEN);
        proof.write_canary(&mut canary);

        // 1. Keep-alive fast path + Inbox::recycle spare reuse.
        {
            let req = build_h1_request(&canary, false);
            let mut tcp = TcpStream::connect(addr).expect("connect keep-alive");
            tcp.set_nodelay(true).expect("nodelay");
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            tcp.write_all(&req).expect("write keep-alive request");
            read_h1_ok(&mut tcp);
            drop(req);

            // Second request on same keep-alive connection exercises Inbox::recycle spare reuse.
            tcp.write_all(
                b"GET /healthz HTTP/1.1\r\nhost: gateway.example\r\nconnection: close\r\n\r\n",
            )
            .expect("write follow-up request");
            read_h1_ok(&mut tcp);
        }

        // 2. Chunked + connection: close split mid-credential: forces hyper H1 + crates.io http 1.6.0
        //    and exercises InputBuf + serve_conn 16 KiB read buffer growth/buffering.
        {
            let req = build_h1_request(&canary, true);
            let at = req
                .windows(CANARY_LEN)
                .position(|w| w == canary.as_slice())
                .expect("H1 chunked request carries canary");
            let cut = at + CANARY_LEN / 2;

            let mut tcp = TcpStream::connect(addr).expect("connect chunked");
            tcp.set_nodelay(true).expect("nodelay");
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            tcp.write_all(&req[..cut]).expect("write first half");
            thread::sleep(Duration::from_millis(15));
            tcp.write_all(&req[cut..]).expect("write second half");
            read_h1_ok(&mut tcp);
        }
    }

    running.stop();
    assert_eq!(
        seen.load(Ordering::Acquire),
        2,
        "both H1 fast-path and hyper/http-1.6.0 requests must deliver Authorization"
    );
    proof.assert_absent(
        "H1 carrier + transport-http (fast + hyper/http 1.6.0) leaves no credential in freed memory",
    );
}

#[test]
fn http_1_6_credential_header_canary_h1() {
    let transport = open_http_transport();
    let seen = Arc::new(AtomicUsize::new(0));
    let listener =
        bind("127.0.0.1:0", Arc::clone(&transport), 1, None).expect("bind loopback H1 upstream");
    let addr = listener.addr();
    let running = serve(
        vec![listener],
        Arc::new(OkExchange {
            seen: Arc::clone(&seen),
        }),
    )
    .expect("serve loopback H1 upstream");

    let proof = WipeProof::text();
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        let authority = addr.to_string();
        rt.block_on(async {
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .expect("connect upstream loopback");
            let mut up = Upstream::over(&transport, "127.0.0.1", tcp, None, None)
                .await
                .expect("open H1 upstream");

            let mut auth_val = SecureVec::with_capacity(7 + CANARY_LEN).expect("auth staging");
            auth_val.extend_from_slice(b"Bearer ");
            let mut canary = SecureVec::zeroed(CANARY_LEN);
            proof.write_canary(&mut canary);
            auth_val.extend_from_slice(&canary);
            drop(canary);

            let mut head = Reply::new();
            head.put_text(g::H_METHOD, "POST")
                .and_then(|()| head.put_text(g::H_PATH, "/v1/chat/completions"))
                .and_then(|()| head.put_text(g::H_AUTHORITY, &authority))
                .and_then(|()| head.put_text(g::H_SCHEME, "http"))
                .and_then(|()| head.put_pair(g::PAIR, "content-type", b"application/json"))
                .and_then(|()| head.put_pair(g::PAIR, "authorization", &auth_val))
                .expect("request head fits");
            drop(auth_val);

            // Streaming open/send_body/end_stream forces client.rs onto hyper H1 + crates.io http 1.6.0
            // and exercises kinds.rs wire copy (`out`) + serve_conn hyper H1 fallback on the server.
            up.open(head.as_bytes()).await.expect("upstream H1 open");
            drop(head);
            up.send_body(0, b"{}").await.expect("upstream H1 body");
            up.end_stream().await.expect("upstream H1 end");

            let mut got_end = false;
            while up
                .read(&mut |ev: Event<'_>| {
                    if matches!(ev, Event::End(_) | Event::Head { end: true, .. }) {
                        got_end = true;
                    }
                })
                .await
                .expect("upstream H1 read")
            {}
            assert!(got_end, "H1 upstream exchange must finish");
        });
    }

    running.stop();
    assert_eq!(
        seen.load(Ordering::Acquire),
        1,
        "outbound H1 http-1.6.0 canary must deliver Authorization"
    );
    proof.assert_absent(
        "outbound H1 Upstream + hyper + crates.io http 1.6.0 leaves no credential in freed memory",
    );
}
