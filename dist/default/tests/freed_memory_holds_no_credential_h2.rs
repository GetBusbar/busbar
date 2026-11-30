// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Q24 HTTP/2 carrier + crates.io `http 1.6.0` freed-memory canary on raw `tikv_jemallocator::Jemalloc`.
//!
//! Proves that a caller or upstream `Authorization: Bearer <canary>` credential leaves zero bytes in
//! freed heap memory across:
//! 1. Inbound HTTP/2 split-frame read across `serve_conn_h2`'s 16 KiB read buffer, `InputBuf`,
//!    `h2` HPACK dynamic table (`0x40 | 23` incremental indexing), crates.io `http 1.6.0`
//!    `HeaderMap`/`HeaderValue`, and HTTP/2's direct `drop(request)` path;
//! 2. Inbound HTTP/2 mid-stream `RST_STREAM` cancellation (`Inbox::take_at(Event::Reset)` drop);
//! 3. Outbound HTTP/2 (`h2c`) `Upstream::over(..., Some("h2c"))` across `busbar-host/src/kinds.rs`
//!    wire copy (`out`), `busbar-transport-http` `client.rs`, `h2`, `hyper`, and crates.io `http 1.6.0`.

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

/// RFC 9113 §3.4 client connection preface.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// RFC 9113 frame types and flags.
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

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

fn frame(out: &mut SecureVec, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("test frame fits");
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(kind).expect("frame kind");
    out.push(flags).expect("frame flags");
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

fn literal(block: &mut SecureVec, value: &[u8]) {
    block
        .push(u8::try_from(value.len()).expect("short test value"))
        .expect("literal len");
    block.extend_from_slice(value);
}

fn build_h2_request(canary: &[u8], end_stream: bool) -> SecureVec {
    // RFC 7541 Appendix A static table: 3 :method POST, 6 :scheme http, 1 :authority, 4 :path,
    // 31 content-type, 23 authorization.
    let mut block = SecureVec::with_capacity(256).expect("hpack staging");
    block.extend_from_slice(&[0x83, 0x86]);
    block.push(0x04).expect("path index");
    literal(&mut block, b"/v1/chat/completions");
    block.push(0x01).expect("authority index");
    literal(&mut block, b"gateway.example");
    block.extend_from_slice(&[0x0f, 0x10]);
    literal(&mut block, b"application/json");
    // Incremental indexing (`0x40 | 23`) puts the Authorization value into HPACK's dynamic table.
    block.push(0x40 | 23).expect("auth index");
    let mut value = SecureVec::with_capacity(7 + CANARY_LEN).expect("auth value");
    value.extend_from_slice(b"Bearer ");
    value.extend_from_slice(canary);
    literal(&mut block, &value);
    drop(value);

    let mut req = SecureVec::with_capacity(512).expect("h2 wire staging");
    req.extend_from_slice(PREFACE);
    frame(&mut req, SETTINGS, 0, 0, &[]);
    frame(&mut req, HEADERS, END_HEADERS, 1, &block);
    drop(block);
    let data_flags = if end_stream { END_STREAM } else { 0 };
    frame(&mut req, DATA, data_flags, 1, b"{}");
    req
}

fn read_h2_stream_end(stream: &mut TcpStream) {
    let mut hdr = [0u8; 9];
    let mut scratch = [0u8; 256];
    loop {
        stream.read_exact(&mut hdr).expect("read H2 frame header");
        let mut len =
            (usize::from(hdr[0]) << 16) | (usize::from(hdr[1]) << 8) | usize::from(hdr[2]);
        let kind = hdr[3];
        let flags = hdr[4];
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        while len > 0 {
            let take = len.min(scratch.len());
            stream
                .read_exact(&mut scratch[..take])
                .expect("read H2 frame payload");
            len -= take;
        }
        if sid == 1 && (kind == HEADERS || kind == DATA) && (flags & END_STREAM) != 0 {
            break;
        }
    }
}

#[test]
fn freed_memory_holds_no_credential_h2() {
    let transport = open_http_transport();
    let seen = Arc::new(AtomicUsize::new(0));
    let listener = bind("127.0.0.1:0", transport, 1, None).expect("bind loopback H2");
    let addr = listener.addr();
    let running = serve(
        vec![listener],
        Arc::new(OkExchange {
            seen: Arc::clone(&seen),
        }),
    )
    .expect("serve loopback H2");

    let proof = WipeProof::text();
    {
        let mut canary = SecureVec::zeroed(CANARY_LEN);
        proof.write_canary(&mut canary);
        let req = build_h2_request(&canary, true);
        let at = req
            .windows(CANARY_LEN)
            .position(|w| w == canary.as_slice())
            .expect("H2 request carries canary");
        let cut = at + CANARY_LEN / 2;
        assert!(
            cut > PREFACE.len(),
            "first write must include H2 preface so serve_conn hands off to serve_conn_h2"
        );
        drop(canary);

        let mut tcp = TcpStream::connect(addr).expect("connect H2");
        tcp.set_nodelay(true).expect("nodelay");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        tcp.write_all(&req[..cut]).expect("write first H2 half");
        thread::sleep(Duration::from_millis(15));
        tcp.write_all(&req[cut..]).expect("write second H2 half");
        drop(req);

        read_h2_stream_end(&mut tcp);
    }

    running.stop();
    assert_eq!(
        seen.load(Ordering::Acquire),
        1,
        "H2 request must deliver Authorization through serve_conn_h2"
    );
    proof.assert_absent(
        "H2 carrier + h2 HPACK + crates.io http 1.6.0 + direct drop(request) leaves no credential in freed memory",
    );
}

#[test]
fn freed_memory_holds_no_credential_h2_stream_reset() {
    let transport = open_http_transport();
    let seen = Arc::new(AtomicUsize::new(0));
    let listener = bind("127.0.0.1:0", transport, 1, None).expect("bind loopback H2 reset");
    let addr = listener.addr();
    let running = serve(
        vec![listener],
        Arc::new(OkExchange {
            seen: Arc::clone(&seen),
        }),
    )
    .expect("serve loopback H2 reset");

    let proof = WipeProof::text();
    {
        let mut canary = SecureVec::zeroed(CANARY_LEN);
        proof.write_canary(&mut canary);
        let req = build_h2_request(&canary, false);
        drop(canary);

        let mut tcp = TcpStream::connect(addr).expect("connect H2 reset");
        tcp.set_nodelay(true).expect("nodelay");
        tcp.write_all(&req).expect("write open H2 stream");
        drop(req);
        thread::sleep(Duration::from_millis(20));

        // Cancel stream 1 (RST_STREAM CANCEL = 0x8) before END_STREAM so Inbox drops the open Request.
        let mut rst = SecureVec::with_capacity(16).expect("rst staging");
        frame(&mut rst, RST_STREAM, 0, 1, &8u32.to_be_bytes());
        tcp.write_all(&rst).expect("write RST_STREAM");
        drop(rst);
        thread::sleep(Duration::from_millis(20));
    }

    running.stop();
    assert_eq!(
        seen.load(Ordering::Acquire),
        0,
        "reset stream must not reach Exchange::serve"
    );
    proof.assert_absent(
        "H2 mid-stream RST_STREAM cancellation leaves no credential in freed memory",
    );
}

#[test]
fn http_1_6_credential_header_canary_h2() {
    let transport = open_http_transport();
    let seen = Arc::new(AtomicUsize::new(0));
    let listener =
        bind("127.0.0.1:0", Arc::clone(&transport), 1, None).expect("bind loopback H2C upstream");
    let addr = listener.addr();
    let running = serve(
        vec![listener],
        Arc::new(OkExchange {
            seen: Arc::clone(&seen),
        }),
    )
    .expect("serve loopback H2C upstream");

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
                .expect("connect H2C loopback");
            let mut up = Upstream::over(&transport, "127.0.0.1", tcp, None, Some("h2c"))
                .await
                .expect("open H2C upstream");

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

            // Exercises H2C client.rs + h2 + hyper + crates.io http 1.6.0 + kinds.rs wire copy
            // (`out`) + server serve_conn_h2 on the same loopback connection.
            up.send(head.as_bytes(), b"{}")
                .await
                .expect("upstream H2C send");
            drop(head);

            let mut got_end = false;
            while up
                .read(&mut |ev: Event<'_>| {
                    if matches!(ev, Event::End(_) | Event::Head { end: true, .. }) {
                        got_end = true;
                    }
                })
                .await
                .expect("upstream H2C read")
            {}
            assert!(got_end, "H2C upstream exchange must finish");
        });
    }

    running.stop();
    assert_eq!(
        seen.load(Ordering::Acquire),
        1,
        "outbound H2C http-1.6.0 canary must deliver Authorization"
    );
    proof.assert_absent(
        "outbound H2C Upstream + h2 + crates.io http 1.6.0 leaves no credential in freed memory",
    );
}
