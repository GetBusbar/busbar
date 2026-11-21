// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! NO BLOCK OF MEMORY IS GIVEN BACK STILL HOLDING A CALLER'S CREDENTIAL (HTTP/2).
//!
//! The HTTP/2 twin of `freed_memory_holds_no_credential.rs`. A caller's request reaches the linked
//! HTTP image as HTTP/2 frames on an accepted conn that negotiated `h2`. The HTTP/2 library keeps its
//! own copies: the read buffer the frames are cut from, each frame's payload, the header block's
//! literal strings, the HPACK dynamic table's entries and the DATA payloads. Each is wiped before its
//! block goes back to the allocator, or the credential stays readable in freed memory.
//!
//! The proof is the allocator's own view: every block handed back, on any thread, while the test is
//! armed is scanned for the credential before it is released. Zero blocks may hold it. The allocator
//! is the one audited test watch (busbar-ffi `test_watch::Watch`, through busbar-plugin-test), so
//! this file reads no raw memory itself. It is its own test binary: the watch counts every free in
//! the process, so it shares the process with no other test.
//!
//! The credential is sent as a plain (not Huffman-coded) literal with incremental indexing, so it
//! lands in the frame, the decoded value and the dynamic table in the clear.
//!
//! RED with the h2 fork before the wipe (the frame read buffer, the frame payloads and the dynamic
//! table are freed unwiped). GREEN with MattJackson/h2 house/p108-wipe-request-copy.

#![cfg(unix)]

use std::sync::Arc;
use std::time::Instant;

use busbar_contract::storage::{StorageAccount, StorageDenied, StorageSource};
use busbar_core_connector::framed_stream::session::TransportConn;
use busbar_plugin_abi::transport as wire;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::Watch;
use busbar_ports::transport::ConnIn;

/// The credential the caller sends. Distinct enough that no other block can hold it by chance.
const CREDENTIAL: &[u8] = b"sk-caller-7f3a9c1e5b2d4f60-a8e6c4b2d0f1e3a5";

/// The client connection preface (RFC 9113 section 3.4).
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Frame types and flags (RFC 9113 sections 6.1, 6.2, 6.5).
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const SETTINGS: u8 = 0x4;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

#[global_allocator]
static ALLOC: Watch = Watch::new();

/// A storage account that admits everything.
struct Open;

impl StorageAccount for Open {
    fn try_reserve(&self, _bytes: usize) -> Result<(), StorageDenied> {
        Ok(())
    }
    fn release(&self, _bytes: usize) {}
}

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("a test frame is small");
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

/// An HPACK string literal, not Huffman-coded (RFC 7541 section 5.2); every value here is shorter
/// than the 7-bit prefix's 127.
fn literal(block: &mut Vec<u8>, value: &[u8]) {
    block.push(u8::try_from(value.len()).expect("a test value is short"));
    block.extend_from_slice(value);
}

fn request() -> Vec<u8> {
    // RFC 7541 Appendix A static table: 2 :method GET, 3 :method POST, 7 :scheme https,
    // 1 :authority, 4 :path, 31 content-type, 23 authorization.
    let mut block = vec![0x83, 0x87];
    // Literal without indexing, indexed name (4-bit prefix): :path, :authority, content-type (31 =
    // 15 + 16: the prefix is full, the rest follows).
    block.push(0x04);
    literal(&mut block, b"/v1/chat/completions");
    block.push(0x01);
    literal(&mut block, b"gateway.example");
    block.extend_from_slice(&[0x0f, 0x10]);
    literal(&mut block, b"application/json");
    // Literal with incremental indexing, indexed name (6-bit prefix): authorization, so the value
    // also enters the dynamic table.
    block.push(0x40 | 23);
    let mut value = b"Bearer ".to_vec();
    value.extend_from_slice(CREDENTIAL);
    literal(&mut block, &value);
    value.fill(0);

    let mut request = PREFACE.to_vec();
    frame(&mut request, SETTINGS, 0, 0, &[]);
    frame(&mut request, HEADERS, END_HEADERS, 1, &block);
    block.fill(0);
    frame(&mut request, DATA, END_STREAM, 1, b"{}");
    request
}

#[test]
fn freed_memory_holds_no_credential_h2() {
    let harness = Harness::admit_linked(&busbar_transport_http::PLUGIN, FakeNeeds::new())
        .expect("the linked http image admits");
    let port = harness
        .open_transport("busbar-transport-http", b"{}")
        .expect("the linked http image opens");
    // The test's own copy of the request is made and wiped outside the armed window.
    let mut bytes = request();
    let at = bytes
        .windows(CREDENTIAL.len())
        .position(|w| w == CREDENTIAL)
        .expect("the request carries the credential");

    let freed = ALLOC.armed(CREDENTIAL, || {
        let conn = ConnIn {
            role: wire::ROLE_SERVER,
            flags: 0,
            alpn: "h2",
            sni: "gateway.example",
            peer: "127.0.0.1:50000",
            local: "127.0.0.1:8443",
            tls_peer_cert: &[],
            leftover: &[],
            head: &[],
            local_fingerprint: "",
            mono_ns: 1,
        };
        let mut session = TransportConn::begin(
            Arc::clone(&port),
            &conn,
            None,
            Instant::now(),
            StorageSource::new(Arc::new(Open) as Arc<dyn StorageAccount>),
        )
        .expect("the session begins");
        // The frames arrive in two reads, split inside the credential, so the library's read
        // buffer holds part of it while it waits for the rest.
        let cut = at + CREDENTIAL.len() / 2;
        session
            .ingest(&bytes[..cut], Instant::now())
            .expect("the first read is taken");
        session
            .ingest(&bytes[cut..], Instant::now())
            .expect("the rest is taken");
        // The caller goes away: the session ends and everything it held is released.
        let _ = session.ingest(&[], Instant::now());
        let _ = session.close(wire::CR_NORMAL, Instant::now());
        drop(session);
    });
    bytes.fill(0);

    assert_eq!(
        freed.blocks_containing_canary, 0,
        "{} block(s) were given back still holding the caller's credential (of {} freed, {} bytes): \
         the HTTP/2 library's copy of the request is not wiped",
        freed.blocks_containing_canary, freed.count, freed.bytes,
    );
}
