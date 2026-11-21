// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! NO BLOCK OF MEMORY IS GIVEN BACK STILL HOLDING A CALLER'S CREDENTIAL.
//!
//! A caller's request reaches the linked HTTP image as bytes on an accepted connection. The
//! engine's own buffers are wiped in one block when released. The HTTP library inside the image
//! keeps its own copy: the read buffer the request head was parsed from, and the parsed header
//! map's values. Nothing wipes those; they go back to the allocator as they are, so the
//! credential stays readable in freed memory for as long as the allocator leaves it.
//!
//! The proof is the allocator's own view: every block handed back, on any thread, while the test is
//! armed is scanned for the credential before it is released (a block that moves on growth is
//! scanned as its old copy is released). Zero blocks may hold it. The allocator is the one audited
//! test watch (busbar-ffi `test_watch::Watch`, through busbar-plugin-test), so this file reads no
//! raw memory itself.
//!
//! RED at the integration head (the library's read buffer and header values are freed unwiped).
//! GREEN with the fork change stated at the end of this file.
//!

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

fn request() -> Vec<u8> {
    let mut request = b"POST /v1/chat/completions HTTP/1.1\r\nhost: gateway.example\r\n\
        content-type: application/json\r\ncontent-length: 2\r\nauthorization: Bearer "
        .to_vec();
    request.extend_from_slice(CREDENTIAL);
    request.extend_from_slice(b"\r\n\r\n{}");
    request
}

/// A caller's credential is in no block the HTTP image gives back.
#[test]
fn freed_memory_holds_no_credential() {
    let harness = Harness::admit_linked(&busbar_transport_http::PLUGIN, FakeNeeds::new())
        .expect("the linked http image admits");
    let port = harness
        .open_transport("busbar-transport-http", b"{}")
        .expect("the linked http image opens");
    // The test's own copy of the request is made and wiped outside the armed window.
    let mut bytes = request();

    let freed = ALLOC.armed(CREDENTIAL, || {
        let conn = ConnIn {
            role: wire::ROLE_SERVER,
            flags: 0,
            alpn: "http/1.1",
            sni: "",
            peer: "127.0.0.1:50000",
            local: "127.0.0.1:8080",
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
        // The request arrives in two reads, split inside the credential, so the library's read
        // buffer has to grow and move with part of the credential in it.
        let cut = bytes.len() - CREDENTIAL.len() / 2 - 6;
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
         the HTTP library's copy of the request is not wiped",
        freed.blocks_containing_canary, freed.count, freed.bytes,
    );
}

// THE FORK CHANGE THIS TEST PROVES (MattJackson/hyper, branch house/p108-wipe-request-copy,
// `src/proto/h1/wipe.rs`):
//
// 1. `src/proto/h1/io.rs`, `Buffered`: the read buffer is a `WipingBuf`: its filled bytes are
//    wiped on drop, it grows only through a reserve that copies into a fresh block and wipes the
//    old one, and `into_inner` hands the leftover over in a wiping block. Body chunks
//    (`read_mem`) are taken the same way.
// 2. `src/proto/h1/role.rs`, `Server::parse` and `Client::parse`: the head is copied once into a
//    block whose owner wipes on drop (`Bytes::from_owner`) and wiped in the read buffer; header
//    values and the URI are slices of that block, so it is wiped when the last of them is dropped.
//    The obs-fold copy is made in one block and wiped.
// 3. The `h2` fork's HPACK decoder (decoded literal values, the dynamic table) is the same change
//    for HTTP/2; this file drives HTTP/1.1 only.
// 4. Nothing else changes: the same bytes are read and parsed in the same order.
