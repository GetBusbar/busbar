// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RECORDS-CLOCK: a LOOKUP or a claim judges its record on the store's clock (DES-345 §1, issue
//! #345) as the store observed it with the record it read, in that one read: no separate round
//! trip to the store's clock. The record's own read already answers the store's time, atomically
//! with the value (`ReadResult::Values::observed_at`), so judging on it is the same clock, never
//! an older reading.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::{caller, get, PluginRecords, Scope, StoreRecords};
use crate::persistence::test_backend::{attach, Backend};

const STORE_S: u64 = 1_000_000_000;
/// The lookups and claims counted.
const N: u64 = 8;

async fn node() -> (Arc<Backend>, StoreRecords) {
    let backend = Arc::new(Backend::default());
    backend.now.store(STORE_S, Ordering::SeqCst);
    let core = Arc::new(attach(Arc::clone(&backend)).await);
    (backend, StoreRecords::new(core))
}

#[tokio::test]
async fn lookups_read_no_store_clock_beside_their_record() {
    let (backend, node) = node().await;
    let who = caller("plane-a", "agents");
    let s = Scope::default();
    node.put(&who, s, b"ix/1", b"v", 30).await.expect("put");
    backend.clock_reads.store(0, Ordering::SeqCst);
    for _ in 0..N {
        assert_eq!(
            get(&node, &who, s, b"ix/1").await.as_deref(),
            Some(&b"v"[..])
        );
        assert_eq!(get(&node, &who, s, b"ix/missing").await, None);
    }
    assert_eq!(
        backend.clock_reads.load(Ordering::SeqCst),
        0,
        "{} lookups judged on the clock their own read observed, no clock round trip",
        2 * N
    );
    // Still the store's clock: past the TTL on it, the record reads as absent.
    backend.now.store(STORE_S + 30, Ordering::SeqCst);
    assert_eq!(get(&node, &who, s, b"ix/1").await, None);
}

#[tokio::test]
async fn a_claim_on_a_live_record_reads_no_store_clock() {
    let (backend, node) = node().await;
    let who = caller("auth-webhook-signature", "hooks");
    let s = Scope::default();
    assert!(node
        .claim(&who, s, b"replay/1", b"1", 30)
        .await
        .expect("claim"));
    backend.clock_reads.store(0, Ordering::SeqCst);
    for _ in 0..N {
        assert!(!node
            .claim(&who, s, b"replay/1", b"1", 30)
            .await
            .expect("claim"));
        assert!(!node
            .claim_until(&who, s, b"replay/1", b"1", STORE_S + 30)
            .await
            .expect("claim_until"));
    }
    assert_eq!(
        backend.clock_reads.load(Ordering::SeqCst),
        0,
        "a replayed claim is refused on the clock its predicate read observed"
    );
}

#[tokio::test]
async fn a_winning_claim_reads_the_store_clock_only_for_its_late_check() {
    let (backend, node) = node().await;
    let who = caller("auth-jwt", "tokens");
    let s = Scope::default();
    backend.clock_reads.store(0, Ordering::SeqCst);
    assert!(node.claim(&who, s, b"lock", b"1", 30).await.expect("claim"));
    assert_eq!(
        backend.clock_reads.load(Ordering::SeqCst),
        0,
        "a relative claim is stamped from its predicate read's clock"
    );
    assert!(node
        .claim_until(&who, s, b"jti/1", b"1", STORE_S + 60)
        .await
        .expect("claim_until"));
    assert_eq!(
        backend.clock_reads.load(Ordering::SeqCst),
        1,
        "a deferred claim reads the store clock once, just before it submits"
    );
    // The bound on a deferred window is still judged on the store's clock.
    assert_eq!(
        node.claim_until(&who, s, b"jti/2", b"1", STORE_S + super::MAX_TTL_S + 1)
            .await,
        Err(super::RecordsDenied::Invalid)
    );
}
