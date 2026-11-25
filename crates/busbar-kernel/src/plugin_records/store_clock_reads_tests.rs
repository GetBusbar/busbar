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
async fn a_winning_claim_reads_the_store_clock_once_after_its_judgement() {
    let (backend, node) = node().await;
    let who = caller("auth-jwt", "tokens");
    let s = Scope::default();
    backend.clock_reads.store(0, Ordering::SeqCst);
    assert!(node.claim(&who, s, b"lock", b"1", 30).await.expect("claim"));
    assert_eq!(
        backend.clock_reads.load(Ordering::SeqCst),
        1,
        "a relative claim reads the store clock once, for its stamp, after its predicate held"
    );
    assert!(node
        .claim_until(&who, s, b"jti/1", b"1", STORE_S + 60)
        .await
        .expect("claim_until"));
    assert_eq!(
        backend.clock_reads.load(Ordering::SeqCst),
        2,
        "a deferred claim reads the store clock once, just before it submits"
    );
}

/// RECORDS-CLOCK binding 1 (stamp age). The store's clock moves on by `LATE` seconds between the
/// claim's predicate read and its commit. The claim's expiry is stamped from a reading taken after
/// that read, never from the predicate read's older clock: the replay window it protects is not
/// cut short by the time the commit waited.
#[tokio::test]
async fn a_claim_committed_late_is_not_stamped_with_a_stale_clock() {
    const LATE: u64 = 5;
    const TTL: u64 = 30;
    let (backend, node) = node().await;
    let who = caller("auth-webhook-signature", "hooks");
    let s = Scope::default();
    backend.advance_after_read.store(LATE, Ordering::SeqCst);
    assert!(node
        .claim(&who, s, b"replay/late", b"1", TTL)
        .await
        .expect("claim"));
    backend.advance_after_read.store(0, Ordering::SeqCst);
    // Stamped from the predicate read's clock it would expire at STORE_S + TTL; it must hold until
    // the clock it was committed on, STORE_S + LATE, plus its TTL.
    backend
        .now
        .store(STORE_S + LATE + TTL - 1, Ordering::SeqCst);
    assert!(
        !node
            .claim(&who, s, b"replay/late", b"1", TTL)
            .await
            .expect("claim"),
        "the replay is still refused a second before its TTL ends on the clock it was committed on"
    );
    // Still the store clock that ends it (well past any stamp the commit could have taken).
    backend
        .now
        .store(STORE_S + 4 * LATE + TTL, Ordering::SeqCst);
    assert!(node
        .claim(&who, s, b"replay/late", b"1", TTL)
        .await
        .expect("claim"));
}

/// A deferred window longer than `MAX_TTL_S`, on the store clock now.
const TOO_LONG: u64 = STORE_S + super::MAX_TTL_S + 1;

fn commits(backend: &Backend) -> usize {
    backend.state.lock().unwrap().sent.len()
}

/// RECORDS-CLOCK binding 2, claim_until path, key absent: Invalid, nothing submitted, nothing kept.
#[tokio::test]
async fn an_over_long_claim_until_on_an_absent_key_is_invalid_before_any_mutation() {
    let (backend, node) = node().await;
    let who = caller("auth-jwt", "tokens");
    let s = Scope::default();
    let before = commits(&backend);
    assert_eq!(
        node.claim_until(&who, s, b"jti/long", b"1", TOO_LONG).await,
        Err(super::RecordsDenied::Invalid)
    );
    assert_eq!(commits(&backend), before, "no commit was submitted");
    assert_eq!(get(&node, &who, s, b"jti/long").await, None);
    // The longest window allowed still wins.
    assert!(node
        .claim_until(&who, s, b"jti/long", b"1", TOO_LONG - 1)
        .await
        .expect("claim_until"));
}

/// Binding 2, claim_until path, key live: the same Invalid (not a refused claim), nothing submitted,
/// the live record untouched.
#[tokio::test]
async fn an_over_long_claim_until_on_a_live_key_is_the_same_invalid() {
    let (backend, node) = node().await;
    let who = caller("auth-jwt", "tokens");
    let s = Scope::default();
    assert!(node
        .claim(&who, s, b"jti/live", b"held", 30)
        .await
        .expect("claim"));
    let before = commits(&backend);
    assert_eq!(
        node.claim_until(&who, s, b"jti/live", b"1", TOO_LONG).await,
        Err(super::RecordsDenied::Invalid)
    );
    assert_eq!(commits(&backend), before, "no commit was submitted");
    assert_eq!(
        get(&node, &who, s, b"jti/live").await.as_deref(),
        Some(&b"held"[..])
    );
}

/// Binding 2, the bare-mutation path (no predicate: the clock is a read of its own): the same
/// Invalid, nothing submitted.
#[tokio::test]
async fn an_over_long_bare_deferred_write_is_the_same_invalid() {
    let (backend, node) = node().await;
    let who = caller("auth-jwt", "tokens");
    let s = Scope::default();
    let before = commits(&backend);
    backend.clock_reads.store(0, Ordering::SeqCst);
    assert_eq!(
        node.put_until_bare_for_tests(&who, s, b"bare", b"1", TOO_LONG)
            .await,
        Err(super::RecordsDenied::Invalid)
    );
    assert_eq!(
        backend.clock_reads.load(Ordering::SeqCst),
        1,
        "the bare path judged on a clock read of its own"
    );
    assert_eq!(commits(&backend), before, "no commit was submitted");
    assert_eq!(get(&node, &who, s, b"bare").await, None);
}

/// Binding 2, a stated (rig) clock: the window is bounded on it, the same Invalid, nothing submitted.
#[tokio::test]
async fn an_over_long_claim_until_on_a_stated_clock_is_the_same_invalid() {
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(Arc::clone(&backend)).await);
    let node = StoreRecords::with_clock(core, super::clock);
    let who = caller("auth-jwt", "tokens");
    let s = Scope::default();
    let before = commits(&backend);
    assert_eq!(
        node.claim_until(
            &who,
            s,
            b"jti/rig",
            b"1",
            super::clock() + super::MAX_TTL_S + 1
        )
        .await,
        Err(super::RecordsDenied::Invalid)
    );
    assert_eq!(commits(&backend), before, "no commit was submitted");
}
