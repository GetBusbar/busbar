// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A shared record's TTL is judged on the store's clock, never on the node's wall clock (DES-345 §1,
//! issue #345). The store here keeps a clock far behind this node's wall clock: the node runs fast
//! against the store, as a node 30 s (or a year) ahead does. A peer that judged by the store wrote
//! the record; this node must judge it by the same clock.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::{caller, get, PluginRecords, Scope, StoreRecords};
use crate::persistence::test_backend::{attach, Backend};

/// The store's clock: long before any node's wall clock.
const STORE_S: u64 = 1_000_000_000;

fn peer_clock() -> u64 {
    STORE_S
}

/// One store; a peer node timed by the store's clock and this node built as production builds it.
async fn nodes() -> (Arc<Backend>, StoreRecords, StoreRecords) {
    let backend = Arc::new(Backend::default());
    backend.now.store(STORE_S, Ordering::SeqCst);
    let core = Arc::new(attach(Arc::clone(&backend)).await);
    let peer = StoreRecords::with_clock(Arc::clone(&core), peer_clock);
    let node = StoreRecords::new(core);
    (backend, peer, node)
}

#[tokio::test]
async fn a_fast_node_never_takes_a_peers_live_claim() {
    let (_backend, peer, node) = nodes().await;
    let who = caller("auth-webhook-signature", "hooks");
    let s = Scope::default();
    assert!(peer
        .claim(&who, s, b"replay/one", b"peer", 30)
        .await
        .expect("claim"));
    assert!(
        !node
            .claim(&who, s, b"replay/one", b"node", 30)
            .await
            .expect("claim"),
        "the lock is live on the store's clock: a second holder would break replay protection"
    );
    assert_eq!(
        get(&node, &who, s, b"replay/one").await.as_deref(),
        Some(&b"peer"[..]),
        "a live record reads as present on every node"
    );
    assert_eq!(
        node.sweep_expired(&who).await,
        Ok(0),
        "the sweep never deletes a record live on the store's clock"
    );
}

#[tokio::test]
async fn a_record_written_by_this_node_lives_its_ttl_on_the_store_clock() {
    let (backend, peer, node) = nodes().await;
    let who = caller("plane-a2a", "agents");
    let s = Scope::default();
    assert!(node
        .claim(&who, s, b"lock", b"node", 30)
        .await
        .expect("claim"));
    assert!(
        !peer
            .claim(&who, s, b"lock", b"peer", 30)
            .await
            .expect("claim"),
        "stamped from the store's clock, the lock holds for its peers"
    );
    backend.now.store(STORE_S + 30, Ordering::SeqCst);
    assert!(
        node.claim(&who, s, b"lock", b"again", 30)
            .await
            .expect("claim"),
        "past its TTL on the store's clock the lock is free again"
    );
}

#[tokio::test]
async fn claim_until_is_judged_on_the_store_clock() {
    let (backend, _peer, node) = nodes().await;
    let who = caller("auth-jwt", "tokens");
    let s = Scope::default();
    // A token valid for another minute on the store's clock (its `exp` is long past on this node's).
    let until = STORE_S + 60;
    assert!(node
        .claim_until(&who, s, b"jti/1", b"1", until)
        .await
        .expect("claim_until"));
    assert!(!node
        .claim_until(&who, s, b"jti/1", b"1", until)
        .await
        .expect("claim_until"));
    backend.now.store(until, Ordering::SeqCst);
    assert!(!node
        .claim_until(&who, s, b"jti/2", b"1", until)
        .await
        .expect("claim_until"));
}
