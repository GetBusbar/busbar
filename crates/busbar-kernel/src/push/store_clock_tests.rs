// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A queued push's TTL is shared by every node that may deliver it, so it is stamped and judged on
//! the store's clock, never the node's wall clock (DES-345 §1, issue #469 F2). The store here keeps a
//! clock far behind this node's: the node runs fast against it. Retry scheduling (`next_at`) stays a
//! local hint.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::super::{Dropped, StorePushQueue};
use super::{caller, push, sink, Every10s, Script};
use crate::persistence::test_backend::{attach, Backend};

/// The store's clock, UNIX seconds: long before any node's wall clock.
const STORE_S: u64 = 1_000_000_000;

/// A peer node in step with the store, in UNIX milliseconds.
fn peer_clock() -> u64 {
    STORE_S * 1000
}

#[tokio::test]
async fn a_fast_node_delivers_a_push_live_on_the_store_clock() {
    let backend = Arc::new(Backend::default());
    backend.now.store(STORE_S, Ordering::SeqCst);
    let core = Arc::new(attach(Arc::clone(&backend)).await);
    let peer = StorePushQueue::with_clock(
        Arc::clone(&core),
        Arc::new(Every10s { stop_at: 8 }),
        peer_clock,
    );
    let node = StorePushQueue::new(core, Arc::new(Every10s { stop_at: 8 }));
    let who = caller("busbar-plane-a2a", "agents", 1);

    peer.enqueue(&who, 60, &push("https://callback.test/live"))
        .await
        .unwrap();
    let fetch = Arc::new(Script::default());
    let round = node.deliver_due(&who, &sink(&fetch)).await.unwrap();
    assert_eq!(
        round.dropped,
        vec![],
        "a push live on the store's clock is not dropped as expired by a node running fast"
    );
    assert_eq!(round.delivered, 1);
    assert_eq!(fetch.calls.load(Ordering::Relaxed), 1);

    // Past its TTL on the store's clock it is dropped undelivered, whatever the node's clock says.
    peer.enqueue(&who, 60, &push("https://callback.test/late"))
        .await
        .unwrap();
    backend.now.store(STORE_S + 60, Ordering::SeqCst);
    let fetch = Arc::new(Script::default());
    let round = node.deliver_due(&who, &sink(&fetch)).await.unwrap();
    assert_eq!(round.dropped, vec![Dropped::Expired]);
    assert_eq!(fetch.calls.load(Ordering::Relaxed), 0);
}
