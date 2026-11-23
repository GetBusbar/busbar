// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A queued push's TTL is shared by every node that may deliver it, so it is stamped and judged on
//! the store's clock, never the node's wall clock (DES-345 §1, issue #469 F2).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use super::super::{Dropped, StorePushQueue};
use super::{caller, push, sink, Every10s, Script};
use crate::persistence::test_backend::{attach, Backend};

/// The store's clock at enqueue, in UNIX seconds.
const STORE_S: u64 = 1_000_000_000;

#[tokio::test]
async fn a_fast_node_delivers_a_push_live_on_the_store_clock() {
    let backend = Arc::new(Backend::default());
    backend.now.store(STORE_S, Ordering::SeqCst);
    let core = Arc::new(attach(Arc::clone(&backend)).await);
    let slow =
        StorePushQueue::with_clock(Arc::clone(&core), Arc::new(Every10s { stop_at: 8 }), || {
            (STORE_S - 3600) * 1000
        });
    let fast = StorePushQueue::with_clock(core, Arc::new(Every10s { stop_at: 8 }), || {
        (STORE_S + 3600) * 1000
    });
    let who = caller("busbar-plane-a2a", "agents", 1);

    slow.enqueue(&who, 60, &push("https://callback.test/live"))
        .await
        .unwrap();
    backend.now.store(STORE_S + 59, Ordering::SeqCst);
    let fetch = Arc::new(Script::default());
    let round = fast.deliver_due(&who, &sink(&fetch)).await.unwrap();
    assert_eq!(
        round.dropped,
        vec![],
        "a push live on the store's clock is not dropped as expired by a node running fast"
    );
    assert_eq!(round.delivered, 1);
    assert_eq!(fetch.calls.load(Ordering::Relaxed), 1);

    // The slow worker's retry clock sees a future next_at. It still wakes for the store deadline.
    fast.enqueue(&who, 60, &push("https://callback.test/late"))
        .await
        .unwrap();
    assert_eq!(
        slow.next_due(&who).await.unwrap(),
        Some(Duration::from_secs(60))
    );
    backend.now.store(STORE_S + 59 + 60, Ordering::SeqCst);
    assert_eq!(slow.next_due(&who).await.unwrap(), Some(Duration::ZERO));
    let fetch = Arc::new(Script::default());
    let round = slow.deliver_due(&who, &sink(&fetch)).await.unwrap();
    assert_eq!(round.dropped, vec![Dropped::Expired]);
    assert_eq!(fetch.calls.load(Ordering::Relaxed), 0);
}
