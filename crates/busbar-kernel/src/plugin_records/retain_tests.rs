// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PS-8 (DECISIONS-LOG 20 Nov 08:40, PLUGIN-NEEDS row busbar-plane-a2a): a plane's retained records (STORE
//! LK_RETAIN) are bounded by the number the plane states (D_RETAIN_MAX) for its whole instance, across every
//! caller scope, and the oldest-written goes first. plane-a2a states 4,096 finished tasks (docs/a2a.md, site
//! a2a.mdx "at most 4,096 finished tasks are kept, oldest first"); its task records are caller-scoped, so only
//! core sees them all.

use super::*;

async fn retained(r: &StoreRecords, who: &Caller<'_>, scope: Scope, key: &[u8], max: u64) {
    r.put_retained(who, scope, key, b"vendor\ncompleted\nfar-1", 300, max)
        .await
        .expect("a retained put");
}

async fn present(r: &StoreRecords, who: &Caller<'_>, scope: Scope, key: &[u8]) -> bool {
    get(r, who, scope, key).await.is_some()
}

/// The plane's own number: with 4,097 finished tasks of many callers the oldest is gone and the newest 4,096
/// remain (plane-a2a native_stream_and_breaker::at_most_4096_finished_tasks_are_kept_and_the_oldest_goes_first).
#[tokio::test]
async fn at_most_4096_finished_tasks_are_kept_and_the_oldest_goes_first() {
    const MAX: u64 = 4096;
    let r = records().await;
    let who = caller("plane-a2a", "agents");
    let scope = |i: u32| subject(u8::try_from(i % 7).unwrap_or(0) + 1);
    for i in 0..=4096u32 {
        retained(&r, &who, scope(i), format!("task/{i}").as_bytes(), MAX).await;
    }
    assert!(
        !present(&r, &who, scope(0), b"task/0").await,
        "the oldest finished task is gone"
    );
    for i in 1..=4096u32 {
        assert!(
            present(&r, &who, scope(i), format!("task/{i}").as_bytes()).await,
            "task/{i} is one of the newest 4,096"
        );
    }
}

#[tokio::test]
async fn the_bound_spans_every_caller_scope_and_the_oldest_write_goes_first() {
    let r = records().await;
    let who = caller("plane-a2a", "agents");
    retained(&r, &who, subject(1), b"task/a", 3).await;
    retained(&r, &who, subject(2), b"task/b", 3).await;
    retained(&r, &who, Scope::default(), b"task/c", 3).await;
    assert!(present(&r, &who, subject(1), b"task/a").await, "three fit");
    retained(&r, &who, subject(1), b"task/d", 3).await;
    assert!(!present(&r, &who, subject(1), b"task/a").await);
    retained(&r, &who, subject(3), b"task/e", 3).await;
    assert!(!present(&r, &who, subject(2), b"task/b").await);
    assert!(present(&r, &who, Scope::default(), b"task/c").await);
    assert!(present(&r, &who, subject(1), b"task/d").await);
    assert!(present(&r, &who, subject(3), b"task/e").await);
}

#[tokio::test]
async fn a_plain_record_is_never_counted_nor_evicted() {
    let r = records().await;
    let who = caller("plane-a2a", "agents");
    r.put(&who, subject(1), b"task/active", b"working", 0)
        .await
        .expect("put");
    for key in [&b"task/1"[..], b"task/2", b"task/3"] {
        retained(&r, &who, subject(1), key, 2).await;
    }
    assert!(present(&r, &who, subject(1), b"task/active").await);
    assert!(!present(&r, &who, subject(1), b"task/1").await);
    assert!(present(&r, &who, subject(1), b"task/2").await);
    assert!(present(&r, &who, subject(1), b"task/3").await);
}

/// A retained record written again since (plainly) keeps its new life: only its old place in the order goes.
#[tokio::test]
async fn a_record_rewritten_since_is_not_evicted_by_its_old_place() {
    let r = records().await;
    let who = caller("plane-a2a", "agents");
    retained(&r, &who, subject(1), b"task/1", 2).await;
    r.put(&who, subject(1), b"task/1", b"rewritten", 0)
        .await
        .expect("put");
    retained(&r, &who, subject(1), b"task/2", 2).await;
    retained(&r, &who, subject(1), b"task/3", 2).await;
    assert_eq!(
        get(&r, &who, subject(1), b"task/1").await.as_deref(),
        Some(&b"rewritten"[..])
    );
    assert!(present(&r, &who, subject(1), b"task/2").await);
    assert!(present(&r, &who, subject(1), b"task/3").await);
}

/// Storing a retained key again moves it to the newest place.
#[tokio::test]
async fn a_retained_key_stored_again_is_the_newest() {
    let r = records().await;
    let who = caller("plane-a2a", "agents");
    retained(&r, &who, subject(1), b"task/1", 2).await;
    retained(&r, &who, subject(1), b"task/2", 2).await;
    r.put_retained(&who, subject(1), b"task/1", b"again", 300, 2)
        .await
        .expect("a retained put");
    retained(&r, &who, subject(1), b"task/3", 2).await;
    assert_eq!(
        get(&r, &who, subject(1), b"task/1").await.as_deref(),
        Some(&b"again"[..])
    );
    assert!(!present(&r, &who, subject(1), b"task/2").await);
    assert!(present(&r, &who, subject(1), b"task/3").await);
}

#[tokio::test]
async fn each_instance_keeps_its_own_bound() {
    let r = records().await;
    let east = caller("plane-a2a", "east");
    let west = caller("plane-a2a", "west");
    retained(&r, &east, subject(1), b"task/1", 1).await;
    retained(&r, &west, subject(1), b"task/1", 1).await;
    assert!(present(&r, &east, subject(1), b"task/1").await);
    assert!(present(&r, &west, subject(1), b"task/1").await);
    retained(&r, &east, subject(1), b"task/2", 1).await;
    assert!(!present(&r, &east, subject(1), b"task/1").await);
    assert!(present(&r, &west, subject(1), b"task/1").await);
}
