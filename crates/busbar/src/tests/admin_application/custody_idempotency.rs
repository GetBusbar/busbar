// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_core_admin::idempotency::durable::{self, Refused, Settled};
use busbar_core_admin::idempotency::{IdempotencyCache, Probe, IDEMPOTENCY_TTL_SECS};

use std::sync::Arc;

async fn durable_store() -> Arc<busbar_kernel::persistence::scoped::ScopedStore> {
    crate::root::real_store::admin_scoped().await
}

fn key(actor: &str, header: &str) -> (String, String) {
    (actor.to_string(), header.to_string())
}

#[tokio::test]
async fn create_and_rotate_claims_are_disjoint_after_cache_loss() {
    let now = busbar_kernel::store::now();

    let rotate = key("alice", "h");
    let create = key("alice", "rotate:1:x:1:h");
    for (first, second) in [(&create, &rotate), (&rotate, &create)] {
        let store = durable_store().await;
        let claim = durable::claim(store.as_ref(), first, now)
            .await
            .expect("first operation claims");
        durable::settle(
            store.as_ref(),
            &claim,
            now + 1,
            &Settled::Applied("key".into()),
        )
        .await
        .expect("first operation settles");
        assert!(
            durable::claim(store.as_ref(), second, now + 2)
                .await
                .is_ok(),
            "other operation must claim independently"
        );
        assert!(
            matches!(
                durable::claim(store.as_ref(), first, now + 2).await,
                Err(Refused::Applied(_))
            ),
            "the original operation remains protected"
        );
    }
}

#[tokio::test]
async fn an_applied_claim_is_refused_after_a_restart_not_run_again() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "restart-1");
    let claim = durable::claim(store.as_ref(), &k, now)
        .await
        .expect("the first claim is granted");
    durable::settle(
        store.as_ref(),
        &claim,
        now + 1,
        &Settled::Applied("key:vk_1".into()),
    )
    .await
    .unwrap();

    let cache: IdempotencyCache<String> = IdempotencyCache::new();
    assert!(matches!(
        cache.probe(k.clone(), now + 2),
        Probe::Reserved(_)
    ));
    assert_eq!(
        durable::claim(store.as_ref(), &k, now + 2).await,
        Err(Refused::Applied("key:vk_1".into())),
    );
}

#[tokio::test]
async fn a_settled_answer_is_handed_to_the_next_claimer() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "answer-1");
    let claim = durable::claim(store.as_ref(), &k, now).await.unwrap();
    durable::settle(
        store.as_ref(),
        &claim,
        now,
        &Settled::Answer(b"first".to_vec()),
    )
    .await
    .unwrap();
    assert_eq!(
        durable::claim(store.as_ref(), &k, now + 10).await,
        Err(Refused::Answer(b"first".to_vec()))
    );
}

#[tokio::test]
async fn a_released_claim_frees_the_key_for_exactly_one_retry() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "released-1");
    let first = durable::claim(store.as_ref(), &k, now).await.unwrap();
    durable::settle(store.as_ref(), &first, now + 1, &Settled::Released)
        .await
        .unwrap();
    let second = durable::claim(store.as_ref(), &k, now + 2)
        .await
        .expect("a released claim frees the key");
    assert_ne!(first, second);
    assert_eq!(
        durable::claim(store.as_ref(), &k, now + 3).await,
        Err(Refused::InFlight)
    );
}

#[tokio::test]
async fn an_unsettled_claim_is_in_flight_until_it_lapses() {
    let now = busbar_kernel::store::now() - IDEMPOTENCY_TTL_SECS + 5;
    let store = durable_store().await;
    let k = key("alice", "unsettled-1");
    durable::claim(store.as_ref(), &k, now).await.unwrap();
    assert_eq!(
        durable::claim(store.as_ref(), &k, now + 1).await,
        Err(Refused::InFlight)
    );

    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert!(
        durable::claim(store.as_ref(), &k, now + 1 + IDEMPOTENCY_TTL_SECS)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn claims_are_scoped_to_the_principal() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    durable::claim(store.as_ref(), &key("alice", "same"), now)
        .await
        .unwrap();
    assert!(durable::claim(store.as_ref(), &key("bob", "same"), now)
        .await
        .is_ok());
}

#[tokio::test]
async fn a_held_claim_never_expires_while_its_effect_or_settlement_is_unknown() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "held-without-settlement");
    let first = durable::claim_held(store.as_ref(), &k, now).await.unwrap();
    let later = now + IDEMPOTENCY_TTL_SECS * 3;

    assert_eq!(
        durable::claim_held(store.as_ref(), &k, later).await,
        Err(Refused::InFlight)
    );
    let receipt = b"the exact first operation, metadata, body and 503".to_vec();
    durable::settle(
        store.as_ref(),
        &first,
        now,
        &Settled::Retained(receipt.clone()),
    )
    .await
    .unwrap();

    let other = durable::claim_held(store.as_ref(), &key("alice", "unrelated-held"), later)
        .await
        .unwrap();
    durable::settle(
        store.as_ref(),
        &other,
        later,
        &Settled::Answer(b"done".to_vec()),
    )
    .await
    .unwrap();
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, later).await,
        Err(Refused::Retained(receipt))
    );
}

#[tokio::test]
async fn an_old_held_refusal_cannot_skip_a_newer_in_flight_generation() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "held-released");
    let first = durable::claim_held(store.as_ref(), &k, now).await.unwrap();
    durable::settle(store.as_ref(), &first, now, &Settled::Released)
        .await
        .unwrap();
    let second = durable::claim_held(store.as_ref(), &k, now + 1)
        .await
        .unwrap();
    assert_ne!(first, second);
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, now + 2).await,
        Err(Refused::InFlight)
    );
    let later = now + IDEMPOTENCY_TTL_SECS * 3;
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, later).await,
        Err(Refused::InFlight)
    );
    durable::settle(
        store.as_ref(),
        &second,
        now + 1,
        &Settled::Answer(b"completed".to_vec()),
    )
    .await
    .unwrap();
    let third = durable::claim_held(store.as_ref(), &k, later)
        .await
        .unwrap();
    assert_ne!(second, third, "only a definite answer expires normally");
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, later + 1).await,
        Err(Refused::InFlight)
    );
}

#[tokio::test]
async fn a_late_predecessor_settlement_cannot_replace_a_successor_receipt() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "late-settlement");
    let first = durable::claim_held(store.as_ref(), &k, now).await.unwrap();
    durable::settle(store.as_ref(), &first, now, &Settled::Released)
        .await
        .unwrap();
    let second = durable::claim_held(store.as_ref(), &k, now + 1)
        .await
        .unwrap();
    let receipt = Settled::Retained(b"exact successor operation and answer".to_vec());
    durable::settle(store.as_ref(), &second, now + 1, &receipt)
        .await
        .unwrap();

    durable::settle(store.as_ref(), &first, now, &Settled::Released)
        .await
        .unwrap();
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, now + 9_000).await,
        Err(Refused::Retained(
            b"exact successor operation and answer".to_vec()
        ))
    );
}

#[tokio::test]
async fn a_legacy_refusal_cannot_hide_its_pending_successor_during_migration() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "legacy-pending-successor");
    let first = durable::claim(store.as_ref(), &k, now).await.unwrap();
    durable::settle(store.as_ref(), &first, now, &Settled::Released)
        .await
        .unwrap();
    let _pending = durable::claim(store.as_ref(), &k, now + 1).await.unwrap();
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, now + 2).await,
        Err(Refused::InFlight)
    );
}

#[tokio::test]
async fn credential_body_binding_survives_process_cache_loss() {
    let store = durable_store().await;
    // The actual store judges spent-token expiry by its own wall clock. Backdate
    // this claim so the replay window ends shortly without advancing that clock.
    let now = busbar_kernel::store::now() - IDEMPOTENCY_TTL_SECS + 5;
    let key = key("credential-binding-actor", "create:bound-action");
    let a = busbar_contract::digest::sha256(br#"{"name":"a"}"#);
    let b = busbar_contract::digest::sha256(br#"{"name":"b"}"#);
    let claim = durable::claim_bound(store.as_ref(), &key, a, now)
        .await
        .unwrap()
        .unwrap();
    durable::settle(
        store.as_ref(),
        &claim,
        now,
        &Settled::Applied("key:public-id".into()),
    )
    .await
    .unwrap();
    assert!(
        matches!(durable::claim_bound(store.as_ref(), &key, a, now + 1).await, Ok(Err(Refused::Applied(resource))) if resource == "key:public-id")
    );
    for changed in [b, busbar_contract::digest::sha256(b"{")] {
        assert!(durable::claim_bound(store.as_ref(), &key, changed, now + 1)
            .await
            .is_err());
    }
    let other = ("other-actor".into(), key.1.clone());
    assert!(durable::claim_bound(store.as_ref(), &other, b, now + 1)
        .await
        .unwrap()
        .is_ok());
    // The claim is held (ADMIN-OPS-IDEMPOTENT): only its settled answer ages out, at the store
    // reading the caller (keys.rs) takes. Once that answer has aged out, one new action proceeds
    // and the binding it writes refuses the old bytes.
    let after_expiry = now + IDEMPOTENCY_TTL_SECS;
    assert!(durable::claim_bound(store.as_ref(), &key, b, after_expiry)
        .await
        .unwrap()
        .is_ok());
    assert!(durable::claim_bound(store.as_ref(), &key, a, after_expiry)
        .await
        .is_err());
}

/// ADMIN-OPS-IDEMPOTENT (CONSOLE-API-GAPS #9): a key mint or rotate whose first attempt never
/// settled (the process died, the store lost the reply, an internal error after the effect may
/// have committed) is in flight for good. The replay window ages out settled answers only; it
/// never turns an unknown credential effect into permission to mint a second live key.
#[tokio::test]
async fn an_unsettled_key_claim_never_lapses_into_a_second_mint() {
    let store = durable_store().await;
    // The actual store judges claim expiry by its own wall clock. Backdate the first claim so
    // the replay window has elapsed by the retry without advancing that clock.
    let then = busbar_kernel::store::now() - IDEMPOTENCY_TTL_SECS + 2;
    let key = key("unsettled-mint-actor", "create:12:unsettled-01");
    let body = busbar_contract::digest::sha256(br#"{"name":"once"}"#);
    durable::claim_bound(store.as_ref(), &key, body, then)
        .await
        .unwrap()
        .expect("the first mint claims its key");
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    let retry_at = busbar_kernel::store::now();
    assert!(retry_at > then + IDEMPOTENCY_TTL_SECS);
    assert_eq!(
        durable::claim_bound(store.as_ref(), &key, body, retry_at).await,
        Ok(Err(Refused::InFlight)),
        "an unsettled mint is never run again because time passed"
    );
}

async fn replay_rows(store: &busbar_kernel::persistence::scoped::ScopedStore) -> usize {
    let mut after = None;
    let mut rows = 0;
    loop {
        let page = store
            .page("busbar.admin-idempotency", b"", after.as_ref())
            .await
            .unwrap();
        rows += page.rows.len();
        after = page.next;
        if after.is_none() {
            return rows;
        }
    }
}

#[tokio::test]
async fn settle_sweep_bounded() {
    // ADMIN-API-1.6 6.3: a settle sweeps one page of the replay kind and resumes from a cursor, so
    // repeated settles drain expired rows without any one settle walking the whole kind.
    let now = busbar_kernel::store::now();
    let old = now - IDEMPOTENCY_TTL_SECS * 3;
    let store = durable_store().await;
    for n in 0..3 {
        let k = key("sweeper", &format!("old-{n}"));
        // The Store refuses a claim already past its expiry: claim now, date only the settle old
        // (the sweep reads the settle time).
        let claim = durable::claim(store.as_ref(), &k, now).await.unwrap();
        durable::settle(store.as_ref(), &claim, old + 1, &Settled::Answer(vec![1]))
            .await
            .unwrap();
    }
    let kept = durable::claim(store.as_ref(), &key("sweeper", "fresh"), now)
        .await
        .unwrap();
    for _ in 0..8 {
        durable::settle(store.as_ref(), &kept, now, &Settled::Answer(vec![2]))
            .await
            .unwrap();
    }
    assert_eq!(
        replay_rows(store.as_ref()).await,
        1,
        "the expired answers are swept; the fresh one stays"
    );
}

#[tokio::test]
async fn operations_lookup() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "op:lookup-1");
    assert_eq!(durable::lookup(store.as_ref(), &k, now).await, Ok(None));
    let claim = durable::claim_bound(store.as_ref(), &k, [7u8; 32], now)
        .await
        .unwrap()
        .unwrap();
    match durable::lookup(store.as_ref(), &k, now).await.unwrap() {
        Some(durable::Looked::InFlight {
            request_sha256,
            received_at,
        }) => {
            assert_eq!(request_sha256, [7u8; 32]);
            assert_eq!(received_at, now);
        }
        other => panic!("a bound, unsettled claim is in flight: {other:?}"),
    }
    durable::settle(
        store.as_ref(),
        &claim,
        now + 1,
        &Settled::Answer(vec![9, 9]),
    )
    .await
    .unwrap();
    assert_eq!(
        durable::lookup(store.as_ref(), &k, now + 2).await,
        Ok(Some(durable::Looked::Done {
            answer: vec![9, 9],
            completed_at: now + 1
        }))
    );
    assert_eq!(
        durable::lookup(store.as_ref(), &k, now + IDEMPOTENCY_TTL_SECS * 2).await,
        Ok(None),
        "past retention the key is unknown"
    );
    assert_eq!(
        durable::lookup(store.as_ref(), &key("bob", "op:lookup-1"), now).await,
        Ok(None),
        "a caller sees only its own keys"
    );
}

#[tokio::test]
async fn retained_operation_lookup_survives_expiry_and_unrelated_cleanup() {
    let now = busbar_kernel::store::now();
    let old = now.saturating_sub(IDEMPOTENCY_TTL_SECS * 3);
    let store = durable_store().await;
    let k = key("alice", "op:retained-lookup");
    let claim = durable::claim_held(store.as_ref(), &k, old).await.unwrap();
    let receipt = b"exact non-secret intent and fingerprint".to_vec();
    durable::settle(
        store.as_ref(),
        &claim,
        old,
        &Settled::Retained(receipt.clone()),
    )
    .await
    .unwrap();
    let other = durable::claim(store.as_ref(), &key("alice", "unrelated-cleanup"), now)
        .await
        .unwrap();
    durable::settle(store.as_ref(), &other, now, &Settled::Answer(vec![1]))
        .await
        .unwrap();
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, now).await,
        Err(Refused::Retained(receipt)),
        "elapsed time and unrelated cleanup cannot authorize another effect"
    );
    assert!(
        durable::lookup(store.as_ref(), &k, now)
            .await
            .unwrap()
            .is_some(),
        "the unresolved operation remains discoverable after completed-answer retention"
    );
}

#[tokio::test]
async fn held_operation_lookup_follows_the_current_generation() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "op:held-generation-lookup");
    let first = durable::claim_held(store.as_ref(), &k, now).await.unwrap();
    durable::settle(store.as_ref(), &first, now, &Settled::Released)
        .await
        .unwrap();
    let next = durable::claim_held(store.as_ref(), &k, now + 1)
        .await
        .unwrap();
    durable::settle(store.as_ref(), &next, now + 1, &Settled::Answer(vec![4, 2]))
        .await
        .unwrap();
    assert_eq!(
        durable::lookup(store.as_ref(), &k, now + 2).await,
        Ok(Some(durable::Looked::Done {
            answer: vec![4, 2],
            completed_at: now + 1
        }))
    );
    assert_eq!(
        durable::lookup(store.as_ref(), &k, now + IDEMPOTENCY_TTL_SECS * 2).await,
        Ok(None),
        "completed held answers keep the ordinary retention boundary"
    );
    let later = now + IDEMPOTENCY_TTL_SECS * 2;
    assert!(durable::claim_held(store.as_ref(), &k, later).await.is_ok());
    assert_eq!(
        durable::claim_held(store.as_ref(), &k, later).await,
        Err(Refused::InFlight),
        "expiry admits exactly one new generation"
    );
}

#[tokio::test]
async fn expired_held_answer_does_not_hide_a_current_retained_intent() {
    let now = busbar_kernel::store::now();
    let old = now.saturating_sub(IDEMPOTENCY_TTL_SECS * 3);
    let store = durable_store().await;
    let k = key("alice", "op:expired-to-retained");
    let first = durable::claim_held(&store, &k, old).await.unwrap();
    durable::settle(&store, &first, old, &Settled::Answer(vec![1]))
        .await
        .unwrap();
    let current = durable::claim_held(&store, &k, now).await.unwrap();
    durable::settle(&store, &current, now, &Settled::Retained(vec![2]))
        .await
        .unwrap();
    let looked = durable::lookup(&store, &k, now).await.unwrap();
    assert!(
        looked.is_some(),
        "an expired predecessor cannot hide the current intent"
    );
    assert_ne!(
        looked,
        Some(durable::Looked::Done {
            answer: vec![1],
            completed_at: old
        })
    );
    assert_eq!(
        durable::claim_held(&store, &k, now).await,
        Err(Refused::Retained(vec![2]))
    );
}

#[tokio::test]
async fn held_bare_successor_never_resurrects_an_ordinary_binding() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "op:bare-successor");
    let ordinary = durable::claim_bound(&store, &k, [8; 32], now)
        .await
        .unwrap()
        .unwrap();
    durable::settle(&store, &ordinary, now, &Settled::Released)
        .await
        .unwrap();
    let first = durable::claim_held(&store, &k, now).await.unwrap();
    durable::settle(&store, &first, now, &Settled::Released)
        .await
        .unwrap();
    let _bare = durable::claim_held(&store, &k, now).await.unwrap();
    let framed = format!("{}:{}:{}", k.0.len(), k.0, k.1);
    let ordinary_id = busbar_contract::redacted::sha256_hex(framed.as_bytes());
    store
        .delete("busbar.admin-idempotency", ordinary_id.as_bytes())
        .await
        .unwrap();
    assert_eq!(
        durable::lookup(&store, &k, now).await,
        Ok(None),
        "a bare current held claim has no receipt metadata to borrow from an older binding"
    );
    assert_eq!(
        durable::claim_held(&store, &k, now).await,
        Err(Refused::InFlight)
    );
}

/// A-33c (POST /admin/adjust deleted; reviewer condition): a store that holds a receipt the
/// deleted adjust action wrote under its retired kind (`busbar.admin-adjust-action.v1`, kept in
/// the admin scope for exactly this) still binds the admin scope, reads the receipt back byte
/// for byte, and serves the replay kind beside it. The scope a later binding builds is the one
/// the deleted action wrote through, so nothing it left behind turns the admin store away.
#[tokio::test]
async fn a_receipt_the_deleted_adjust_action_wrote_still_opens_and_reads_unchanged() {
    const RETIRED_ADJUST_KIND: &str = "busbar.admin-adjust-action.v1";
    let core = crate::root::real_store::core().await;
    let writer = durable::scoped_store(Arc::clone(&core)).expect("the admin scope binds");
    let receipt = br#"{"operation_id":"op-adjust-1","operation":"adjust","effect":"applied"}"#;
    assert_eq!(
        writer
            .put(
                RETIRED_ADJUST_KIND,
                b"op-adjust-1",
                busbar_contract::Secret::new(receipt.to_vec()),
            )
            .await
            .expect("the receipt writes as the deleted action wrote it"),
        busbar_kernel::persistence::scoped::Outcome::Applied
    );
    drop(writer);

    let reader = durable::scoped_store(Arc::clone(&core))
        .expect("a store holding a deleted-adjust receipt still binds the admin scope");
    let held = reader
        .get(RETIRED_ADJUST_KIND, b"op-adjust-1")
        .await
        .expect("the retired kind still reads")
        .expect("the receipt is still held");
    assert_eq!(
        held.expose(&busbar_kernel::seal::lend()).as_slice(),
        receipt.as_slice(),
        "the receipt reads back unchanged"
    );

    let now = busbar_kernel::store::now();
    let k = key("alice", "beside-a-deleted-adjust-receipt");
    durable::claim(&reader, &k, now)
        .await
        .expect("the replay kind still claims beside the retired one");
}

/// Claims `k` and releases it `releases` times, each claim granted.
async fn claimed_and_released(
    store: &busbar_kernel::persistence::scoped::ScopedStore,
    k: &(String, String),
    now: u64,
    releases: u32,
) {
    for n in 0..releases {
        let claim = durable::claim(store, k, now)
            .await
            .unwrap_or_else(|refused| panic!("claim {n} is within the bound: {refused:?}"));
        durable::settle(store, &claim, now, &Settled::Released)
            .await
            .expect("released");
    }
}

/// LIM-MAX_GENERATIONS: a key released MAX_GENERATIONS - 1 times still grants its
/// MAX_GENERATIONS-th claim.
#[tokio::test]
async fn lim_max_generations_at_limit_accepted() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "lim-generations-at");
    claimed_and_released(store.as_ref(), &k, now, durable::TEST_MAX_GENERATIONS - 1).await;
    assert!(
        durable::claim(store.as_ref(), &k, now).await.is_ok(),
        "the claim at the bound is granted"
    );
}

/// LIM-MAX_GENERATIONS: a key released MAX_GENERATIONS times grants no further claim.
#[tokio::test]
async fn lim_max_generations_over_limit_refused() {
    let now = busbar_kernel::store::now();
    let store = durable_store().await;
    let k = key("alice", "lim-generations-over");
    claimed_and_released(store.as_ref(), &k, now, durable::TEST_MAX_GENERATIONS).await;
    assert_eq!(
        durable::claim(store.as_ref(), &k, now).await,
        Err(Refused::InFlight),
        "a claim past the bound is refused"
    );
}
