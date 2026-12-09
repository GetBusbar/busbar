// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store-backed WORK custody (IF §12.24): rows over `host_work/`, the recovery binding governance captures.

use busbar_plugin_sdk::fail::refused::{
    R_DENIED, R_INVALID, R_NOT_FOUND, R_RATE_LIMITED, R_UNSUPPORTED,
};
use busbar_plugin_sdk::plane::{WORK_LIVE, WORK_SETTLED};

use super::*;
use std::sync::atomic::AtomicU64;

use crate::host_work::{Work, WorkBounds, WORK_SCHEMA};
use crate::persistence::facade::CoreStore;
use crate::persistence::scoped::ScopedStore;
use crate::plane_driver::port_auth::subject_identity;
use crate::plane_driver::port_intents::Namespace;

fn who() -> Namespace {
    Namespace {
        plugin: "plane-models".into(),
        name: "models".into(),
        instance: 1,
        slot: 0,
    }
}

fn binding_of(subject: &str, _now_s: u64) -> Result<RecoveryBinding, &'static str> {
    Ok(RecoveryBinding {
        principal: subject.to_owned(),
        generation: "g1".into(),
        created_at: 7,
        expires_at: None,
    })
}

fn no_standing(_: &str, _: u64) -> Result<RecoveryBinding, &'static str> {
    Err("recovery principal has no current standing")
}

struct Fixture {
    store: Arc<CoreStore>,
    binder: Arc<Binder>,
    work: Arc<StoreWork>,
    core: Arc<CoreStore>,
}

async fn fixture() -> Fixture {
    let core = crate::real_store::core().await;
    let store = Arc::clone(&core);
    let binder: Arc<Binder> = Arc::new(binding_of);
    let work = Arc::new(StoreWork::new(
        store.clone(),
        binder.clone(),
        Arc::new(|| 1_000_000),
    ));
    work.set_recovery_ready(true);
    Fixture {
        store,
        binder,
        work,
        core,
    }
}

fn rows(core: &Arc<CoreStore>) -> ScopedStore {
    ScopedStore::host_private(
        Arc::clone(core),
        "models",
        [WORK_SCHEMA.as_str().to_string()],
    )
    .unwrap()
}

async fn stored(core: &Arc<CoreStore>, reference: &str) -> Option<Work> {
    let key = crate::host_work::parse_reference(reference.as_bytes())?;
    let row = rows(core).get(WORK_SCHEMA.as_str(), &key).await.unwrap()?;
    Work::read(&Arc::from("models"), key, row.expose(&crate::seal::lend()))
}

#[tokio::test]
async fn open_binds_the_principal_governance_captured_and_find_answers_live_with_the_target() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    let reference = f
        .work
        .open(&who.caller(), &alice, "/jobs/1?cursor=2")
        .await
        .unwrap();
    assert_eq!(reference.len(), 32);
    let row = stored(&f.core, &reference)
        .await
        .expect("the row is durable before open answers");
    assert!(row.live);
    assert_eq!(row.recovery, Some(binding_of("alice", 0).unwrap()));
    assert_eq!(
        busbar_contract::host_records::poll_target(&row.record),
        Ok(Some("/jobs/1?cursor=2"))
    );
    let (state, target) = f
        .work
        .find(&who.caller(), &alice, &reference)
        .await
        .unwrap();
    assert_eq!((state, &*target), (WORK_LIVE, "/jobs/1?cursor=2"));
}

#[tokio::test]
async fn another_principals_reference_is_denied_for_find_and_settle_and_stays_live() {
    let f = fixture().await;
    let who = who();
    let reference = f
        .work
        .open(&who.caller(), &subject_identity("alice"), "/jobs/1")
        .await
        .unwrap();
    let bob = subject_identity("bob");
    assert_eq!(
        f.work
            .find(&who.caller(), &bob, &reference)
            .await
            .unwrap_err(),
        R_DENIED
    );
    assert_eq!(
        f.work
            .settle(&who.caller(), &bob, &reference)
            .await
            .unwrap_err(),
        R_DENIED
    );
    assert!(stored(&f.core, &reference).await.unwrap().live);
}

#[tokio::test]
async fn settle_is_durable_idempotent_and_drops_the_recovery_binding() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    let reference = f.work.open(&who.caller(), &alice, "/jobs/1").await.unwrap();
    f.work
        .settle(&who.caller(), &alice, &reference)
        .await
        .unwrap();
    f.work
        .settle(&who.caller(), &alice, &reference)
        .await
        .unwrap();
    let row = stored(&f.core, &reference).await.unwrap();
    assert!(!row.live);
    assert_eq!(row.recovery, None, "a settled row is never recovered");
    let (state, target) = f
        .work
        .find(&who.caller(), &alice, &reference)
        .await
        .unwrap();
    assert_eq!((state, &*target), (WORK_SETTLED, ""));
}

#[tokio::test]
async fn a_pending_settlement_cannot_confirm_a_duplicate_while_the_row_is_live() {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();

    backend.hang.store(true, Ordering::SeqCst);
    let mut first = work.settle(&caller, &alice, &reference);
    assert!(first.as_mut().now_or_never().is_none());
    assert_eq!(
        work.settle(&caller, &alice, &reference).await,
        Err(R_UNSUPPORTED)
    );
    assert!(stored(&core, &reference).await.unwrap().live);

    assert_eq!(
        core.settle_in_doubt(1).await.unwrap(),
        0,
        "the foreground caller still owns the attempt"
    );
    drop(first);
    backend.hang.store(false, Ordering::SeqCst);
    let sent = backend.state.lock().unwrap().sent.len();
    for _ in 0..3 {
        assert_eq!(
            work.settle(&caller, &alice, &reference).await,
            Err(R_UNSUPPORTED)
        );
        assert_eq!(core.pending_operations().unwrap(), 1);
    }
    assert_eq!(backend.state.lock().unwrap().sent.len(), sent);

    // Maintenance replays the original attempt. A duplicate may now confirm its durable result.
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    assert!(!stored(&core, &reference).await.unwrap().live);
    work.settle(&caller, &alice, &reference).await.unwrap();
    assert_eq!(backend.state.lock().unwrap().sent.len(), sent + 1);
    assert_eq!(
        work.find(&caller, &alice, &reference).await.unwrap().0,
        WORK_SETTLED
    );
    work.open(&caller, &alice, "/jobs/2").await.unwrap();
}

#[tokio::test]
async fn cancelling_the_receipt_read_releases_the_handle_before_a_native_write_exists() {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    let receipt_namespace = rows(&core).record_op().await.unwrap().receipt_namespace();
    backend.state.lock().unwrap().hang_read_namespace = Some(receipt_namespace.0);
    let sent = backend.state.lock().unwrap().sent.len();
    let mut first = work.settle(&caller, &alice, &reference);
    assert!(first.as_mut().now_or_never().is_none());
    assert_eq!(
        core.pending_operations().unwrap(),
        1,
        "the receipt planner is active"
    );
    assert_eq!(backend.state.lock().unwrap().sent.len(), sent);
    drop(first);
    backend.state.lock().unwrap().hang_read_namespace = None;

    assert_eq!(core.pending_operations().unwrap(), 0);
    assert!(stored(&core, &reference).await.unwrap().live);
    work.settle(&caller, &alice, &reference).await.unwrap();
    assert!(!stored(&core, &reference).await.unwrap().live);
}

#[tokio::test]
async fn an_uncertain_reply_for_live_work_excludes_fresh_attempts_for_that_handle() {
    use crate::persistence::test_backend::{attach, Backend};

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    backend.never_applies.store(true, Ordering::SeqCst);
    assert_eq!(
        work.settle(&caller, &alice, &reference).await,
        Err(R_UNSUPPORTED)
    );
    assert!(stored(&core, &reference).await.unwrap().live);
    let sent = backend.state.lock().unwrap().sent.len();
    for _ in 0..3 {
        assert_eq!(
            work.settle(&caller, &alice, &reference).await,
            Err(R_UNSUPPORTED)
        );
        assert_eq!(core.pending_operations().unwrap(), 1);
    }
    assert_eq!(backend.state.lock().unwrap().sent.len(), sent);
    // The original exact replay proves it never applied. A live row can now be settled.
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    assert!(stored(&core, &reference).await.unwrap().live);
    work.settle(&caller, &alice, &reference).await.unwrap();
    assert!(!stored(&core, &reference).await.unwrap().live);
}

#[tokio::test]
async fn a_replacement_finds_the_original_pending_settlement_without_retaining_imported_live_handles(
) {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let first = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    let next = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_001));
    first.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = first.open(&caller, &alice, "/jobs/1").await.unwrap();
    assert_eq!(
        next.find(&caller, &alice, &reference).await.unwrap().0,
        WORK_LIVE
    );

    backend.hang.store(true, Ordering::SeqCst);
    assert!(first
        .settle(&caller, &alice, &reference)
        .now_or_never()
        .is_none());
    drop(first);
    backend.hang.store(false, Ordering::SeqCst);
    let sent = backend.state.lock().unwrap().sent.len();
    for _ in 0..3 {
        assert_eq!(
            next.settle(&caller, &alice, &reference).await,
            Err(R_UNSUPPORTED)
        );
        assert_eq!(core.pending_operations().unwrap(), 1);
        assert_eq!(next.book.held(), 0);
    }
    assert_eq!(backend.state.lock().unwrap().sent.len(), sent);
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    assert_eq!(
        next.find(&caller, &alice, &reference).await.unwrap().0,
        WORK_SETTLED
    );
    next.settle(&caller, &alice, &reference).await.unwrap();
}

#[tokio::test]
async fn an_unrevisited_imported_settlement_leaves_no_live_book_entry_and_its_terminal_can_be_swept(
) {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let opener = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    let importer = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_001))
        .with_bounds(WorkBounds {
            retain_ms: 0,
            ..WorkBounds::DEFAULT
        });
    opener.set_recovery_ready(true);
    importer.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = opener.open(&caller, &alice, "/jobs/1").await.unwrap();

    backend.hang.store(true, Ordering::SeqCst);
    assert!(importer
        .settle(&caller, &alice, &reference)
        .now_or_never()
        .is_none());
    backend.hang.store(false, Ordering::SeqCst);
    assert_eq!(importer.book.held(), 0);
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    assert_eq!(importer.book.held(), 0);
    assert!(importer.recoverable(&caller).await.unwrap().is_empty());
    importer.open(&caller, &alice, "/jobs/2").await.unwrap();
    assert!(stored(&core, &reference).await.is_none());
}

#[tokio::test]
async fn first_open_in_a_new_generation_sweeps_preexisting_expired_terminal_rows() {
    let f = fixture().await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = f.work.open(&caller, &alice, "/jobs/1").await.unwrap();
    f.work.settle(&caller, &alice, &reference).await.unwrap();
    let next = StoreWork::new(f.store.clone(), f.binder.clone(), Arc::new(|| 1_000_001))
        .with_bounds(WorkBounds {
            retain_ms: 1,
            ..WorkBounds::DEFAULT
        });
    next.set_recovery_ready(true);
    next.open(&caller, &alice, "/jobs/2").await.unwrap();
    assert!(stored(&f.core, &reference).await.is_none());
}

#[tokio::test]
async fn a_definitive_no_effect_leaves_a_live_row_available_to_retry() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    backend.refuse_next.store(true, Ordering::SeqCst);
    assert_eq!(
        work.settle(&caller, &alice, &reference).await,
        Err(R_UNSUPPORTED)
    );
    assert_eq!(core.pending_operations().unwrap(), 0);
    assert!(stored(&core, &reference).await.unwrap().live);
    work.settle(&caller, &alice, &reference).await.unwrap();
    assert!(!stored(&core, &reference).await.unwrap().live);
}

#[tokio::test]
async fn saturated_quota_batches_observations_and_shrinks_for_a_narrower_store() {
    use crate::persistence::test_backend::{attach, Backend};

    let backend = Arc::new(Backend::default());
    // The fixture's Store policy admits at most two scan items in a window.
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 3,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let first = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    work.open(&caller, &alice, "/jobs/2").await.unwrap();
    work.open(&caller, &alice, "/jobs/3").await.unwrap();

    for (limit, expected, verdict) in [
        (None, vec![2, 1], R_RATE_LIMITED),
        (Some(1), vec![2, 1, 1, 1], R_RATE_LIMITED),
        (Some(0), vec![2, 1], R_UNSUPPORTED),
    ] {
        {
            let mut state = backend.state.lock().unwrap();
            state.max_read_keys = limit;
            state.read_widths = Some(Vec::new());
        }
        assert_eq!(work.open(&caller, &alice, "/jobs/4").await, Err(verdict));
        assert_eq!(
            backend.state.lock().unwrap().read_widths.take().unwrap(),
            expected
        );
        assert_eq!(work.book.held(), 3);
    }
    backend.state.lock().unwrap().max_read_keys = None;
    let peer = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_001));
    peer.settle(&caller, &alice, &first).await.unwrap();
    backend.state.lock().unwrap().read_widths = Some(Vec::new());
    let replacement = work.open(&caller, &alice, "/jobs/4").await.unwrap();
    let widths = backend.state.lock().unwrap().read_widths.take().unwrap();
    assert_eq!(widths, [2, 1]);
    assert!(stored(&core, &replacement).await.unwrap().live);
}

#[tokio::test]
async fn concurrent_saturated_opens_use_slots_released_in_different_read_batches() {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 3,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    for target in ["/jobs/1", "/jobs/2", "/jobs/3"] {
        work.open(&caller, &alice, target).await.unwrap();
    }
    // The fixture reads two references per batch. Pick one reference from each
    // according to the opening generation's actual iteration order.
    let charges = work.book.published_at_bound(caller.name, 3);
    let peer = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_001));
    for index in [0, 2] {
        peer.settle(&caller, &alice, &reference_text(&charges[index].0))
            .await
            .unwrap();
    }

    let (resume, pause) = tokio::sync::oneshot::channel();
    backend.state.lock().unwrap().pause_next_read = Some(pause);
    let mut first = work.open(&caller, &alice, "/jobs/4");
    assert!(first.as_mut().now_or_never().is_none());
    // Both callers have now seen the same original quota charges. The
    // uninterrupted caller takes one slot before the paused caller reserves.
    let second = work.open(&caller, &alice, "/jobs/5").await.unwrap();
    resume.send(()).unwrap();
    let first = first.await.unwrap();
    assert!(stored(&core, &first).await.unwrap().live);
    assert!(stored(&core, &second).await.unwrap().live);
    assert_eq!(
        work.open(&caller, &alice, "/jobs/6").await,
        Err(R_RATE_LIMITED)
    );
}

#[tokio::test]
async fn a_pending_open_keeps_quota_until_its_caller_is_dropped_and_the_store_keeps_its_write() {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    backend.hang.store(true, Ordering::SeqCst);
    let mut first = work.open(&caller, &alice, "/jobs/1");
    assert!(first.as_mut().now_or_never().is_none());
    assert_eq!(
        work.open(&caller, &alice, "/jobs/2").await,
        Err(R_RATE_LIMITED)
    );

    drop(first);
    assert_eq!(
        work.book.held(),
        0,
        "cancellation releases the local charge immediately"
    );
    assert_eq!(
        core.pending_operations().unwrap(),
        1,
        "the Store owns the submitted write"
    );
    backend.hang.store(false, Ordering::SeqCst);
    let delivered = work.open(&caller, &alice, "/jobs/2").await.unwrap();
    assert!(stored(&core, &delivered).await.unwrap().live);
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    let recovered = work.recoverable(&caller).await.unwrap();
    let mut targets: Vec<_> = recovered.iter().map(RecoveryWork::target).collect();
    targets.sort();
    assert_eq!(targets, ["/jobs/1", "/jobs/2"]);
}

#[tokio::test]
async fn dropping_an_open_during_expired_row_cleanup_leaves_the_delete_for_maintenance() {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 1,
            retain_ms: 0,
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let expired = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    work.settle(&caller, &alice, &expired).await.unwrap();

    backend.hang.store(true, Ordering::SeqCst);
    let mut cleanup = work.open(&caller, &alice, "/jobs/2");
    assert!(cleanup.as_mut().now_or_never().is_none());
    assert_eq!(core.work_domain().pending().unwrap(), 1);
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 0);
    drop(cleanup);
    assert_eq!(core.pending_operations().unwrap(), 1);
    assert!(!stored(&core, &expired).await.unwrap().live);
    backend.hang.store(false, Ordering::SeqCst);
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    assert!(stored(&core, &expired).await.is_none());
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    let replacement = work.open(&caller, &alice, "/jobs/3").await.unwrap();
    assert!(stored(&core, &replacement).await.unwrap().live);
}

#[tokio::test]
async fn maintenance_collects_retired_generations_within_its_budget_and_preserves_other_owners() {
    use crate::persistence::facade::DomainOwner;
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let other = DomainOwner::new(core.clone());
    backend.lose_reply.store(true, Ordering::SeqCst);
    let other_result = rows(&core)
        .in_domain(&other)
        .unwrap()
        .put(WORK_SCHEMA.as_str(), b"unrelated", Secret::new(vec![7]))
        .await
        .unwrap();
    assert!(matches!(other_result, Outcome::Pending(_)));
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let mut references = Vec::new();
    for _ in 0..2 {
        let generation = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
        generation.set_recovery_ready(true);
        let reference = generation.open(&caller, &alice, "/jobs/1").await.unwrap();
        backend.hang.store(true, Ordering::SeqCst);
        assert!(generation
            .settle(&caller, &alice, &reference)
            .now_or_never()
            .is_none());
        backend.hang.store(false, Ordering::SeqCst);
        references.push(reference);
    }
    assert_eq!(core.pending_operations().unwrap(), 3);
    assert_eq!(core.settle_in_doubt(0).await.unwrap(), 0);
    for _ in 0..3 {
        let before = backend.state.lock().unwrap().sent.len();
        assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
        assert_eq!(backend.state.lock().unwrap().sent.len(), before + 1);
    }
    assert_eq!(core.pending_operations().unwrap(), 1);
    assert_eq!(other.pending().unwrap(), 1);
    assert_eq!(core.slot_states().unwrap().resolved_uncollected, 1);
    for reference in references {
        assert!(!stored(&core, &reference).await.unwrap().live);
    }
    assert_eq!(other.settle(1).await.unwrap(), 0);
    assert_eq!(core.pending_operations().unwrap(), 0);
}

#[tokio::test]
async fn an_open_reclaims_capacity_after_a_lost_settlement_reply_without_a_find_or_duplicate() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(
        work.settle(&caller, &alice, &reference).await,
        Err(R_UNSUPPORTED)
    );
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    work.open(&caller, &alice, "/jobs/2").await.unwrap();
    assert_eq!(
        work.find(&caller, &alice, &reference).await.unwrap().0,
        WORK_SETTLED
    );
}

#[tokio::test]
async fn find_discards_a_missing_abandoned_handle_and_its_capacity_charge() {
    use crate::persistence::test_backend::{attach, Backend};

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(
        work.settle(&caller, &alice, &reference).await,
        Err(R_UNSUPPORTED)
    );
    let key = parse_reference(reference.as_bytes()).unwrap();
    assert_eq!(
        rows(&core)
            .delete(WORK_SCHEMA.as_str(), &key)
            .await
            .unwrap(),
        Outcome::Applied
    );
    assert_eq!(
        work.find(&caller, &alice, &reference).await,
        Err(R_NOT_FOUND)
    );
    assert!(work.book.by_reference(caller.name, &key).is_none());
    work.open(&caller, &alice, "/jobs/2").await.unwrap();
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    assert!(stored(&core, &reference).await.is_none());
}

#[tokio::test]
async fn a_stale_committed_book_cannot_confirm_a_swept_reference() {
    let f = fixture().await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = f.work.open(&caller, &alice, "/jobs/1").await.unwrap();
    f.work.settle(&caller, &alice, &reference).await.unwrap();
    let key = parse_reference(reference.as_bytes()).unwrap();
    assert_eq!(
        rows(&f.core)
            .delete(WORK_SCHEMA.as_str(), &key)
            .await
            .unwrap(),
        Outcome::Applied
    );
    assert_eq!(
        f.work.settle(&caller, &alice, &reference).await,
        Err(R_NOT_FOUND)
    );
}

#[tokio::test]
async fn a_peer_settlement_preserves_its_original_retention_deadline() {
    use std::sync::atomic::AtomicU64;

    let f = fixture().await;
    let now = Arc::new(AtomicU64::new(1_000_001));
    let clock = Arc::clone(&now);
    let peer = StoreWork::new(
        f.store.clone(),
        f.binder.clone(),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
    .with_bounds(WorkBounds {
        max_live: 1,
        retain_ms: 10,
    });
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = f.work.open(&caller, &alice, "/jobs/1").await.unwrap();
    assert_eq!(
        peer.find(&caller, &alice, &reference).await.unwrap().0,
        WORK_LIVE
    );
    f.work.settle(&caller, &alice, &reference).await.unwrap();

    peer.settle(&caller, &alice, &reference).await.unwrap();
    assert_eq!(
        stored(&f.core, &reference).await.unwrap().settled_ms,
        1_000_000
    );
    now.store(1_000_010, Ordering::SeqCst);
    assert_eq!(
        peer.settle(&caller, &alice, &reference).await,
        Err(R_NOT_FOUND)
    );
}

#[tokio::test]
async fn a_cached_live_reference_cannot_recreate_a_row_swept_by_a_peer() {
    let f = fixture().await;
    let work = Arc::into_inner(f.work)
        .expect("the fixture holds the only handle")
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    let peer = StoreWork::new(f.store.clone(), f.binder.clone(), Arc::new(|| 1_000_001))
        .with_bounds(WorkBounds {
            max_live: 1,
            retain_ms: 0,
        });
    peer.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();
    assert_eq!(
        work.open(&caller, &alice, "/jobs/3").await,
        Err(R_RATE_LIMITED),
        "the durable live handle occupies the opening generation's only slot"
    );
    peer.settle(&caller, &alice, &reference).await.unwrap();
    peer.open(&caller, &alice, "/jobs/2").await.unwrap();
    assert!(stored(&f.core, &reference).await.is_none());

    assert_eq!(
        work.settle(&caller, &alice, &reference).await,
        Err(R_NOT_FOUND)
    );
    assert!(stored(&f.core, &reference).await.is_none());
    assert_eq!(
        work.settle(&caller, &alice, &reference).await,
        Err(R_NOT_FOUND)
    );
    let replacement = work.open(&caller, &alice, "/jobs/3").await.unwrap();
    assert!(stored(&f.core, &replacement).await.unwrap().live);
}

#[tokio::test]
async fn a_delayed_settlement_cannot_replace_a_peer_commit_after_its_live_read() {
    use crate::persistence::test_backend::{attach, Backend};
    use futures::FutureExt;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_001));
    let peer = StoreWork::new(
        Arc::new(attach(backend.clone()).await),
        Arc::new(binding_of),
        Arc::new(|| 1_000_002),
    );
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = work.open(&caller, &alice, "/jobs/1").await.unwrap();

    backend.hang.store(true, Ordering::SeqCst);
    assert!(work
        .settle(&caller, &alice, &reference)
        .now_or_never()
        .is_none());
    backend.hang.store(false, Ordering::SeqCst);
    peer.settle(&caller, &alice, &reference).await.unwrap();
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(core.pending_operations().unwrap(), 0);
    work.settle(&caller, &alice, &reference).await.unwrap();
    assert_eq!(
        stored(&core, &reference).await.unwrap().settled_ms,
        1_000_002
    );
}

#[tokio::test]
async fn settlement_compares_the_original_bytes_of_a_readable_recovery_binding() {
    let f = fixture().await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = f.work.open(&caller, &alice, "/jobs/1").await.unwrap();
    let key = parse_reference(reference.as_bytes()).unwrap();
    let rows = rows(&f.core);
    let schema = WORK_SCHEMA.as_str();
    let original = rows.get(schema, &key).await.unwrap().unwrap();
    let mut bytes = original.expose(&crate::seal::lend()).clone();
    bytes.push(b' '); // Legal trailing JSON whitespace in the v2 recovery binding.
    assert_eq!(
        rows.put(schema, &key, Secret::new(bytes)).await.unwrap(),
        Outcome::Applied
    );

    f.work.settle(&caller, &alice, &reference).await.unwrap();
    assert!(!stored(&f.core, &reference).await.unwrap().live);
}

#[tokio::test]
async fn a_new_process_finds_what_the_old_one_opened() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    let reference = f.work.open(&who.caller(), &alice, "/jobs/9").await.unwrap();
    let restarted = StoreWork::new(f.store.clone(), f.binder.clone(), Arc::new(|| 1_000_001));
    let (state, target) = restarted
        .find(&who.caller(), &alice, &reference)
        .await
        .unwrap();
    assert_eq!((state, &*target), (WORK_LIVE, "/jobs/9"));
}

#[tokio::test]
async fn an_unknown_or_malformed_reference_is_not_found() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    for reference in ["not hex", "00000000000000000000000000000000"] {
        assert_eq!(
            f.work
                .find(&who.caller(), &alice, reference)
                .await
                .unwrap_err(),
            R_NOT_FOUND
        );
        assert_eq!(
            f.work
                .settle(&who.caller(), &alice, reference)
                .await
                .unwrap_err(),
            R_NOT_FOUND
        );
    }
}

#[tokio::test]
async fn core_that_cannot_recover_answers_unsupported_and_writes_nothing() {
    let who = who();
    let alice = subject_identity("alice");
    // The recovery scheduler is not ready.
    let f = fixture().await;
    f.work.set_recovery_ready(false);
    assert_eq!(
        f.work
            .open(&who.caller(), &alice, "/jobs/1")
            .await
            .unwrap_err(),
        R_UNSUPPORTED
    );
    // A generation configured without governance cannot recover a principal.
    let bare = StoreWork::new(
        f.store.clone(),
        governed_binder(None, Default::default()),
        Arc::new(|| 1),
    );
    bare.set_recovery_ready(true);
    assert_eq!(
        bare.open(&who.caller(), &alice, "/jobs/1")
            .await
            .unwrap_err(),
        R_UNSUPPORTED
    );
    // Governance has no live standing for the principal.
    let refused: Arc<Binder> = Arc::new(no_standing);
    let denied = StoreWork::new(f.store.clone(), refused, Arc::new(|| 1));
    denied.set_recovery_ready(true);
    assert_eq!(
        denied
            .open(&who.caller(), &alice, "/jobs/1")
            .await
            .unwrap_err(),
        R_UNSUPPORTED
    );
    let page = rows(&f.core)
        .page(WORK_SCHEMA.as_str(), &[], None)
        .await
        .unwrap();
    assert!(page.rows.is_empty(), "no refused open left a row");
}

#[tokio::test]
async fn a_target_that_is_not_a_local_get_path_is_invalid() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    for target in ["https://example.test/job", "//example.test/job", "jobs/1"] {
        assert_eq!(
            f.work
                .open(&who.caller(), &alice, target)
                .await
                .unwrap_err(),
            R_INVALID
        );
    }
}

#[tokio::test]
async fn the_instances_live_work_is_bounded() {
    let f = fixture().await;
    let work = Arc::into_inner(f.work)
        .expect("the fixture holds the only handle")
        .with_bounds(WorkBounds {
            max_live: 1,
            retain_ms: 300_000,
        });
    let who = who();
    let alice = subject_identity("alice");
    let first = work.open(&who.caller(), &alice, "/jobs/1").await.unwrap();
    assert_eq!(
        work.open(&who.caller(), &alice, "/jobs/2")
            .await
            .unwrap_err(),
        R_RATE_LIMITED
    );
    work.settle(&who.caller(), &alice, &first).await.unwrap();
    work.open(&who.caller(), &alice, "/jobs/2").await.unwrap();
}

#[tokio::test]
async fn work_without_a_verified_subject_is_denied() {
    let f = fixture().await;
    let who = who();
    assert_eq!(
        f.work
            .open(&who.caller(), &[], "/jobs/1")
            .await
            .unwrap_err(),
        R_DENIED
    );
}

/// IF §12.24 step 3 (`DurableWork::recoverable`): a live, recovery-bound row is handed to one recovery session at a
/// time. While its `RecoveryWork` is held a rescan does not hand it out again; once dropped, the next scan does.
#[tokio::test]
async fn recoverable_hands_a_live_row_to_one_recovery_session_at_a_time() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    let reference = f
        .work
        .open(&who.caller(), &alice, "/jobs/3?cursor=1")
        .await
        .unwrap();
    let held = f.work.recoverable(&who.caller()).await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].reference(), &*reference);
    assert_eq!(held[0].target(), "/jobs/3?cursor=1");
    assert!(
        f.work.recoverable(&who.caller()).await.unwrap().is_empty(),
        "a row a recovery session holds is not handed out twice"
    );
    drop(held);
    let again = f.work.recoverable(&who.caller()).await.unwrap();
    assert_eq!(again.len(), 1, "the released row is recoverable again");
}

/// A settled row has no recovery binding and is never recovered; another instance's rows are not visible.
#[tokio::test]
async fn settled_and_foreign_rows_are_not_recoverable() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    let reference = f.work.open(&who.caller(), &alice, "/jobs/4").await.unwrap();
    let other = Namespace {
        plugin: "plane-models".into(),
        name: "models-2".into(),
        instance: 2,
        slot: 0,
    };
    assert!(f
        .work
        .recoverable(&other.caller())
        .await
        .unwrap()
        .is_empty());
    f.work
        .settle(&who.caller(), &alice, &reference)
        .await
        .unwrap();
    assert!(f.work.recoverable(&who.caller()).await.unwrap().is_empty());
}

/// An empty opened store has nothing to recover rather than an error.
#[tokio::test]
async fn empty_store_means_nothing_to_recover() {
    let work = StoreWork::new(
        crate::real_store::core().await,
        governed_binder(None, Default::default()),
        Arc::new(|| 1_000_000),
    );
    assert!(work.recoverable(&who().caller()).await.unwrap().is_empty());
}

/// IF §12.24, the live WORK_FIND answer: another principal's reference and a reference that names no row answer
/// byte-identically (status, state, reference, target), so FIND is no oracle for which references exist.
#[tokio::test]
async fn work_find_answers_another_principals_reference_and_an_unknown_one_byte_identically() {
    let f = fixture().await;
    let work = StoreWork::new(f.store.clone(), f.binder.clone(), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let work: Arc<dyn DurableWork> = Arc::new(work);
    let who = who();
    let reference = work
        .open(&who.caller(), &subject_identity("alice"), "/jobs/1")
        .await
        .unwrap();
    let decider =
        crate::plane_driver::port_intents::DurableDecider::new(work, Box::new(|_: &str| true));
    let bob = subject_identity("bob");
    let unknown = crate::host_work::reference_text(&[0xA5; 16]);
    let foreign = find_as(&decider, &who, &bob, &reference).await;
    let missing = find_as(&decider, &who, &bob, &unknown).await;
    assert_ne!(foreign.0, 0, "another principal's reference is refused");
    assert_eq!(
        foreign, missing,
        "another principal's reference answers exactly as one that names no row"
    );
    assert_eq!(
        foreign,
        find_as(&decider, &who, &bob, "not-a-reference").await
    );
}

/// One WORK_FIND of `reference` as `identity`, through the production decider: the whole answer.
async fn find_as(
    decider: &crate::plane_driver::port_intents::DurableDecider,
    who: &Namespace,
    identity: &[u8],
    reference: &str,
) -> (u32, u32, String, String) {
    work_as(
        decider,
        who,
        busbar_plugin_sdk::plane::WORK_FIND,
        identity,
        reference,
    )
    .await
}

/// One WORK `op` of `reference` as `identity`, through the production decider: the whole answer.
async fn work_as(
    decider: &crate::plane_driver::port_intents::DurableDecider,
    who: &Namespace,
    op: u32,
    identity: &[u8],
    reference: &str,
) -> (u32, u32, String, String) {
    use crate::plane_driver::port_intents::{WorkDecider, WorkIntent};
    let intent = WorkIntent {
        op,
        target: None,
        reference: Some(reference),
        identity,
    };
    let out = decider.decide(who, &intent).await;
    (
        out.status,
        out.state,
        out.reference.into_owned(),
        out.target.into_owned(),
    )
}

/// IF §12.24, the live WORK_SETTLE answer: another principal's reference and a reference that names no row answer
/// byte-identically (status, state, reference, target), so SETTLE is no oracle for which references exist, and the
/// other principal's row stays live.
#[tokio::test]
async fn work_settle_answers_another_principals_reference_and_an_unknown_one_byte_identically() {
    let f = fixture().await;
    let work = StoreWork::new(f.store.clone(), f.binder.clone(), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let work: Arc<dyn DurableWork> = Arc::new(work);
    let who = who();
    let reference = work
        .open(&who.caller(), &subject_identity("alice"), "/jobs/1")
        .await
        .unwrap();
    let decider =
        crate::plane_driver::port_intents::DurableDecider::new(work, Box::new(|_: &str| true));
    let bob = subject_identity("bob");
    let settle = busbar_plugin_sdk::plane::WORK_SETTLE;
    let unknown = crate::host_work::reference_text(&[0xA5; 16]);
    let foreign = work_as(&decider, &who, settle, &bob, &reference).await;
    let missing = work_as(&decider, &who, settle, &bob, &unknown).await;
    assert_ne!(foreign.0, 0, "another principal's reference is refused");
    assert_eq!(
        foreign, missing,
        "another principal's reference answers exactly as one that names no row"
    );
    assert_eq!(
        foreign,
        work_as(&decider, &who, settle, &bob, "not-a-reference").await
    );
    assert!(stored(&f.core, &reference).await.unwrap().live);
}

// --- RUN-ONCE (IX-C): a run's work rides the tick; the create waits before its paid dispatch ---

fn soon() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_millis(20)
}

fn later() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(5)
}

async fn run_read(core: &Arc<CoreStore>, reference: &str) -> Option<(Work, Option<u32>)> {
    let key = crate::host_work::parse_reference(reference.as_bytes())?;
    let row = rows(core).get(WORK_SCHEMA.as_str(), &key).await.unwrap()?;
    Work::read_run(&Arc::from("models"), key, row.expose(&crate::seal::lend()))
}

fn bound(_: &str, _: &Reference) -> bool {
    true
}

fn unbound(_: &str, _: &Reference) -> bool {
    false
}

/// RUN-ONCE B and C: the request takes the live charge and makes no store call; the tick writes
/// the row; only then does the create's wait answer the reference (the paid dispatch follows it).
#[tokio::test]
async fn a_run_open_makes_no_store_call_and_answers_after_the_tick_writes_its_row() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");

    let commits = backend.state.lock().unwrap().sent.len();
    backend.state.lock().unwrap().read_widths = Some(Vec::new());
    backend.fail_next_scan.store(true, Ordering::SeqCst);
    let opening = work
        .open_run(&caller, &alice, "/runs/1", 3_600)
        .expect("a run opens on the request");
    assert_eq!(
        backend.state.lock().unwrap().sent.len(),
        commits,
        "no write"
    );
    assert_eq!(
        backend.state.lock().unwrap().read_widths.take().unwrap(),
        Vec::<usize>::new(),
        "no read"
    );
    assert!(
        backend.fail_next_scan.swap(false, Ordering::SeqCst),
        "no scan on the request"
    );
    assert_eq!(
        work.book.held(),
        1,
        "the live charge is taken on the request"
    );
    let reference = reference_text(&opening.run());
    assert!(
        run_read(&core, &reference).await.is_none(),
        "not yet written"
    );

    let flush = work.flush_runs(&bound).await;
    assert_eq!(
        flush,
        RunFlush {
            written: 1,
            ..RunFlush::default()
        }
    );
    assert_eq!(&*opening.committed(later()).await.unwrap(), &*reference);
    let (row, lifetime) = run_read(&core, &reference).await.expect("durable");
    assert!(row.live);
    assert_eq!(lifetime, Some(3_600));
    assert_eq!(row.recovery, Some(binding_of("alice", 0).unwrap()));
    assert_eq!(
        busbar_contract::host_records::poll_target(&row.record),
        Ok(Some("/runs/1"))
    );
    assert_eq!(work.book.held(), 1, "the published run keeps its charge");
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush::default(),
        "written once"
    );
}

/// RUN-ONCE C: a work row is never written before its run's binding commits; a create still
/// waiting at its deadline answers 503 with nothing written, its charge released, its row dropped.
#[tokio::test]
async fn a_run_row_waits_for_its_binding_and_a_create_past_its_deadline_is_refused() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    let opening = f
        .work
        .open_run(&who.caller(), &alice, "/runs/1", 60)
        .unwrap();
    let reference = reference_text(&opening.run());
    assert_eq!(
        f.work.flush_runs(&unbound).await,
        RunFlush {
            unbound: 1,
            ..RunFlush::default()
        }
    );
    assert!(run_read(&f.core, &reference).await.is_none());
    assert_eq!(
        opening.committed(soon()).await,
        Err(RunNotRecorded::STALLED)
    );
    assert_eq!(f.work.book.held(), 0, "a refused create holds no live slot");
    assert_eq!(
        f.work.flush_runs(&bound).await,
        RunFlush {
            abandoned: 1,
            ..RunFlush::default()
        }
    );
    assert!(
        run_read(&f.core, &reference).await.is_none(),
        "no row for a create that was refused"
    );
}

/// RUN-ONCE C: with the store down past the request's deadline the create answers 503 and nothing
/// is dispatched; the tick keeps the row only while its create still waits.
#[tokio::test]
async fn a_store_down_at_create_is_refused_at_the_deadline() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let alice = subject_identity("alice");
    let opening = work.open_run(&who.caller(), &alice, "/runs/1", 60).unwrap();
    let reference = reference_text(&opening.run());
    backend.refuse_next.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            failed: 1,
            ..RunFlush::default()
        }
    );
    assert_eq!(
        opening.committed(soon()).await,
        Err(RunNotRecorded::STALLED)
    );
    assert_eq!(work.book.held(), 0);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            abandoned: 1,
            ..RunFlush::default()
        }
    );
    assert!(run_read(&core, &reference).await.is_none());
}

/// RUN-ONCE D: the plane states the lifetime; 0 or above 30 days is refused before any charge.
#[tokio::test]
async fn a_run_lifetime_of_zero_or_above_thirty_days_is_refused() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    for lifetime in [0, crate::host_work::MAX_RUN_LIFETIME_S + 1] {
        assert_eq!(
            f.work
                .open_run(&who.caller(), &alice, "/runs/1", lifetime)
                .err(),
            Some(R_INVALID)
        );
    }
    assert_eq!(f.work.book.held(), 0);
    let opening = f
        .work
        .open_run(
            &who.caller(),
            &alice,
            "/runs/1",
            crate::host_work::MAX_RUN_LIFETIME_S,
        )
        .unwrap();
    f.work.flush_runs(&bound).await;
    opening.committed(later()).await.unwrap();
}

/// A run's open keeps today's refusals: no subject, a bad target, no recovery, the live bound.
#[tokio::test]
async fn a_run_open_keeps_the_open_refusals_without_a_store_call() {
    let f = fixture().await;
    let who = who();
    let alice = subject_identity("alice");
    assert_eq!(
        f.work.open_run(&who.caller(), &[], "/runs/1", 60).err(),
        Some(R_DENIED)
    );
    assert_eq!(
        f.work
            .open_run(&who.caller(), &alice, "https://elsewhere/runs/1", 60)
            .err(),
        Some(R_INVALID)
    );
    let work = Arc::into_inner(f.work)
        .expect("the fixture holds the only handle")
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    let first = work.open_run(&who.caller(), &alice, "/runs/1", 60).unwrap();
    assert_eq!(
        work.open_run(&who.caller(), &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED)
    );
    drop(first);
    work.open_run(&who.caller(), &alice, "/runs/2", 60).unwrap();
    work.set_recovery_ready(false);
    assert_eq!(
        work.open_run(&who.caller(), &alice, "/runs/3", 60).err(),
        Some(R_UNSUPPORTED)
    );
}

/// RUN-ONCE D: at its ceiling a run is no longer polled, is handed out ONCE for its expired
/// receipt, keeps its slot until that receipt settles it, and then frees the slot.
#[tokio::test]
async fn a_run_at_its_ceiling_is_closed_once_and_its_settle_frees_the_slot() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = Arc::clone(&now);
    let core = crate::real_store::core().await;
    let work = StoreWork::new(
        core.clone(),
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
    .with_bounds(WorkBounds {
        max_live: 1,
        ..WorkBounds::DEFAULT
    });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let run = opening.run();
    work.flush_runs(&bound).await;
    let reference = opening.committed(later()).await.unwrap();

    let polled = work.recoverable(&caller).await.unwrap();
    assert_eq!(polled.len(), 1, "a live run before its ceiling is polled");
    drop(polled);
    assert!(work.expired_runs().is_empty());

    // At its ceiling and the close margin (IX-C REVIEW 15:30 CHANGE 6 moves the close time; the
    // clock of this set-up follows it).
    now.store(
        1_000_000 + 60_000 + crate::host_work::RUN_CLOSE_MARGIN_MS,
        Ordering::SeqCst,
    );
    assert!(
        work.recoverable(&caller).await.unwrap().is_empty(),
        "a run at its ceiling is never polled again"
    );
    let instance: Arc<str> = Arc::from("models");
    let expired = work.expired_runs();
    assert_eq!(expired, [ExpiredRun::unleased(Arc::clone(&instance), run)]);
    // Its close is taken, as the money writer takes it (IX-C REVIEW 15:30 CHANGE 7).
    let _taken: Vec<_> = expired.into_iter().map(ExpiredRun::hand_over).collect();
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    assert!(work.expired_runs().is_empty(), "closed once");
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "the slot is held until the receipt settles the run"
    );

    work.settle_run(&instance, run).await.unwrap();
    assert!(!stored(&core, &reference).await.unwrap().live);
    work.settle_run(&instance, run).await.unwrap();
    work.open_run(&caller, &alice, "/runs/2", 60)
        .expect("the settled run freed its slot");
}

/// RUN-ONCE D: a receipt that did not commit re-arms the expiry for the next scan.
#[tokio::test]
async fn an_expired_run_whose_receipt_failed_is_found_again() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = Arc::clone(&now);
    let core = crate::real_store::core().await;
    let work = StoreWork::new(
        core.clone(),
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    );
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 1).unwrap();
    let run = opening.run();
    work.flush_runs(&bound).await;
    opening.committed(later()).await.unwrap();
    now.store(
        1_000_000 + 1_000 + crate::host_work::RUN_CLOSE_MARGIN_MS,
        Ordering::SeqCst,
    );
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    let instance: Arc<str> = Arc::from("models");
    let taken: Vec<_> = work
        .expired_runs()
        .into_iter()
        .map(ExpiredRun::hand_over)
        .collect();
    assert_eq!(taken.len(), 1);
    work.expiry_failed(&instance, run);
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    assert_eq!(
        work.expired_runs(),
        [ExpiredRun::unleased(instance, run)],
        "found again after its receipt failed"
    );
}

/// RUN-ONCE E: the plane's WORK_SETTLE of a run writes nothing (core settles on the receipt);
/// core's settle is durable and idempotent; a run whose row was never written settles as Ok.
#[tokio::test]
async fn the_planes_settle_of_a_run_writes_nothing_and_core_settles_on_the_receipt() {
    let f = fixture().await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = f.work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let run = opening.run();
    f.work.flush_runs(&bound).await;
    let reference = opening.committed(later()).await.unwrap();
    f.work.settle(&caller, &alice, &reference).await.unwrap();
    assert!(
        stored(&f.core, &reference).await.unwrap().live,
        "the plane's settle of a run writes nothing"
    );
    let instance: Arc<str> = Arc::from("models");
    f.work.settle_run(&instance, run).await.unwrap();
    let settled = stored(&f.core, &reference).await.unwrap();
    assert!(!settled.live);
    assert_eq!(settled.recovery, None);
    f.work.settle_run(&instance, run).await.unwrap();
    f.work.settle_run(&instance, [3; 16]).await.unwrap();
    let (state, _) = f.work.find(&caller, &alice, &reference).await.unwrap();
    assert_eq!(state, WORK_SETTLED);
}

/// The existing WORK_OPEN is untouched (DARK): it still writes its row before it answers.
#[tokio::test]
async fn the_ordinary_open_still_writes_before_it_answers() {
    let f = fixture().await;
    let who = who();
    let reference = f
        .work
        .open(&who.caller(), &subject_identity("alice"), "/jobs/1")
        .await
        .unwrap();
    let (row, lifetime) = run_read(&f.core, &reference).await.unwrap();
    assert!(row.live);
    assert_eq!(lifetime, None);
}

/// RUN-ONCE C (review point 4): a create whose run is not recorded by its deadline is refused
/// with the durability stall code and a Retry-After, as a stalled store refuses a metered
/// request; never "unsupported".
#[test]
fn a_run_not_recorded_in_time_is_the_durability_refusal() {
    assert_eq!(
        RunNotRecorded::STALLED.code,
        busbar_contract::caps::ReasonCode::DurabilityUnavailable
    );
    assert_eq!(
        RunNotRecorded::STALLED.retry_after_s,
        DURABILITY_RETRY_AFTER_S
    );
    const { assert!(DURABILITY_RETRY_AFTER_S > 0) };
}

/// RUN-ONCE C (review point 3): the tick asks the money writer's COMMITTED-set answer (IX-D's
/// `RunBook::bound(instance, reference)`) and writes no work row while it says no: a binding only
/// appended, or one whose commit ack was lost (answered false until the writer decides it), keeps
/// the row unwritten and the create waiting. Once committed, the row is written, and only then
/// may the create dispatch: it waited on both commits.
#[tokio::test]
async fn a_run_row_is_never_written_while_its_binding_is_uncommitted_even_after_a_lost_ack() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let alice = subject_identity("alice");
    let opening = work.open_run(&who.caller(), &alice, "/runs/1", 60).unwrap();
    let run = opening.run();
    let reference = reference_text(&run);
    let committed = AtomicBool::new(false);
    let asked = std::sync::Mutex::new(Vec::new());
    let book = |instance: &str, reference: &Reference| {
        asked
            .lock()
            .unwrap()
            .push((instance.to_owned(), *reference));
        committed.load(Ordering::SeqCst)
    };
    let sent = backend.state.lock().unwrap().sent.len();
    for _ in 0..3 {
        assert_eq!(
            work.flush_runs(&book).await,
            RunFlush {
                unbound: 1,
                ..RunFlush::default()
            }
        );
    }
    assert_eq!(
        backend.state.lock().unwrap().sent.len(),
        sent,
        "no commit while the binding is uncommitted"
    );
    assert!(run_read(&core, &reference).await.is_none());
    assert_eq!(
        *asked.lock().unwrap(),
        vec![("models".to_owned(), run); 3],
        "asked by instance and run id, every tick"
    );
    committed.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&book).await,
        RunFlush {
            written: 1,
            ..RunFlush::default()
        }
    );
    assert_eq!(&*opening.committed(later()).await.unwrap(), &*reference);
    assert!(run_read(&core, &reference).await.unwrap().0.live);
}

/// RUN-ONCE C (review point 5): a create that stops waiting while its run's put is undecided
/// keeps the live slot (a row may exist). The tick decides the put; the row, never dispatched,
/// holds its slot like any run, to its ceiling.
#[tokio::test]
async fn a_create_that_stops_waiting_while_its_put_is_undecided_keeps_its_slot() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let reference = reference_text(&opening.run());
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            failed: 1,
            ..RunFlush::default()
        }
    );
    assert_eq!(
        opening.committed(soon()).await,
        Err(RunNotRecorded::STALLED)
    );
    assert_eq!(
        work.book.held(),
        1,
        "the put may have applied: the slot is kept"
    );
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED)
    );
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            orphaned: 1,
            ..RunFlush::default()
        }
    );
    assert!(
        run_read(&core, &reference).await.unwrap().0.live,
        "the row exists and was never dispatched"
    );
    assert_eq!(
        work.book.held(),
        1,
        "the orphan holds its slot to its ceiling"
    );
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED)
    );
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush::default(),
        "decided once"
    );
}

/// RUN-ONCE B (review point 6): the tick's refresh feeds the live count with the runs other nodes
/// hold, so one instance's live runs are bounded fleet-wide (overshoot at most the opens other
/// nodes admit within one tick interval); a refresh that cannot read keeps the last count.
#[tokio::test]
async fn a_peers_live_runs_seen_by_the_tick_count_against_the_live_bound() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let node = || {
        let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
            .with_bounds(WorkBounds {
                max_live: 2,
                ..WorkBounds::DEFAULT
            });
        work.set_recovery_ready(true);
        work
    };
    let here = node();
    let peer = node();
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let theirs = peer.open_run(&caller, &alice, "/runs/p", 60).unwrap();
    let their_run = theirs.run();
    peer.flush_runs(&bound).await;
    theirs.committed(later()).await.unwrap();

    let mine = here
        .open_run(&caller, &alice, "/runs/1", 60)
        .expect("the peer's run is not seen yet");
    assert_eq!(
        here.flush_runs(&bound).await,
        RunFlush {
            written: 1,
            ..RunFlush::default()
        }
    );
    mine.committed(later()).await.unwrap();
    assert_eq!(
        here.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "one live run here plus one on the peer"
    );

    let instance: Arc<str> = Arc::from("models");
    peer.settle_run(&instance, their_run).await.unwrap();
    backend.fail_next_scan.store(true, Ordering::SeqCst);
    assert_eq!(
        here.flush_runs(&bound).await,
        RunFlush {
            quota_unread: 1,
            ..RunFlush::default()
        }
    );
    assert_eq!(
        here.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "a refresh that could not read admits no more"
    );
    assert_eq!(here.flush_runs(&bound).await, RunFlush::default());
    here.open_run(&caller, &alice, "/runs/2", 60)
        .expect("the peer's settled run is seen released");
}

/// RUN-ONCE D (review point 9): StoreWork hands an expired run out ONCE. A page read before its
/// receipt settled it (stale live bytes) never hands it out again after the settle.
#[tokio::test]
async fn an_expired_run_is_handed_out_once_even_from_a_page_read_before_its_settle() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = Arc::clone(&now);
    let core = crate::real_store::core().await;
    let work = StoreWork::new(
        core.clone(),
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    );
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 1).unwrap();
    let run = opening.run();
    work.flush_runs(&bound).await;
    opening.committed(later()).await.unwrap();
    let stale = rows(&core)
        .get(WORK_SCHEMA.as_str(), &run)
        .await
        .unwrap()
        .expect("written");
    let closes_at = 1_000_000 + 1_000 + crate::host_work::RUN_CLOSE_MARGIN_MS;
    now.store(closes_at, Ordering::SeqCst);
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    let instance: Arc<str> = Arc::from("models");
    let expired = work.expired_runs();
    assert_eq!(expired, [ExpiredRun::unleased(Arc::clone(&instance), run)]);
    let _taken: Vec<_> = expired.into_iter().map(ExpiredRun::hand_over).collect();
    work.settle_run(&instance, run).await.unwrap();
    let mut page = VecDeque::from([(run.to_vec(), stale)]);
    work.close_expired(&instance, &mut page, closes_at);
    assert!(page.is_empty(), "a run at its ceiling is never polled");
    assert!(work.expired_runs().is_empty(), "handed out once");
}

/// RUN-ONCE (design rule 9, review point 11): another caller's GET of a run misses by scope
/// (404) before anything of the run is read out (no poll target, so no usage is read); its
/// settle misses the same way and the run stays live.
#[tokio::test]
async fn another_callers_get_of_a_run_is_not_found_and_reads_nothing() {
    let f = fixture().await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let bob = subject_identity("bob");
    let opening = f.work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    f.work.flush_runs(&bound).await;
    let reference = opening.committed(later()).await.unwrap();
    assert_eq!(
        f.work.find(&caller, &bob, &reference).await,
        Err(R_NOT_FOUND)
    );
    assert_eq!(
        f.work.settle(&caller, &bob, &reference).await,
        Err(R_NOT_FOUND)
    );
    assert!(stored(&f.core, &reference).await.unwrap().live);
    assert_eq!(
        f.work.find(&caller, &alice, &reference).await,
        Ok((WORK_LIVE, "/runs/1".into()))
    );
}

// ---- IX-J (the run-once join): the create path through the money tick ----

/// The join's money side for one node: its run book and MW's writer over `core`.
async fn join_node(
    core: &Arc<CoreStore>,
    node: u64,
) -> (
    crate::governance::batch::run_tail::RunBook,
    crate::governance::batch::final_flush::commit::MoneyWriter,
) {
    use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter};
    let latch = MoneyLatch::new(1_000_000, tokio::time::Instant::now());
    let money = MoneyWriter::open(Arc::clone(core), node, latch)
        .await
        .expect("a fresh node opens");
    (crate::governance::batch::run_tail::RunBook::new(), money)
}

fn join_binding() -> crate::governance::batch::run_tail::RunBinding {
    crate::governance::batch::run_tail::RunBinding::new(
        vec!["group:widgets@day".into()],
        "models/runs",
        "key-widget-1",
    )
    .unwrap()
}

/// RunNotRecorded::STALLED is the UNIT'S 503 with Retry-After (review point 4): core's own
/// refusal head, the stall code's status, `retry-after: 1`.
#[test]
fn a_run_not_recorded_in_time_answers_the_unit_503_with_retry_after() {
    use crate::plane_driver::port_session::ToClient;
    let answer = RunNotRecorded::STALLED.answer();
    let Some(ToClient::Head { status, fields }) = answer.first() else {
        panic!("the answer opens with its head: {answer:?}");
    };
    assert_eq!(*status, 503);
    assert!(
        fields
            .iter()
            .any(|(name, value)| name.as_slice() == b"retry-after" && value.as_slice() == b"1"),
        "Retry-After: {fields:?}"
    );
    assert!(matches!(answer.last(), Some(ToClient::End)));
}

/// THE CREATE PATH, joined: the run opens on the request; the money tick commits its binding in
/// the node's candidate; after the commit the tick writes the work row
/// (`run_riders::after_commit`, `flush_runs(book.bound)`); only then does the paid FORWARD go.
#[tokio::test]
async fn a_create_forwards_only_after_the_money_tick_commits_its_binding_and_writes_its_row() {
    use crate::governance::batch::run_riders;
    use crate::governance::batch::run_tail::RunId;
    let f = fixture().await;
    let (mut book, mut money) = join_node(&f.core, 21).await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = f.work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    book.bind(RunId::new("models", opening.run()).unwrap(), join_binding());
    run_riders::ride(&mut book, &mut money);
    let outcome = money.tick(Vec::new()).await;
    run_riders::ended(&mut book, &outcome, None);
    let lane = run_riders::RunWorkLane::new(Arc::clone(&f.work));
    run_riders::after_commit(&mut book, &lane).await;
    let flush = lane.run().await;
    assert_eq!(
        flush.written, 1,
        "the work row follows the committed binding"
    );
    let forwarded = std::sync::Mutex::new(Vec::<String>::new());
    let core = Arc::clone(&f.core);
    let row_first = opening
        .dispatch_after(later(), |reference| {
            let forwarded = &forwarded;
            async move {
                let recorded = stored(&core, &reference).await.is_some();
                forwarded
                    .lock()
                    .unwrap()
                    .push(format!("FORWARD {reference}"));
                recorded
            }
        })
        .await
        .expect("the run is recorded");
    assert!(
        row_first,
        "the work row is in the store before the paid send"
    );
    assert_eq!(forwarded.lock().unwrap().len(), 1);
}

/// STORE DOWN AT CREATE (amendment C, IX-G CHANGE 3): the money tick cannot commit the binding,
/// so no work row is ever written; the create answers 503 with Retry-After and the FAR END
/// receives nothing. The store received exactly one candidate: the binding's (and W), no work row.
#[tokio::test]
async fn store_down_at_create_answers_503_and_forwards_nothing_to_the_far_end() {
    use crate::governance::batch::final_flush::commit::watermark_address;
    use crate::governance::batch::run_riders;
    use crate::governance::batch::run_tail::{binding_address, RunId};
    use crate::persistence::test_backend::{attach, Backend};
    use busbar_contract::persistence::Mutation;

    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = Arc::new(StoreWork::new(
        Arc::clone(&core),
        Arc::new(binding_of),
        Arc::new(|| 1_000_000),
    ));
    work.set_recovery_ready(true);
    let lane = run_riders::RunWorkLane::new(Arc::clone(&work));
    let (mut book, mut money) = join_node(&core, 22).await;
    let from = backend.state.lock().unwrap().sent.len();
    let who = who();
    let caller = who.caller();
    let opening = work
        .open_run(&caller, &subject_identity("alice"), "/runs/1", 60)
        .unwrap();
    let run = RunId::new("models", opening.run()).unwrap();
    book.bind(run.clone(), join_binding());
    assert_eq!(
        backend.state.lock().unwrap().sent.len(),
        from,
        "the create made no store call"
    );
    backend.hang.store(true, Ordering::SeqCst);
    run_riders::ride(&mut book, &mut money);
    let stuck =
        tokio::time::timeout(std::time::Duration::from_millis(50), money.tick(Vec::new())).await;
    assert!(
        stuck.is_err(),
        "the store never answers the money candidate"
    );
    run_riders::after_commit(&mut book, &lane).await;
    let flush = lane.run().await;
    assert_eq!(
        (flush.written, flush.unbound),
        (0, 1),
        "no work row without its binding"
    );

    let far = std::sync::Mutex::new(Vec::<String>::new());
    let refused = opening
        .dispatch_after(soon(), |reference| {
            let far = &far;
            async move { far.lock().unwrap().push(format!("FORWARD {reference}")) }
        })
        .await
        .expect_err("not recorded in time");
    assert_eq!(refused, RunNotRecorded::STALLED);
    let answer = refused.answer();
    assert!(matches!(
        answer.first(),
        Some(crate::plane_driver::port_session::ToClient::Head { status: 503, .. })
    ));
    assert!(
        far.lock().unwrap().is_empty(),
        "the far end received nothing"
    );

    let sent = backend.state.lock().unwrap().sent[from..].to_vec();
    assert_eq!(
        sent.len(),
        1,
        "exactly the binding's money candidate: {sent:?}"
    );
    let mut written: Vec<_> = sent[0]
        .candidate()
        .mutations
        .iter()
        .map(|mutation| match mutation {
            Mutation::Put { address, .. } => address.clone(),
            other => panic!("a money candidate writes Puts only, not {other:?}"),
        })
        .collect();
    written.sort();
    let mut wanted = vec![
        binding_address(&run).unwrap(),
        watermark_address(22).unwrap(),
    ];
    wanted.sort();
    assert_eq!(written, wanted, "the binding and W, no work row");
}

/// THE GAP (ruled 15:30, design point 9): another caller's GET of a SETTLED run misses by scope
/// (404) as a live one does; the owner still finds it settled.
#[tokio::test]
async fn another_callers_get_of_a_settled_run_is_not_found() {
    let f = fixture().await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let bob = subject_identity("bob");
    let opening = f.work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let run = opening.run();
    f.work.flush_runs(&bound).await;
    let reference = opening.committed(later()).await.unwrap();
    let instance: Arc<str> = Arc::from("models");
    f.work.settle_run(&instance, run).await.unwrap();
    assert!(!stored(&f.core, &reference).await.unwrap().live);
    assert_eq!(
        f.work.find(&caller, &bob, &reference).await,
        Err(R_NOT_FOUND)
    );
    assert_eq!(
        f.work.settle(&caller, &bob, &reference).await,
        Err(R_NOT_FOUND)
    );
    assert_eq!(
        f.work.find(&caller, &alice, &reference).await,
        Ok((WORK_SETTLED, "".into()))
    );
}

// ---- IX-J shift 3b: the designer's 15:30 review of IX-C (CHANGE 1-8) ----

/// IX-C REVIEW 15:30 CHANGE 1 (a paid send on a closed run): an undecided put applied, then the
/// run was closed (its row settled) before the tick sent the put again. The put's condition
/// conflict is read: a SETTLED row never wakes the create. No paid send on a closed run; the
/// create answers the durability refusal; the slot is the settled row's.
#[tokio::test]
async fn a_put_that_meets_a_settled_run_row_never_wakes_its_create() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let run = opening.run();
    let reference = reference_text(&run);
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            failed: 1,
            ..RunFlush::default()
        }
    );
    assert_eq!(core.settle_in_doubt(1).await.unwrap(), 1);
    let (mut settled, lifetime) = run_read(&core, &reference)
        .await
        .expect("the put whose reply was lost applied");
    settled.live = false;
    settled.record.clear();
    settled.recovery = None;
    settled.settled_ms = 1_000_000;
    let bytes = settled
        .settled_run_row(lifetime.expect("a run row"))
        .expect("a settled run row")
        .into_vec();
    assert_eq!(
        rows(&core)
            .put(WORK_SCHEMA.as_str(), &run, Secret::new(bytes))
            .await
            .unwrap(),
        Outcome::Applied,
        "the run is closed before the tick sends its put again"
    );
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            closed: 1,
            ..RunFlush::default()
        }
    );
    assert_eq!(
        opening.committed(later()).await,
        Err(RunNotRecorded::STALLED),
        "no paid send on a closed run"
    );
    assert!(!run_read(&core, &reference).await.unwrap().0.live);
    work.open_run(&caller, &alice, "/runs/2", 60)
        .expect("the settled row frees its slot");
}

/// IX-C REVIEW 15:30 CHANGE 3: an error raised BEFORE anything is submitted (the row's framing,
/// the scope's authority) is provably not applied, so a create that gave up frees its slot; an
/// error the store may still apply keeps it.
#[tokio::test]
async fn a_put_that_can_never_be_sent_frees_its_slot() {
    use crate::persistence::scoped::Error;
    use busbar_contract::persistence::Failure;
    assert_eq!(RunPut::of_error(&Error::Invalid), RunPut::NotApplied);
    assert_eq!(RunPut::of_error(&Error::Unauthorized), RunPut::NotApplied);
    assert_eq!(
        RunPut::of_error(&Error::Backend(Failure::Unknown)),
        RunPut::Undecided
    );
    assert_eq!(RunPut::of_error(&Error::Corrupt), RunPut::Undecided);

    let f = fixture().await;
    let work = Arc::into_inner(f.work)
        .expect("the fixture holds the only handle")
        .with_bounds(WorkBounds {
            max_live: 1,
            ..WorkBounds::DEFAULT
        });
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    let mut run = locked(&work.runs).pop().expect("queued for the tick");
    assert!(matches!(
        StoreWork::before_put(&run, &bound),
        BeforePut::Put
    ));
    drop(opening);
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "a put in flight holds the slot"
    );
    let decided = RunPut::of_error(&Error::Invalid).decided();
    assert!(matches!(
        work.after_put(&mut run, decided),
        AfterPut::Abandoned
    ));
    work.open_run(&caller, &alice, "/runs/2", 60)
        .expect("a put never sent frees its slot");
}

/// IX-C REVIEW 15:30 CHANGE 3: a put the store never decides is not sent for ever: at the run's
/// close time (its ceiling and the margin) the waiting run is dropped and its slot freed; a row
/// that may exist is closed by the expiry scan like any run.
#[tokio::test]
async fn an_undecided_run_put_is_bounded_by_its_ceiling_and_frees_its_slot() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = Arc::clone(&now);
    let work = StoreWork::new(
        core.clone(),
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
    .with_bounds(WorkBounds {
        max_live: 1,
        ..WorkBounds::DEFAULT
    });
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    backend.hang.store(true, Ordering::SeqCst);
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(50),
            work.flush_runs(&bound)
        )
        .await
        .is_err(),
        "the store never decides the put"
    );
    assert_eq!(
        opening.committed(soon()).await,
        Err(RunNotRecorded::STALLED)
    );
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "a row may exist: the slot is held"
    );
    now.store(
        1_000_000 + 60_000 + crate::host_work::RUN_CLOSE_MARGIN_MS,
        Ordering::SeqCst,
    );
    let flush = tokio::time::timeout(std::time::Duration::from_secs(5), work.flush_runs(&bound))
        .await
        .expect("a run past its close time is never sent again");
    assert_eq!(
        flush,
        RunFlush {
            expired: 1,
            ..RunFlush::default()
        }
    );
    work.open_run(&caller, &alice, "/runs/2", 60)
        .expect("the slot is freed at the run's close time");
}

/// IX-C REVIEW 15:30 CHANGE 4 and 5: the tick's live-run count reads at most its page budget per
/// tick and resumes by cursor; no run is written before the count completes, and the completed
/// count refuses a run past the fleet's bound (nothing dispatched, its slot freed).
#[tokio::test]
async fn the_live_count_reads_its_page_budget_per_tick_and_no_run_is_written_before_it_completes() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let node = || {
        let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
            .with_bounds(WorkBounds {
                max_live: 3,
                ..WorkBounds::DEFAULT
            });
        work.set_recovery_ready(true);
        work
    };
    let peer = node();
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    for target in ["/runs/p1", "/runs/p2", "/runs/p3"] {
        let theirs = peer.open_run(&caller, &alice, target, 60).unwrap();
        assert_eq!(peer.flush_runs(&bound).await.written, 1);
        theirs.committed(later()).await.unwrap();
    }
    // The test store pages two rows at a time: three rows are two pages, one page per tick here.
    let here = node().with_peer_pages(1);
    let mine = here
        .open_run(&caller, &alice, "/runs/1", 60)
        .expect("nothing is counted yet");
    let run = mine.run();
    assert_eq!(
        here.flush_runs(&bound).await,
        RunFlush {
            uncounted: 1,
            ..RunFlush::default()
        },
        "one page of two read: not counted yet, nothing written"
    );
    assert_eq!(
        here.flush_runs(&bound).await,
        RunFlush {
            refused: 1,
            ..RunFlush::default()
        },
        "the count resumes and completes: three live runs on the peer, no room here"
    );
    assert_eq!(mine.committed(soon()).await, Err(RunNotRecorded::STALLED));
    assert!(run_read(&core, &reference_text(&run)).await.is_none());
    assert_eq!(
        here.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED)
    );
}

/// IX-C REVIEW 15:30 CHANGE 4: an instance whose rows, runs and slots are all gone is dropped from
/// the tick: it is never read again until it opens a run.
#[tokio::test]
async fn an_instance_with_no_rows_left_is_dropped_from_the_tick() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let opening = work
        .open_run(&who.caller(), &subject_identity("alice"), "/runs/1", 60)
        .unwrap();
    drop(opening);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            abandoned: 1,
            ..RunFlush::default()
        }
    );
    assert!(
        locked(&work.run_instances).is_empty(),
        "no row, no run, no slot: the instance is dropped"
    );
    backend.fail_next_scan.store(true, Ordering::SeqCst);
    assert_eq!(work.flush_runs(&bound).await, RunFlush::default());
    assert!(
        backend.fail_next_scan.load(Ordering::SeqCst),
        "a dropped instance is not read again"
    );
}

/// IX-C REVIEW 15:30 CHANGE 5 (the stated overshoot after a restart): a restarted node admits the
/// open (nothing is counted yet) but writes no run before its first count, and that count finds
/// its own earlier run: the bound holds, the create dispatches nothing.
#[tokio::test]
async fn a_restarted_node_dispatches_no_run_before_its_first_live_count() {
    let core = crate::real_store::core().await;
    let node = || {
        let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000))
            .with_bounds(WorkBounds {
                max_live: 1,
                ..WorkBounds::DEFAULT
            });
        work.set_recovery_ready(true);
        work
    };
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let old = node();
    let first = old.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    old.flush_runs(&bound).await;
    first.committed(later()).await.unwrap();
    drop(old);

    let restarted = node();
    let again = restarted
        .open_run(&caller, &alice, "/runs/2", 60)
        .expect("nothing is counted yet: the open is taken");
    let run = again.run();
    assert_eq!(
        restarted.flush_runs(&bound).await,
        RunFlush {
            refused: 1,
            ..RunFlush::default()
        },
        "its first count finds its own earlier run: no room"
    );
    assert_eq!(again.committed(soon()).await, Err(RunNotRecorded::STALLED));
    assert!(run_read(&core, &reference_text(&run)).await.is_none());
    assert_eq!(
        restarted.open_run(&caller, &alice, "/runs/3", 60).err(),
        Some(R_RATE_LIMITED)
    );
}

/// IX-C REVIEW 15:30 CHANGE 5: a tick that cannot read an instance's rows at all keeps its last
/// count and says so.
#[tokio::test]
async fn a_tick_that_cannot_read_an_instances_rows_counts_its_quota_unread() {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let work = StoreWork::new(core.clone(), Arc::new(binding_of), Arc::new(|| 1_000_000));
    work.set_recovery_ready(true);
    let who = who();
    let _opening = work
        .open_run(&who.caller(), &subject_identity("alice"), "/runs/1", 60)
        .unwrap();
    backend.fail_next_scan.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            failed: 1,
            quota_unread: 1,
            ..RunFlush::default()
        }
    );
}

/// IX-C REVIEW 15:30 CHANGE 6 (clock): a run is closed at its ceiling PLUS the fixed margin
/// (`RUN_CLOSE_MARGIN_MS`, 10 minutes), never at the ceiling: until then it is still polled.
#[tokio::test]
async fn a_run_is_closed_only_past_its_ceiling_and_the_margin() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = Arc::clone(&now);
    let core = crate::real_store::core().await;
    let work = StoreWork::new(
        core.clone(),
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    );
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    work.flush_runs(&bound).await;
    opening.committed(later()).await.unwrap();
    let ceiling = 1_000_000 + 60_000;
    for at in [ceiling, ceiling + crate::host_work::RUN_CLOSE_MARGIN_MS - 1] {
        now.store(at, Ordering::SeqCst);
        let polled = work.recoverable(&caller).await.unwrap();
        assert_eq!(
            polled.len(),
            1,
            "still polled at {at}: its final may still come"
        );
        drop(polled);
        assert!(work.expired_runs().is_empty(), "not closed at {at}");
    }
    now.store(
        ceiling + crate::host_work::RUN_CLOSE_MARGIN_MS,
        Ordering::SeqCst,
    );
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    assert_eq!(
        work.expired_runs().len(),
        1,
        "closed at the ceiling and the margin"
    );
}

/// IX-C REVIEW 15:30 CHANGE 7: an expired run handed out and dropped without its close taken
/// (no settle, no failure told) is handed out again; once its close is taken it stays held.
#[tokio::test]
async fn an_expired_run_dropped_without_its_close_taken_is_handed_out_again() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let clock = Arc::clone(&now);
    let core = crate::real_store::core().await;
    let work = StoreWork::new(
        core.clone(),
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    );
    work.set_recovery_ready(true);
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 1).unwrap();
    let run = opening.run();
    work.flush_runs(&bound).await;
    opening.committed(later()).await.unwrap();
    now.store(
        1_000_000 + 1_000 + crate::host_work::RUN_CLOSE_MARGIN_MS,
        Ordering::SeqCst,
    );
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    let lost = work.expired_runs();
    assert_eq!(lost.len(), 1);
    drop(lost);
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    let again = work.expired_runs();
    assert_eq!(
        again,
        [ExpiredRun::unleased(Arc::from("models"), run)],
        "a dropped expired run is handed out again"
    );
    let _taken: Vec<_> = again.into_iter().map(ExpiredRun::hand_over).collect();
    assert!(work.recoverable(&caller).await.unwrap().is_empty());
    assert!(
        work.expired_runs().is_empty(),
        "taken: held until its receipt decides"
    );
}

/// IX-C REVIEW 15:30 CHANGE 8 (binding from 14:49): a v1 and a v2 row read and settle BYTE-EQUAL
/// to dev's encoder (origin/dev `Work::row`: version, state, opened, settled, owner, kind, record,
/// then the v2 recovery binding). A PIN: green before and after the run rows.
#[tokio::test]
async fn the_v1_and_v2_rows_read_and_settle_byte_equal_to_dev() {
    let f = fixture().await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let reference = f.work.open(&caller, &alice, "/jobs/1").await.unwrap();
    let key = parse_reference(reference.as_bytes()).unwrap();
    let owner = owner_of(Some("alice"));
    let record = busbar_contract::host_records::poll_record("/jobs/1").unwrap();
    let dev_row = |version: u8, state: u8, settled_ms: u64, record: &[u8]| {
        let mut b = vec![version, state];
        b.extend_from_slice(&1_000_000u64.to_be_bytes());
        b.extend_from_slice(&settled_ms.to_be_bytes());
        b.extend_from_slice(&owner);
        b.push(5);
        b.extend_from_slice(b"plane");
        b.extend_from_slice(&u16::try_from(record.len()).unwrap().to_be_bytes());
        b.extend_from_slice(record);
        b
    };
    let mut v2 = dev_row(2, busbar_contract::services::codes::WORK_LIVE, 0, &record);
    v2.extend_from_slice(&busbar_contract::json::to_vec(&binding_of("alice", 0).unwrap()).unwrap());
    let schema = WORK_SCHEMA.as_str();
    let seal = crate::seal::lend();
    let held = rows(&f.core).get(schema, &key).await.unwrap().unwrap();
    let held = held.expose(&seal).clone();
    assert_eq!(held, v2, "the v2 row is dev's bytes");
    let instance: Arc<str> = Arc::from("models");
    let read = Work::read(&instance, key, &held).unwrap();
    assert_eq!(
        read.row().unwrap().into_vec(),
        v2,
        "read and written back byte-equal"
    );
    assert_eq!(
        Work::read_run(&instance, key, &held).unwrap().1,
        None,
        "not a run row"
    );

    f.work.settle(&caller, &alice, &reference).await.unwrap();
    let settled = rows(&f.core).get(schema, &key).await.unwrap().unwrap();
    let settled = settled.expose(&seal).clone();
    assert_eq!(
        settled,
        dev_row(
            1,
            busbar_contract::services::codes::WORK_SETTLED,
            1_000_000,
            &[]
        ),
        "settled as dev settles: v1, no record, no binding"
    );
    let read = Work::read(&instance, key, &settled).unwrap();
    assert_eq!(
        read.row().unwrap().into_vec(),
        settled,
        "the v1 row reads back byte-equal"
    );
}

/// A StoreWork over the test store mock, its clock at `now`, at most one live run.
async fn one_live_run_over_the_mock(
    now: &Arc<AtomicU64>,
) -> (Arc<crate::persistence::test_backend::Backend>, StoreWork) {
    use crate::persistence::test_backend::{attach, Backend};
    let backend = Arc::new(Backend::default());
    let core = Arc::new(attach(backend.clone()).await);
    let clock = Arc::clone(now);
    let work = StoreWork::new(
        core,
        Arc::new(binding_of),
        Arc::new(move || clock.load(Ordering::SeqCst)),
    )
    .with_bounds(WorkBounds {
        max_live: 1,
        ..WorkBounds::DEFAULT
    });
    work.set_recovery_ready(true);
    (backend, work)
}

/// IX-J REVIEW 17:17 on IX-C CHANGE 3 (a REAL error through `flush_runs`): the put's receipt read,
/// before anything is submitted, fails in the store. That error may not prove the row absent, so
/// the put is undecided: nothing reached the store's commit, the run keeps its slot, and the next
/// tick sends the same row again, writes it and wakes its create.
#[tokio::test]
async fn a_put_that_meets_a_real_store_error_is_kept_and_sent_again() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let (backend, work) = one_live_run_over_the_mock(&now).await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    backend.fail_next_read.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            failed: 1,
            ..RunFlush::default()
        },
        "the store's error leaves the put undecided"
    );
    assert!(
        backend.state.lock().unwrap().sent.is_empty(),
        "the error came before any commit reached the store"
    );
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "an undecided put holds its slot"
    );
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            written: 1,
            ..RunFlush::default()
        },
        "the same row is sent again and written"
    );
    opening
        .committed(later())
        .await
        .expect("the row is written: the create may dispatch");
}

/// IX-J REVIEW 17:17 (`of_error` on a RESEND): once a run's put was attempted and left
/// undecided, a later put of the same row that answers "not applied" (here the store refuses it
/// before any effect; `Invalid` / `Unauthorized` likewise) proves only that THAT put did not
/// apply: the earlier one may still. The run stays undecided, its slot held, even though its
/// create gave up, until the run's close time frees it; never freed as if no row could exist.
#[tokio::test]
async fn a_resend_that_is_not_applied_after_an_undecided_put_keeps_the_run_undecided() {
    let now = Arc::new(AtomicU64::new(1_000_000));
    let (backend, work) = one_live_run_over_the_mock(&now).await;
    let who = who();
    let caller = who.caller();
    let alice = subject_identity("alice");
    let opening = work.open_run(&caller, &alice, "/runs/1", 60).unwrap();
    backend.fail_next_read.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            failed: 1,
            ..RunFlush::default()
        },
        "the first put is undecided"
    );
    drop(opening);
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "a create that gave up after an undecided put keeps the slot"
    );
    backend.refuse_next.store(true, Ordering::SeqCst);
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            failed: 1,
            ..RunFlush::default()
        },
        "the resend's own no-effect leaves the run undecided, not abandoned"
    );
    assert_eq!(
        work.open_run(&caller, &alice, "/runs/2", 60).err(),
        Some(R_RATE_LIMITED),
        "the earlier put may still apply: the slot is held"
    );
    now.store(
        1_000_000 + 60_000 + crate::host_work::RUN_CLOSE_MARGIN_MS,
        Ordering::SeqCst,
    );
    assert_eq!(
        work.flush_runs(&bound).await,
        RunFlush {
            expired: 1,
            ..RunFlush::default()
        },
        "bounded by the run's close time"
    );
    work.open_run(&caller, &alice, "/runs/2", 60)
        .expect("the slot is freed at the run's close time");
}

/// DURABILITY_RETRY_AFTER_S is 1: a run create whose run was not recorded in time is refused 503
/// with exactly one `retry-after` field, `1` (one second; never 0, never 2).
#[test]
fn durability_retry_after_s_fires_at_its_published_value() {
    use crate::plane_driver::port_session::ToClient;
    assert_eq!(DURABILITY_RETRY_AFTER_S, 1);
    assert_eq!(RunNotRecorded::STALLED.retry_after_s, 1);
    let answer = RunNotRecorded::STALLED.answer();
    let Some(ToClient::Head { status, fields }) = answer.first() else {
        panic!("the answer opens with its head: {answer:?}");
    };
    assert_eq!(*status, 503);
    let retry_after: Vec<&[u8]> = fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"retry-after"))
        .map(|(_, value)| value.as_slice())
        .collect();
    assert_eq!(retry_after, [b"1".as_slice()], "Retry-After: {fields:?}");
}

/// The durability refusal of a run create that was not recorded in time tells the client to retry after
/// exactly one second.
#[test]
fn the_durability_refusal_retry_after_is_exactly_one_second() {
    use crate::plane_driver::port_session::ToClient;
    assert_eq!(DURABILITY_RETRY_AFTER_S, 1);
    assert_eq!(RunNotRecorded::STALLED.retry_after_s, 1);
    let items = RunNotRecorded::STALLED.answer();
    let Some(ToClient::Head { fields, .. }) = items.first() else {
        panic!("the refusal answers its head first");
    };
    assert!(
        fields
            .iter()
            .any(|(name, value)| name.as_slice() == b"retry-after" && value.as_slice() == b"1"),
        "Retry-After: 1 rides the 503"
    );
}
