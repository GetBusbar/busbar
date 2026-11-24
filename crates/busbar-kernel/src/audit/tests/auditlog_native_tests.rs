// SPDX-License-Identifier: Apache-2.0
//! Native audit witnesses reuse the existing primitive backend fixture; no
//! synchronous RecordStore adapter participates in these paths.
use super::*;
use crate::governance::persistence::prices::tests::{attach, Backend};
use busbar_contract::export_calls::ExportDropReason;
use busbar_contract::persistence::{Candidate, Mutation, PreparedCandidate, CANDIDATE_VERSION};

async fn fixture() -> (
    Arc<Backend>,
    Arc<CoreStore>,
    Arc<NativeAudit>,
    PlaneAuditLog,
) {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone()).await);
    let kind = fresh_test_kind_id();
    stream_registry::register(
        kind,
        KIND_AUDIT.into(),
        AUDIT_FRAMING,
        AUDIT_DIGESTS_SCOPE,
        Decode::Native(reframe_audit),
        MAX_AUDIT_ENTRIES,
    );
    let native = install_native(kind, store.clone()).unwrap();
    let log = PlaneAuditLog::with_kind_id(kind);
    restore_native(&log, &native).await.unwrap();
    native.storage.ready.store(true, Ordering::Release);
    (backend, store, native, log)
}
/// One node of a fleet over `backend`: its own attachment, restored. `chain` is the node id boot
/// allocated it.
async fn node(
    backend: &Arc<Backend>,
    chain: &str,
) -> (Arc<NativeAudit>, PlaneAuditLog, AuditRestored) {
    let store = Arc::new(attach(backend.clone()).await);
    let kind = fresh_test_kind_id();
    stream_registry::register(
        kind,
        KIND_AUDIT.into(),
        AUDIT_FRAMING,
        AUDIT_DIGESTS_SCOPE,
        Decode::Native(reframe_audit),
        MAX_AUDIT_ENTRIES,
    );
    let native = install_native_as(kind, store, chain.into()).unwrap();
    let log = PlaneAuditLog::with_kind_id(kind);
    let restored = restore_native(&log, &native).await.unwrap();
    native.storage.ready.store(true, Ordering::Release);
    (native, log, restored)
}
fn event(operation: u8, action: &str) -> PendingAudit {
    let (suffix, _) = admin_suffix(123, action, "native:test", "applied", "original principal");
    PendingAudit {
        scope: ADMIN_LOG.into(),
        suffix,
        origin: EventOrigin::ExportFailure,
        operation: [operation; 16],
        prepared: None,
        confirmation: None,
        class: AuditClass::Background,
    }
}

#[tokio::test]
async fn observer_publication_is_confined_to_its_exact_store_attachment() {
    let (_, store, native, _) = fixture().await;
    let (_, _, unrelated, _) = fixture().await;
    let exports = Arc::new(crate::export::plugin::Exports::default());
    let unrelated_exports = Arc::new(crate::export::plugin::Exports::default());
    let unrelated = Arc::new(NativeAudit {
        storage: Arc::clone(&unrelated.storage),
        exports: Some(unrelated_exports.clone()),
    });
    let mut owners = [(1, native.clone()), (2, unrelated.clone())]
        .into_iter()
        .collect();

    publish_export_observers_on(&mut owners, &store, &exports).unwrap();

    assert!(Arc::ptr_eq(&owners[&1].storage, &native.storage));
    assert!(Arc::ptr_eq(owners[&1].exports.as_ref().unwrap(), &exports));
    assert!(
        Arc::ptr_eq(&owners[&2], &unrelated),
        "another attachment keeps its complete owner"
    );
    assert!(Arc::ptr_eq(
        owners[&2].exports.as_ref().unwrap(),
        &unrelated_exports
    ));
}

#[tokio::test]
async fn native_full_queue_refuses_the_new_event_and_preserves_the_accepted_original() {
    let (_, _, native, log) = fixture().await;
    let queue = PendingAuditQueue::new(1);
    queue.try_enqueue(event(1, "accepted")).unwrap();
    let refused = queue.try_enqueue(event(2, "retry")).unwrap_err();
    assert!(refused.to_string().contains("queue is full"));
    assert_eq!(queue.len(), 1);
    drain_native(&queue, &log, native.clone()).await.unwrap();
    let rows = log.list_filtered(0, 10, None, None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "accepted");
    queue.try_enqueue(event(2, "retry")).unwrap();
    drain_native(&queue, &log, native).await.unwrap();
    let rows = log.list_filtered(0, 10, None, None);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].action, "retry");
    assert_eq!(rows[0].prev_hash, rows[1].hash);
}

#[tokio::test]
async fn native_unknown_original_is_not_published_until_its_exact_applied_replay() {
    let (backend, _, native, log) = fixture().await;
    let queue = PendingAuditQueue::new(4);
    queue.push_test(event(1, "safe|action"));
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(drain_native(&queue, &log, native.clone()).await.is_err());
    assert_eq!(queue.len(), 1);
    assert!(log.list_filtered(0, 10, None, None).is_empty());
    let original = backend.state.lock().unwrap().sent.last().unwrap().clone();
    let queued = queue.rows.lock().unwrap().queued.front().cloned().unwrap();
    assert_eq!(queued.operation, [1; 16]);
    assert!(queued.prepared.is_some());
    drain_native(&queue, &log, native).await.unwrap();
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(original.fingerprint(), replay.fingerprint());
    assert_eq!(original.candidate().id, replay.candidate().id);
    assert_eq!(queue.len(), 0);
    let served = log.list_filtered(0, 10, None, None);
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].action, "safe|action");
    assert_eq!(
        served[0].scheme,
        crate::audit_ring::AUDIT_SCHEME_LENGTH_PREFIXED
    );
    assert_eq!(served[0].principal, "original principal");
}

#[tokio::test]
async fn native_cancelled_drain_keeps_original_envelope_operation_and_queue_position() {
    let (backend, _, native, log) = fixture().await;
    let queue = PendingAuditQueue::new(2);
    queue.push_test(event(2, "cancelled"));
    queue.push_test(event(3, "second"));
    backend.hang.store(true, Ordering::SeqCst);
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(10),
        drain_native(&queue, &log, native.clone())
    )
    .await
    .is_err());
    let original = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(queue.len(), 2);
    assert!(log.list_filtered(0, 10, None, None).is_empty());
    backend.hang.store(false, Ordering::SeqCst);
    drain_native(&queue, &log, native).await.unwrap();
    let sent = backend.state.lock().unwrap().sent.clone();
    assert_eq!(sent[0].fingerprint(), original.fingerprint());
    assert_eq!(sent[1].fingerprint(), original.fingerprint());
    assert_eq!(sent[0].candidate().id, sent[1].candidate().id);
    let served = log.list_filtered(0, 10, None, None);
    assert_eq!(served.len(), 2);
    assert_eq!(served[0].action, "second");
    assert_eq!(served[1].action, "cancelled");
    assert_eq!(served[0].prev_hash, served[1].hash);
}

#[tokio::test]
async fn native_restore_retains_tampered_legacy_preimage_and_continues_its_actual_tail() {
    let (_, store, native, log) = fixture().await;
    native.storage.ready.store(false, Ordering::Release);
    let record = busbar_contract::records::AuditRecord {
        seq: 1,
        ts: 7,
        action: "original".into(),
        resource: "untouched".into(),
        outcome: "applied".into(),
        principal: "operator".into(),
        prev_hash: String::new(),
        hash: "tampered-original-hash".into(),
    };
    let rows =
        crate::persistence::history::migration_audit_rows(PERSISTENCE_OWNER, &record).unwrap();
    let prepared = PreparedCandidate::new(Candidate {
        id: store.next_id().unwrap(),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: rows
            .into_iter()
            .map(|(address, value)| Mutation::Put { address, value })
            .collect(),
        time: None,
        result: busbar_contract::Secret::default(),
    })
    .unwrap();
    assert!(matches!(
        store.submit(prepared).await.unwrap().result,
        crate::persistence::commit::SubmitResult::Decided(_)
    ));
    let restored = restore_native(&log, &native).await.unwrap();
    assert_eq!(restored.records, 1);
    assert!(!restored.chain_breaks.is_empty());
    assert_eq!(log.list_filtered(0, 10, None, None)[0].hash, record.hash);
    native.storage.ready.store(true, Ordering::Release);
    let queue = PendingAuditQueue::new(2);
    queue.push_test(event(4, "next"));
    drain_native(&queue, &log, native).await.unwrap();
    let served = log.list_filtered(0, 10, None, None);
    assert_eq!(served[0].prev_hash, record.hash);
    assert_eq!(served[0].seq, 2);
    let held = crate::persistence::history::Audit::authorized(&store, PERSISTENCE_OWNER)
        .list()
        .await
        .unwrap();
    assert_eq!(held, vec![record]);
}

/// Upgrade from the single-chain layout (1.5.5): the old chain is read in place as chain `admin`
/// and verified on its own; a node opens its own chain beside it and never appends to, rewrites
/// or reseals the old one.
#[tokio::test]
async fn a_node_opens_its_own_chain_beside_the_single_chain_it_upgraded_from() {
    let backend = Arc::new(Backend::default());
    let store = Arc::new(attach(backend.clone()).await);
    let record = busbar_contract::records::AuditRecord {
        seq: 1,
        ts: 7,
        action: "from.1.5.5".into(),
        resource: "untouched".into(),
        outcome: "applied".into(),
        principal: "operator".into(),
        prev_hash: String::new(),
        hash: "the-1.5.5-hash".into(),
    };
    let rows =
        crate::persistence::history::migration_audit_rows(PERSISTENCE_OWNER, &record).unwrap();
    let prepared = PreparedCandidate::new(Candidate {
        id: store.next_id().unwrap(),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: rows
            .into_iter()
            .map(|(address, value)| Mutation::Put { address, value })
            .collect(),
        time: None,
        result: busbar_contract::Secret::default(),
    })
    .unwrap();
    assert!(matches!(
        store.submit(prepared).await.unwrap().result,
        crate::persistence::commit::SubmitResult::Decided(_)
    ));
    let (upgraded, log, restored) = node(&backend, "node_00000000000000aa").await;
    assert_eq!(restored.records, 1, "the single chain is read in place");
    let queue = PendingAuditQueue::new(2);
    queue.push_test(event(21, "after.upgrade"));
    drain_native(&queue, &log, upgraded).await.unwrap();
    let served = log.list_filtered(0, 10, None, None);
    let new = served
        .iter()
        .find(|row| row.action == "after.upgrade")
        .unwrap();
    assert_eq!(new.chain, "node_00000000000000aa");
    assert_eq!((new.seq, new.prev_hash.as_str()), (1, ""), "a new chain");
    let old = served
        .iter()
        .find(|row| row.action == "from.1.5.5")
        .unwrap();
    assert_eq!(old.chain, ADMIN_LOG);
    assert_eq!((old.seq, old.hash.as_str()), (1, "the-1.5.5-hash"));
    let held = crate::persistence::history::Audit::authorized(&store, PERSISTENCE_OWNER)
        .list()
        .await
        .unwrap();
    assert_eq!(held, vec![record], "the old chain is never rewritten");
    let (_, _, again) = node(&backend, "node_00000000000000bb").await;
    assert_eq!(again.records, 2, "both chains restore at the next boot");
}

/// HA (owner 20 Nov): two nodes on one store BOTH keep durable audit. Neither waits on, retries
/// against or interleaves with the other's writes; each node's rows link only to its own; a third
/// node's boot restores every row and verifies each chain on its own.
#[tokio::test]
async fn two_nodes_on_one_store_both_keep_durable_audit_and_each_chain_verifies() {
    let backend = Arc::new(Backend::default());
    let (a, a_log, _) = node(&backend, "node_000000000000000a").await;
    // B boots before A writes anything: it holds no head A could have moved.
    let (b, b_log, _) = node(&backend, "node_000000000000000b").await;
    let (queue_a, queue_b) = (PendingAuditQueue::new(4), PendingAuditQueue::new(4));
    queue_a.push_test(event(11, "a.first"));
    drain_native(&queue_a, &a_log, a.clone()).await.unwrap();
    queue_b.push_test(event(12, "b.first"));
    drain_native(&queue_b, &b_log, b.clone())
        .await
        .expect("a node's audit write never waits on another node's");
    queue_a.push_test(event(13, "a.second"));
    drain_native(&queue_a, &a_log, a.clone())
        .await
        .expect("node A keeps writing after node B wrote");
    queue_b.push_test(event(14, "b.second"));
    drain_native(&queue_b, &b_log, b.clone())
        .await
        .expect("node B keeps writing after node A wrote");
    assert_eq!(
        (queue_a.len(), queue_b.len()),
        (0, 0),
        "every row is durable"
    );

    let (_, c_log, restored) = node(&backend, "node_000000000000000c").await;
    assert!(
        restored.chain_breaks.is_empty(),
        "every chain verifies: {:?}",
        restored.chain_breaks
    );
    assert_eq!(restored.records, 4, "both nodes' rows are in the store");
    let rows = c_log.list_filtered(0, 10, None, None);
    assert_eq!(rows.len(), 4);
    for (first, second) in [("a.first", "a.second"), ("b.first", "b.second")] {
        let first = rows.iter().find(|row| row.action == first).unwrap();
        let second = rows.iter().find(|row| row.action == second).unwrap();
        assert_eq!(first.seq, 1, "{} opens its node's chain", first.action);
        assert_eq!(
            first.prev_hash, "",
            "{} is its chain's genesis",
            first.action
        );
        assert_eq!(
            second.seq, 2,
            "{} follows its own node's row",
            second.action
        );
        assert_eq!(
            second.prev_hash, first.hash,
            "{} links its own node's row, never the other node's",
            second.action
        );
        assert_eq!(first.chain, second.chain, "one node, one chain");
    }
    let chain_of = |action: &str| {
        rows.iter()
            .find(|row| row.action == action)
            .map(|row| row.chain.clone())
    };
    assert_eq!(
        chain_of("a.first").as_deref(),
        Some("node_000000000000000a")
    );
    assert_eq!(
        chain_of("b.first").as_deref(),
        Some("node_000000000000000b")
    );
}

#[test]
fn native_strict_body_admission_rejects_unknown_fields_and_duplicate_positions() {
    assert!(decode_audit_body(
        br#"{"seq":1,"prev_hash":"","hash":"x","content":[],"new_required":true}"#
    )
    .is_err());
    assert!(
        decode_audit_body(br#"{"seq":1,"seq":2,"prev_hash":"","hash":"x","content":[]}"#).is_err()
    );
}

#[tokio::test]
async fn export_loss_transfer_keeps_first_facts_and_confirms_only_the_original() {
    let (backend, _, native, log) = fixture().await;
    let queue = PendingAuditQueue::new(1);
    let facts = ExportLossFacts {
        instance: "export.test".into(),
        observed_at: 123,
        count: 7,
        kind: ExportLossKind::Dropped(ExportDropReason::QueueFull),
    };
    let request = Arc::new(AuditRequest::default());
    let receipt = scope_request(Some(request.clone()), async {
        let receipt = enqueue_export_failure(&queue, &facts).unwrap();
        assert!(enqueue_export_failure(&queue, &facts).is_err());
        receipt
    })
    .await;
    assert!(
        !request.failed.load(Ordering::Acquire),
        "background export evidence cannot fail an unrelated request"
    );
    assert!(request.confirmations.lock().unwrap().is_empty());
    assert!(!receipt.is_confirmed());
    let original = queue.rows.lock().unwrap().queued.front().cloned().unwrap();
    assert!(
        !original.origin.redispatch(),
        "loss evidence never feeds Events exports"
    );
    backend.lose_reply.store(true, Ordering::SeqCst);
    assert!(drain_native(&queue, &log, native.clone()).await.is_err());
    assert!(!receipt.is_confirmed());
    let first = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(
        queue.rows.lock().unwrap().queued.front().unwrap().operation,
        original.operation
    );
    drain_native(&queue, &log, native).await.unwrap();
    assert!(receipt.is_confirmed());
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(first.fingerprint(), replay.fingerprint());
    let rows = log.list_filtered(0, 10, None, None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ts, facts.observed_at);
    assert_eq!(rows[0].instance.as_deref(), Some(facts.instance.as_str()));
    assert!(rows[0].resource.contains("queue_full"));
    assert!(rows[0].resource.contains("7"));
}

#[tokio::test]
async fn dropping_export_loss_receipt_does_not_cancel_native_audit_custody() {
    let (_, _, native, log) = fixture().await;
    let queue = PendingAuditQueue::new(1);
    let facts = ExportLossFacts {
        instance: "export.test".into(),
        observed_at: 456,
        count: 1,
        kind: ExportLossKind::IntegrityFailed,
    };
    drop(enqueue_export_failure(&queue, &facts).unwrap());
    assert_eq!(queue.len(), 1);
    drain_native(&queue, &log, native).await.unwrap();
    assert_eq!(queue.len(), 0);
    assert_eq!(log.list_filtered(0, 10, None, None).len(), 1);
}

#[tokio::test]
async fn cancelled_export_loss_drain_replays_one_original_and_keeps_receipt_pending() {
    let (backend, _, native, log) = fixture().await;
    let queue = PendingAuditQueue::new(1);
    let facts = ExportLossFacts {
        instance: "capture.test".into(),
        observed_at: 789,
        count: 1,
        kind: ExportLossKind::CaptureRefused,
    };
    let receipt = enqueue_export_failure(&queue, &facts).unwrap();
    backend.hang.store(true, Ordering::SeqCst);
    assert!(tokio::time::timeout(
        std::time::Duration::from_millis(10),
        drain_native(&queue, &log, native.clone())
    )
    .await
    .is_err());
    assert!(!receipt.is_confirmed());
    assert_eq!(queue.len(), 1);
    let original = backend.state.lock().unwrap().sent.last().unwrap().clone();
    backend.hang.store(false, Ordering::SeqCst);
    drain_native(&queue, &log, native).await.unwrap();
    assert!(receipt.is_confirmed());
    let replay = backend.state.lock().unwrap().sent.last().unwrap().clone();
    assert_eq!(original.fingerprint(), replay.fingerprint());
    let rows = log.list_filtered(0, 10, None, None);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "export.loss");
    assert!(rows[0]
        .resource
        .contains("capture_refused.admission_rejected"));
    assert_eq!(rows[0].request_id, None);
    assert_eq!(rows[0].idempotency_key, None);
}
