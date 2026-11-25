// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The response's release (design 2, A1, A5, A7): no signature and no journal record on the
//! request; a count for a refusal with no identity; a wait for the group commit only when the
//! response carries a line under `advanced.wait_for_commit`.

use std::sync::Arc;
use std::time::Duration;

use busbar_contract::caps::{ReasonCode, StepName};
use busbar_contract::response_delivery::{ResponseDisposition, ResponseStop};
use busbar_core_connector::response_delivery::DeliveryLedger;

use super::core_audit::{CoreAudit, CoreFlusher};
use super::response_intent::{ReleasePublication, ResponseIntentService, ResponseRecord};
use super::tests::NativeFixture;

pub(crate) async fn rig() -> (
    NativeFixture,
    Arc<ResponseIntentService>,
    DeliveryLedger,
    CoreFlusher,
) {
    let fixture = NativeFixture::new(71).await;
    let incarnation = fixture.book().await.incarnation;
    let service = ResponseIntentService::new(fixture.journal.clone(), incarnation);
    (
        fixture,
        service,
        DeliveryLedger::default(),
        CoreFlusher::default(),
    )
}

fn soon() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(5)
}

#[tokio::test]
async fn rejected_registration_cancels_original_handles_without_publishing_release() {
    let (_fixture, service, mut ledger, cores) = rig().await;
    let original = service.connection(cores.core()).unwrap();
    let foreign = service.connection(cores.core()).unwrap();
    let key = original.key(1, None).unwrap();
    let handles = ledger.admit(key).unwrap();
    let watch = handles.watch.clone();
    assert!(foreign
        .admit(key, handles, soon(), ResponseRecord::Nothing)
        .is_err());
    assert_eq!(watch.key(), key);
    assert_eq!(watch.cancellation(), Some(ResponseStop::Integrity));
    assert!(watch.snapshot().terminal.is_none());
    assert!(!watch.snapshot().first_payload_written);
}

#[tokio::test]
async fn a_release_signs_nothing_writes_nothing_and_is_one_shot() {
    let (fixture, service, mut ledger, cores) = rig().await;
    let connection = service.connection(cores.core()).unwrap();
    let key = connection.key(1, None).unwrap();
    let handles = ledger.admit(key).unwrap();
    let (mut plan, finalizer) = connection
        .admit(key, handles, soon(), ResponseRecord::Nothing)
        .unwrap();
    plan.record_head(Some(200)).unwrap();
    plan.record_body().unwrap();
    plan.record_body().unwrap();
    let next = fixture.journal.next_seq();
    let intent = plan
        .freeze(ResponseDisposition::End { status: Some(200) })
        .unwrap();
    assert_eq!(intent.final_publication_ordinal, 4);
    assert_eq!(
        finalizer.finalize(intent).await.unwrap(),
        ReleasePublication::Published
    );
    assert_eq!(
        finalizer.finalize(intent).await.unwrap(),
        ReleasePublication::AlreadyPublished
    );
    assert_eq!(fixture.journal.pending_records(), 0, "nothing staged");
    assert_eq!(fixture.journal.next_seq(), next, "nothing appended");
}

#[tokio::test]
async fn cancelled_scope_and_changed_intent_cannot_release() {
    let (_, service, mut ledger, cores) = rig().await;
    let connection = service.connection(cores.core()).unwrap();
    let key = connection.key(1, None).unwrap();
    let handles = ledger.admit(key).unwrap();
    let (plan, finalizer) = connection
        .admit(key, handles, soon(), ResponseRecord::Nothing)
        .unwrap();
    let intent = plan
        .freeze(ResponseDisposition::End { status: None })
        .unwrap();
    let mut wrong = intent;
    wrong.final_publication_ordinal += 1;
    assert!(finalizer.finalize(wrong).await.is_err());
    finalizer.cancel().cancel(ResponseStop::Cancelled);
    assert!(finalizer.finalize(intent).await.is_err());
    assert!(finalizer.watch().snapshot().terminal.is_none());
}

#[tokio::test]
async fn connection_and_stream_identity_are_not_reused() {
    let (fixture, service, _, cores) = rig().await;
    let first = service.connection(cores.core()).unwrap();
    let second = service.connection(cores.core()).unwrap();
    let a = first.key(1, None).unwrap();
    let b = second.key(1, None).unwrap();
    assert_eq!(
        (a.node, a.incarnation),
        (71, fixture.book().await.incarnation)
    );
    assert_ne!(a.connection_generation, b.connection_generation);
    assert!(first.key(1, None).is_err());
    assert!(first.key(0, None).is_err());
}

#[tokio::test]
async fn node_refuses_foreign_core_and_mismatched_book_incarnation() {
    let (fixture, service, _, _) = rig().await;
    let foreign = NativeFixture::new(72).await;
    let node = crate::root::plane_node::Node::new();
    node.bind_book(Arc::new(std::sync::Mutex::new(fixture.book().await)));
    assert!(node
        .bind_response_intents(&foreign.core, service.clone())
        .is_err());

    let mut different_book = fixture.book().await;
    different_book.incarnation = different_book.incarnation.checked_add(1).unwrap();
    let different_node = crate::root::plane_node::Node::new();
    different_node.bind_book(Arc::new(std::sync::Mutex::new(different_book)));
    assert!(different_node
        .bind_response_intents(&fixture.core, service)
        .is_err());
}

#[tokio::test]
async fn a_refusal_with_no_identity_is_one_count_on_its_core_and_no_record() {
    let (fixture, service, mut ledger, cores) = rig().await;
    let core: Arc<CoreAudit> = cores.core();
    let connection = service.connection(Arc::clone(&core)).unwrap();
    let next = fixture.journal.next_seq();
    for stream in 1..=3 {
        let key = connection.key(stream, None).unwrap();
        let handles = ledger.admit(key).unwrap();
        let (plan, finalizer) = connection
            .admit(
                key,
                handles,
                soon(),
                ResponseRecord::Counted {
                    listener: "public".into(),
                    step: StepName::Authenticate,
                    reason: ReasonCode::Unauthenticated,
                },
            )
            .unwrap();
        let intent = plan
            .freeze(ResponseDisposition::Refuse {
                status: 401,
                head_sent: false,
            })
            .unwrap();
        assert_eq!(
            finalizer.finalize(intent).await.unwrap(),
            ReleasePublication::Published
        );
    }
    let held = core.refusals_held();
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].count, held[0].status), (3, 401));
    assert_eq!(core.records().held(), 0, "a count is not a line");
    assert_eq!(fixture.journal.next_seq(), next, "nothing appended");
    assert_eq!(fixture.journal.pending_records(), 0);
}

#[tokio::test]
async fn under_wait_for_commit_the_release_waits_for_the_commit_that_holds_its_line() {
    let (_fixture, service, mut ledger, cores) = rig().await;
    let core = cores.core();
    let connection = service.connection(Arc::clone(&core)).unwrap();
    let key = connection
        .key(1, Some(busbar_contract::ids::UnitKey::new(19)))
        .unwrap();
    let handles = ledger.admit(key).unwrap();
    let line = super::audit::tests::inputs(19);
    let (mut plan, finalizer) = connection
        .admit(
            key,
            handles,
            soon(),
            ResponseRecord::Committed(Box::new(line)),
        )
        .unwrap();
    plan.record_head(Some(201)).unwrap();
    let intent = plan
        .freeze(ResponseDisposition::End { status: Some(201) })
        .unwrap();
    let release = finalizer.finalize(intent);
    tokio::pin!(release);
    tokio::select! {
        result = &mut release => panic!("released before its line was committed: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(50)) => {}
    }
    let pulled = cores.pull();
    assert_eq!(pulled.lines.len(), 1, "the line is in the core's outbox");
    assert_eq!(
        pulled.lines[0].1.unit.status, 201,
        "with the answered status"
    );
    for (core, through) in &pulled.cores {
        core.records().settled(*through);
    }
    assert_eq!(release.await.unwrap(), ReleasePublication::Published);
}

#[tokio::test]
async fn a_release_waiting_for_a_commit_ends_at_its_deadline_unpublished() {
    let (_fixture, service, mut ledger, cores) = rig().await;
    let connection = service.connection(cores.core()).unwrap();
    let key = connection.key(1, None).unwrap();
    let handles = ledger.admit(key).unwrap();
    let (mut plan, finalizer) = connection
        .admit(
            key,
            handles,
            tokio::time::Instant::now() + Duration::from_millis(50),
            ResponseRecord::Committed(Box::new(super::audit::tests::inputs(3))),
        )
        .unwrap();
    plan.record_head(Some(200)).unwrap();
    let intent = plan
        .freeze(ResponseDisposition::End { status: Some(200) })
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), finalizer.finalize(intent))
        .await
        .expect("finalization observes the response deadline");
    assert_eq!(
        result,
        Err(super::response_intent::FinalIntentError::Deadline)
    );
    assert!(finalizer.watch().snapshot().terminal.is_none());
}

/// HOT-1 #1 (SEAL-OUTBOX) condition 5, AUDIT + DURABILITY: under `advanced.wait_for_commit` the
/// response's last byte is released only after the node's real flush has committed the group that
/// holds its line. The line is linked and staged in the node's chain while the store holds the
/// commit back, and the release still waits; it is published once that commit applies, and the
/// committed journal holds the line with the answered status.
#[tokio::test]
async fn under_wait_for_commit_the_last_byte_waits_for_the_group_commit_holding_its_line() {
    let (fixture, service, mut ledger, _) = rig().await;
    let book = Arc::new(std::sync::Mutex::new(fixture.book().await));
    let node = Arc::new(crate::root::plane_node::Node::new());
    node.bind_book(Arc::clone(&book));
    let core = node.core_audit();
    let connection = service.connection(Arc::clone(&core)).unwrap();
    let key = connection
        .key(1, Some(busbar_contract::ids::UnitKey::new(23)))
        .unwrap();
    let handles = ledger.admit(key).unwrap();
    let (mut plan, finalizer) = connection
        .admit(
            key,
            handles,
            soon(),
            ResponseRecord::Committed(Box::new(super::audit::tests::inputs(23))),
        )
        .unwrap();
    plan.record_head(Some(202)).unwrap();
    let intent = plan
        .freeze(ResponseDisposition::End { status: Some(202) })
        .unwrap();
    let release = finalizer.finalize(intent);
    tokio::pin!(release);
    tokio::select! {
        result = &mut release => panic!("released before any flush: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(50)) => {}
    }
    assert_eq!(
        core.records().held(),
        1,
        "the line waits in its core's outbox"
    );

    // The store holds the flush's commit back: the line is staged, its group not committed.
    fixture.faults.pause(true);
    let flush = node.flush_cores();
    tokio::pin!(flush);
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            result = &mut flush => panic!("the flush ended while the store held it: {result:?}"),
            () = async {
                while fixture.faults.waiting() == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            } => {}
        }
    })
    .await
    .expect("the flush reaches the store");
    let staged = |status: u16| {
        book.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .audit_records()
            .iter()
            .any(|record| record.what.unit_key.get() == 23 && record.unit.status == status)
    };
    assert!(
        staged(202),
        "the line is linked into the chain with the answered status"
    );
    tokio::select! {
        result = &mut release => panic!("released before its group commit applied: {result:?}"),
        result = &mut flush => panic!("the flush ended while the store held it: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(50)) => {}
    }

    // The commit applies: the flush settles the core and the release is published.
    fixture.faults.pause(false);
    let (flushed, released) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(&mut flush, &mut release)
    })
    .await
    .expect("the commit and the release complete");
    flushed.expect("the flush commits");
    assert_eq!(released.unwrap(), ReleasePublication::Published);
    let committed = fixture
        .journal
        .read_records(super::tests::BUDGET)
        .await
        .unwrap()
        .iter()
        .filter_map(|record| super::decode_audit(record).ok().flatten())
        .filter(|record| record.what.unit_key.get() == 23)
        .map(|record| record.unit.status)
        .collect::<Vec<_>>();
    assert_eq!(committed, [202], "the committed group holds the one line");
}

/// Q7 (PT1 audit gap): a verified answer with no unit whose release never comes (its body cut or
/// its deadline passed before the head froze, so `finalize` is never called) still seals its one
/// line when its scope ends: exactly one, never Completed, finish Error. Handed to the core's
/// outbox from the scope's end: no store round trip, no wait.
#[tokio::test]
async fn a_staged_line_cut_before_its_release_still_seals_once_as_failed() {
    let (_fixture, service, mut ledger, cores) = rig().await;
    let connection = service.connection(cores.core()).unwrap();
    let key = connection.key(1, None).unwrap();
    let handles = ledger.admit(key).unwrap();
    let (mut plan, finalizer) = connection
        .admit(
            key,
            handles,
            soon(),
            ResponseRecord::Staged(Box::new(super::audit::tests::inputs(41))),
        )
        .unwrap();
    plan.record_head(Some(200)).unwrap();
    plan.record_body().unwrap();
    // The body is cut: the plan is dropped unfrozen and the release never runs.
    drop(plan);
    drop(finalizer);
    let pulled = cores.pull();
    assert_eq!(pulled.lines.len(), 1, "the cut answer still seals one line");
    let line = &pulled.lines[0].1;
    assert!(
        matches!(
            line.outcome.unit_end,
            busbar_contract::caps::Outcome::Failed(..)
                | busbar_contract::caps::Outcome::Refused(..)
        ),
        "a cut answer is never sealed Completed: {:?}",
        line.outcome.unit_end
    );
    assert_eq!(
        line.outcome.finish,
        busbar_kernel_audit::FinishClass::Error,
        "and finishes in error"
    );
    assert!(cores.pull().lines.is_empty(), "and only once");
}

/// The same for the hook refusal's committed line: a refusal whose release never comes still seals
/// its refusal, once.
#[tokio::test]
async fn a_hook_refusal_line_cut_before_its_release_still_seals_its_refusal_once() {
    let (_fixture, service, mut ledger, cores) = rig().await;
    let connection = service.connection(cores.core()).unwrap();
    let key = connection.key(1, None).unwrap();
    let handles = ledger.admit(key).unwrap();
    let mut line = super::audit::tests::inputs(43);
    line.outcome.unit_end =
        busbar_contract::caps::Outcome::Refused(StepName::Approve, ReasonCode::HookVeto);
    line.outcome.step = Some(StepName::Approve);
    line.outcome.finish = busbar_kernel_audit::FinishClass::Error;
    let (plan, finalizer) = connection
        .admit(
            key,
            handles,
            soon(),
            ResponseRecord::Committed(Box::new(line)),
        )
        .unwrap();
    drop(plan);
    drop(finalizer);
    let pulled = cores.pull();
    assert_eq!(
        pulled.lines.len(),
        1,
        "the cut refusal still seals one line"
    );
    assert_eq!(
        pulled.lines[0].1.outcome.unit_end,
        busbar_contract::caps::Outcome::Refused(StepName::Approve, ReasonCode::HookVeto),
        "its own refusal"
    );
    assert!(cores.pull().lines.is_empty(), "and only once");
}

/// A staged line that was released seals once: the scope's end adds nothing.
#[tokio::test]
async fn a_released_staged_line_is_not_sealed_again_at_its_scope_end() {
    let (_fixture, service, mut ledger, cores) = rig().await;
    let connection = service.connection(cores.core()).unwrap();
    let key = connection.key(1, None).unwrap();
    let handles = ledger.admit(key).unwrap();
    let (mut plan, finalizer) = connection
        .admit(
            key,
            handles,
            soon(),
            ResponseRecord::Staged(Box::new(super::audit::tests::inputs(47))),
        )
        .unwrap();
    plan.record_head(Some(200)).unwrap();
    let intent = plan
        .freeze(ResponseDisposition::End { status: Some(200) })
        .unwrap();
    assert_eq!(
        finalizer.finalize(intent).await.unwrap(),
        ReleasePublication::Published
    );
    drop(finalizer);
    let pulled = cores.pull();
    assert_eq!(pulled.lines.len(), 1, "one line");
    assert_eq!(
        pulled.lines[0].1.outcome.unit_end,
        busbar_contract::caps::Outcome::Completed
    );
}
