// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-1-AUDIT C (invariant I5): no code path performs an audited action and then loses its
//! audit event. A row the bounded queue cannot take is HELD by its owner, or the action is
//! REFUSED before it happens; the queue has no dropping entry at all.

use super::super::*;
use super::{capture_into, AuditDiagnosticCodes};

fn row(class: AuditClass, tag: u16) -> PendingAudit {
    PendingAudit {
        origin: EventOrigin::Mutation,
        scope: ADMIN_LOG.to_string(),
        suffix: tag.to_be_bytes().to_vec(),
        operation: [1; 16],
        prepared: None,
        confirmation: None,
        class,
    }
}

fn tag_of(p: &PendingAudit) -> u16 {
    u16::from_be_bytes([p.suffix[0], p.suffix[1]])
}

/// A queue the test owns for the life of the process: an [`AuditPlace`] names its queue.
fn leaked(cap: usize) -> &'static PendingAuditQueue {
    Box::leak(Box::new(PendingAuditQueue::new(cap)))
}

fn drain_all(q: &PendingAuditQueue) -> Vec<(AuditClass, u16)> {
    let mut seen = Vec::new();
    let next = std::cell::Cell::new(1u64);
    q.drain_with(
        |_, _| {
            let seq = next.get();
            next.set(seq + 1);
            Ok((seq, String::new(), String::new()))
        },
        |p, _, _, _| seen.push((p.class, tag_of(p))),
    );
    seen
}

/// T-C1: the queue is full (its drain held): an operator mutation is refused BEFORE its effect;
/// a unit row stays in custody (held, in order) instead of being lost; once the drain runs every
/// row appears exactly once, in order, and no BUSBAR-2044 loss line is ever written.
#[test]
fn a_full_queue_refuses_the_operator_before_the_act_and_holds_every_unit_row() {
    let q = leaked(8);
    let operator_room = 8 / 4;
    let codes = AuditDiagnosticCodes::default();
    let _capture = capture_into(&codes);

    // Unit rows fill the room other classes may use; the rest are HELD, never dropped.
    for tag in 0..10u16 {
        let offered = q.offer(row(AuditClass::Unit, tag));
        let expect = if usize::from(tag) < 8 - operator_room {
            Offered::Queued
        } else {
            Offered::Held
        };
        assert_eq!(offered, expect, "unit row {tag}");
    }
    assert_eq!(q.len(), 8 - operator_room);
    assert_eq!(q.held_len(), 10 - (8 - operator_room));

    // The operator room is the operator's alone: its places are still there.
    let places: Vec<AuditPlace> = (0..operator_room)
        .map(|_| {
            q.reserve()
                .expect("the operator room is never used by unit rows")
        })
        .collect();
    // No place left: the mutation is refused before it runs; its effect is absent.
    let mut effect = false;
    match q.reserve() {
        Ok(_) => effect = true,
        Err(AuditUnavailable { .. }) => {}
    }
    assert!(!effect, "a mutation with no audit place is never performed");
    for (at, place) in places.into_iter().enumerate() {
        place.fill(row(AuditClass::Operator, 100 + at as u16));
    }
    assert_eq!(q.len(), 8, "the bound holds: queued rows never exceed it");

    // A place dropped unused returns: once the drain frees room it is reservable again.
    let seen = drain_all(q);
    let units: Vec<u16> = seen
        .iter()
        .filter(|(class, _)| *class == AuditClass::Unit)
        .map(|(_, tag)| *tag)
        .collect();
    assert_eq!(
        units,
        (0..10).collect::<Vec<_>>(),
        "every unit row once, in order"
    );
    let operators: Vec<u16> = seen
        .iter()
        .filter(|(class, _)| *class == AuditClass::Operator)
        .map(|(_, tag)| *tag)
        .collect();
    assert_eq!(
        operators,
        vec![100, 101],
        "every operator row once, in order"
    );
    assert_eq!((q.len(), q.held_len()), (0, 0));
    drop(q.reserve().expect("an empty queue has operator room"));
    assert!(
        !codes
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|d| d.contains("BUSBAR-2044")),
        "no row is ever reported lost"
    );
}

/// T-C1, through the admin gate: with the operator room spent, `confirmed_request` refuses the
/// request before its future runs (the caller answers 503 `audit_unavailable` + Retry-After).
#[tokio::test]
async fn the_admin_gate_refuses_a_mutation_before_its_effect_when_no_place_is_left() {
    let _guard = crate::persistence::undrained::ledger_test_guard().await;
    let _hold = hold_admin_drain();
    let places: Vec<AuditPlace> = (0..OPERATOR_AUDIT_ROOM)
        .map(|_| AuditPlace::reserve().expect("operator room"))
        .collect();
    let ran = AtomicBool::new(false);
    let refused = confirmed_request(async {
        ran.store(true, Ordering::SeqCst);
    })
    .await;
    assert!(refused.is_err(), "no place: the request is refused");
    assert!(!ran.load(Ordering::SeqCst), "and its effect is absent");
    assert_eq!(
        refused.err().map(|r| r.retry_after_s),
        Some(AUDIT_RETRY_AFTER_S)
    );
    drop(places);
    let (_, publication) = confirmed_request(async {
        ran.store(true, Ordering::SeqCst);
    })
    .await
    .expect("a returned place admits the next request");
    assert!(ran.load(Ordering::SeqCst));
    assert!(publication.is_ok());
}

/// T-C2: class isolation. Operator rows are accepted while 10,000 unit rows are waiting.
#[test]
fn operator_rows_are_accepted_while_ten_thousand_unit_rows_wait() {
    let q = leaked(MAX_PENDING_AUDIT);
    for tag in 0..10_000u16 {
        let _held_or_queued: Offered = q.offer(row(AuditClass::Unit, tag));
    }
    assert_eq!(q.len(), MAX_PENDING_AUDIT - OPERATOR_AUDIT_ROOM);
    assert_eq!(
        q.held_len(),
        10_000 - (MAX_PENDING_AUDIT - OPERATOR_AUDIT_ROOM)
    );
    for at in 0..OPERATOR_AUDIT_ROOM {
        q.reserve()
            .expect("unit load never takes the operator's room")
            .fill(row(AuditClass::Operator, 20_000 + at as u16));
    }
    assert_eq!(q.len(), MAX_PENDING_AUDIT);
    let seen = drain_all(q);
    assert_eq!(seen.len(), 10_000 + OPERATOR_AUDIT_ROOM, "nothing lost");
    assert_eq!(
        seen.iter()
            .filter(|(class, _)| *class == AuditClass::Operator)
            .count(),
        OPERATOR_AUDIT_ROOM
    );
}

/// C.1: the only transfer that can refuse returns the exact original to its owner.
#[test]
fn a_refused_transfer_returns_the_exact_original() {
    let q = PendingAuditQueue::new(0);
    let refused = q
        .try_enqueue_original(row(AuditClass::Background, 7))
        .expect_err("no room");
    assert_eq!(tag_of(&refused.0), 7);
    assert_eq!(q.len(), 0);
}
