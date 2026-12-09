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
    if q.reserve().is_ok() {
        effect = true;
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

/// T-C1, unit class (C.2 second bullet): a unit row is held IN ITS UNIT'S CUSTODY and handed to
/// the queue by the unit's retirement as a fifth join. While the queue refuses, the row stays
/// with the unit (the join does not hold, the unit is not retired); once room frees, the row
/// reaches the chain once, with the bytes it was written with.
#[tokio::test]
async fn a_unit_row_stays_in_its_units_custody_until_the_queue_takes_it() {
    let _guard = crate::persistence::undrained::ledger_test_guard().await;
    let hold = hold_admin_drain();
    assert_eq!(
        crate::persistence::undrained::fill_admin_queue(),
        MAX_PENDING_AUDIT - OPERATOR_AUDIT_ROOM
    );
    let mut rows = UnitAuditRows::default();
    rows.push(UnitAuditRow::new(
        "budget_overshoot",
        "unit:perf-1c-custody",
        "degraded",
        "key:custody",
    ));
    assert!(
        !rows.transfer(),
        "a full queue: the fifth join does not hold"
    );
    assert_eq!(rows.len(), 1, "the row stays in the unit's custody");
    drop(hold);
    flush_pending().await.expect("the queue drains");
    assert!(rows.transfer(), "room: the row reaches the queue");
    assert!(rows.is_empty());
    flush_pending().await.expect("the row is appended");
    assert_eq!(
        AUDIT_LOG
            .list_filtered(
                0,
                10,
                Some("budget_overshoot"),
                Some("unit:perf-1c-custody")
            )
            .len(),
        1,
        "exactly once"
    );
}

/// A unit removed by any path but its retirement never takes its rows with it.
#[test]
fn unit_rows_dropped_with_their_unit_are_held_by_the_queue() {
    let mut rows = UnitAuditRows::default();
    rows.push(UnitAuditRow::new(
        "budget_overshoot",
        "unit:dropped",
        "degraded",
        "key:k",
    ));
    drop(rows);
    let named = |p: &PendingAudit| {
        p.suffix
            .windows(b"unit:dropped".len())
            .any(|w| w == b"unit:dropped")
    };
    let q = PENDING_AUDIT.lock_rows();
    let in_queue = q.queued.iter().any(named) || q.held.iter().any(named);
    drop(q);
    let in_chain = !AUDIT_LOG
        .list_filtered(0, 10, None, Some("unit:dropped"))
        .is_empty();
    assert!(in_queue || in_chain, "the queue took the row");
}

/// C1-AUDIT-ACTIONS (designer 2, point 1): a row queued on a thread with no runtime (the plugin
/// watchdog's `plugin.health`, cause `hung`) starts no drain of its own. It is not left in memory
/// until some later row is written: the core flusher's tick (`drain_queued_audit`, once per
/// `advanced.usage_flush_interval_ms` and in its stop pass) drains it, whatever thread queued it.
#[tokio::test]
async fn a_row_queued_from_a_non_runtime_thread_is_written_within_one_flush_interval() {
    let _guard = crate::persistence::undrained::ledger_test_guard().await;
    const RESOURCE: &str = "plane:c1-watchdog-row";
    std::thread::spawn(|| {
        crate::audit::events::engine_event(crate::audit::events::plugin_health(
            "plane",
            "c1-watchdog-row",
            "quarantined",
            "hung",
        ));
    })
    .join()
    .expect("the watchdog-like thread returns");
    let interval =
        std::time::Duration::from_millis(crate::limits::usage_flush_interval_ms().clamp(1, 1_000));
    // The flusher's tick, on the runtime.
    drain_queued_audit();
    let deadline = tokio::time::Instant::now() + interval;
    let written = loop {
        let rows = AUDIT_LOG
            .list_filtered(0, 10, Some("plugin.health"), Some(RESOURCE))
            .len();
        if rows > 0 || tokio::time::Instant::now() >= deadline {
            break rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    assert_eq!(
        written, 1,
        "the row queued off the runtime is written by the flusher's next tick, within {interval:?}"
    );
}

/// THE UNIT ID IS THE REQUEST ID (ADMIN-API-1.6 §3.4 C5): a row a unit keeps is sealed under
/// scheme 4 with the id its root stamped, so the admin read joins a plane's refusal row
/// (`egress.unrepresentable`) to the unit whose record carries the same id. Before, the row was
/// sealed in the five-field form and read back with no request id (xdialect check 4).
#[test]
fn a_unit_row_is_sealed_with_its_units_request_id() {
    let row = UnitAuditRow::new(
        "egress.unrepresentable",
        "unit:row-id",
        "rejected",
        "key:row-id",
    )
    .of_unit(Some("node-a.boot-1.42".to_string()));
    let parsed = parse_suffix_entry(&row.original().suffix);
    assert_eq!(parsed.scheme, crate::audit_ring::AUDIT_SCHEME_ROW4);
    assert_eq!(parsed.row.action, "egress.unrepresentable");
    assert_eq!(parsed.row.resource, "unit:row-id");
    assert_eq!(parsed.row.outcome, "rejected");
    assert_eq!(parsed.row.principal, "key:row-id");
    assert_eq!(parsed.row.request_id.as_deref(), Some("node-a.boot-1.42"));

    let unstamped = UnitAuditRow::new("budget_overshoot", "unit:row-id", "degraded", "key:k");
    let parsed = parse_suffix_entry(&unstamped.original().suffix);
    assert_eq!(
        parsed.row.request_id, None,
        "no node sealed the unit: no id"
    );
}

/// LIM-AUDIT_RETRY_AFTER_S: an operator refused for want of an audit place is told to retry after
/// exactly 1 second; the last free place is still granted.
#[test]
fn audit_retry_after_s_fires_at_its_published_value() {
    assert_eq!(AUDIT_RETRY_AFTER_S, 1);
    let q = leaked(8);
    let places: Vec<AuditPlace> = (0..8 / 4)
        .map(|_| q.reserve().expect("a free operator place is granted"))
        .collect();
    let refused = q
        .reserve()
        .err()
        .expect("no operator place is left: refused");
    assert_eq!(
        refused.retry_after_s, 1,
        "the 503 audit_unavailable answer says Retry-After: 1"
    );
    drop(places);
    drop(q.reserve().expect("a returned place admits the next one"));
}

/// LIM-HELD_AUDIT_BYTES_BOUND: held unit rows of exactly 8 MiB still admit new data-path units; one
/// byte more and the data path is backpressured (`GatewayFull` at admission).
#[tokio::test]
async fn held_audit_bytes_bound_admits_n_and_refuses_n_plus_one() {
    assert_eq!(HELD_AUDIT_BYTES_BOUND, 8_388_608);
    let _guard = crate::persistence::undrained::ledger_test_guard().await;
    let hold = hold_admin_drain();
    crate::persistence::undrained::fill_admin_queue();
    let base = PENDING_AUDIT.held_bytes.load(Ordering::Relaxed);
    assert!(base < 8_388_608, "the test starts under the bound: {base}");
    let mut exact = row(AuditClass::Unit, 0);
    exact.suffix = vec![0; 8_388_608 - base];
    let mut one_more = row(AuditClass::Unit, 1);
    one_more.suffix = vec![0; 1];

    assert_eq!(PENDING_AUDIT.offer(exact), Offered::Held);
    let at_bound = PENDING_AUDIT.held_bytes.load(Ordering::Relaxed);
    let at_bound_backpressured = audit_backpressured();
    assert_eq!(PENDING_AUDIT.offer(one_more), Offered::Held);
    let past_bound = PENDING_AUDIT.held_bytes.load(Ordering::Relaxed);
    let past_bound_backpressured = audit_backpressured();

    // Give back the two rows this test held before anything else reads the bound.
    {
        let mut q = PENDING_AUDIT.lock_rows();
        let taken: usize = (0..2)
            .filter_map(|_| q.held.pop_back())
            .map(|p| p.suffix.len())
            .sum();
        q.held_bytes = q.held_bytes.saturating_sub(taken);
        PENDING_AUDIT
            .held_bytes
            .store(q.held_bytes, Ordering::Relaxed);
    }
    drop(hold);
    flush_pending().await.expect("the queue drains");

    assert_eq!(at_bound, 8_388_608);
    assert!(
        !at_bound_backpressured,
        "exactly 8,388,608 held bytes: new units are still admitted"
    );
    assert_eq!(past_bound, 8_388_609);
    assert!(
        past_bound_backpressured,
        "8,388,609 held bytes: new units are refused at admission"
    );
}

/// LIM-PASS_JOIN_CAP: a background pass joins one busy send for at most exactly 1 second; the
/// deadline less its send room binds only when it is sooner.
#[test]
fn pass_join_cap_is_exactly_its_published_value() {
    assert_eq!(PASS_JOIN_CAP, std::time::Duration::from_secs(1));
    let second = std::time::Duration::from_secs(1);
    let tick = std::time::Duration::from_nanos(1);
    let now = tokio::time::Instant::now();
    assert_eq!(
        JoinBound::Pass(now + std::time::Duration::from_secs(60)).until(now),
        now + second,
        "a far deadline: the join ends at exactly one second"
    );
    assert_eq!(
        JoinBound::Pass(now + second + PASS_SEND_ROOM).until(now),
        now + second,
        "the cap and the deadline meet at one second"
    );
    assert_eq!(
        JoinBound::Pass(now + second + PASS_SEND_ROOM - tick).until(now),
        now + second - tick,
        "one tick sooner the deadline binds, never past it"
    );
}
