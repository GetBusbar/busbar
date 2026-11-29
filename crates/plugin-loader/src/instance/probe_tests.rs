// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N6: the recovery probe. When an open instance's cooldown has passed the watchdog sets
//! PROBE, and the next real call that wins one compare-and-swap enters; every other call stays refused until it
//! returns. Its success closes the instance; its failure reopens it with a longer cooldown. A store is never
//! probed by a request: the core flusher starts a background `clock` call instead.

use std::sync::atomic::AtomicUsize;

use busbar_plugin_sdk::fail::FaultReason;

use super::breaker_tests::record;
use super::health_sink_tests::reports_for;
use super::*;

/// An instance of `kind` its third malformed answer in a row has opened.
fn tripped(table: &Arc<SlotTable>, kind: KindCode, name: &str) -> SlotLease {
    set_health_sink(super::health_sink_tests::test_sink);
    let lease = table.alloc(record(kind, name), &[50_000; 64]);
    for _ in 0..3 {
        table.fault(lease.slot(), false, FaultReason::MissingFail);
    }
    assert_eq!(lease.cell().state(lease.epoch()), Some(SlotCell::OPEN));
    lease
}

/// Seconds from now to the instance's cooldown deadline.
fn cooldown_left(table: &SlotTable, lease: &SlotLease) -> u64 {
    table
        .breaker(lease.slot())
        .expect("leased")
        .cooldown_until
        .saturating_sub(unix_now())
}

#[test]
fn only_one_call_enters_while_probing() {
    let table = Arc::new(SlotTable::new());
    let lease = tripped(&table, KindCode::Hook, "n6-single");
    let (cell, epoch) = (Arc::clone(lease.cell()), lease.epoch());
    table.tend(unix_now());
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::OPEN),
        "inside the cooldown no call may enter"
    );
    table.tend(unix_now() + 3_600);
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::PROBE),
        "the cooldown passed: one call may enter"
    );
    let won = Arc::new(AtomicUsize::new(0));
    let callers: Vec<_> = (0..16)
        .map(|_| {
            let (cell, won) = (Arc::clone(&cell), Arc::clone(&won));
            std::thread::spawn(move || {
                // The call gate: one load, and only when it is not LIVE the one CAS.
                if cell.is_live(epoch) || cell.claim_probe(epoch) {
                    won.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    for caller in callers {
        caller.join().expect("a caller returns");
    }
    assert_eq!(
        won.load(Ordering::Relaxed),
        1,
        "exactly one call enters as the probe"
    );
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::OPEN),
        "while the probe is out every other call is refused"
    );
    table.tend(unix_now() + 7_200);
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::OPEN),
        "no second probe while one is out"
    );
    assert_eq!(
        table.breaker(lease.slot()).expect("leased").state,
        "probing"
    );
    table.settle_probe(lease.slot(), epoch, Probed::Served);
    assert!(lease.is_live(), "the probe answered: the instance closes");
    assert_eq!(
        reports_for("n6-single"),
        vec![
            ("hook", HealthState::Open, HealthCause::Fault),
            ("hook", HealthState::Probing, HealthCause::Cooldown),
            ("hook", HealthState::Closed, HealthCause::Probe),
        ]
    );
}

#[test]
fn a_successful_probe_closes_a_failed_one_reopens_with_a_longer_cooldown() {
    let table = Arc::new(SlotTable::new());
    let lease = tripped(&table, KindCode::Hook, "n6-ladder");
    let (cell, epoch) = (Arc::clone(lease.cell()), lease.epoch());
    let first = cooldown_left(&table, &lease);
    assert!(
        (13..=17).contains(&first),
        "a trip arms the base cooldown (15 s for a hook, within its jitter): {first} s"
    );

    // The probe's call breaks the grammar again: the instance reopens, one rung up the ladder.
    table.tend(unix_now() + 3_600);
    assert!(cell.claim_probe(epoch), "the probe is admitted");
    table.fault(lease.slot(), false, FaultReason::MissingFail);
    table.settle_probe(lease.slot(), epoch, Probed::Faulted);
    assert_eq!(cell.state(epoch), Some(SlotCell::OPEN));
    let second = cooldown_left(&table, &lease);
    assert!(
        second > first + 5,
        "a failed probe reopens with a longer cooldown: {second} s after {first} s"
    );

    // A probe whose call ended without a verdict (its caller's deadline) releases it: the next tick arms it again.
    table.tend(unix_now() + 3_600);
    assert!(cell.claim_probe(epoch));
    table.settle_probe(lease.slot(), epoch, Probed::NoVerdict);
    assert_eq!(cell.state(epoch), Some(SlotCell::OPEN));
    table.tend(unix_now() + 3_600);
    assert_eq!(cell.state(epoch), Some(SlotCell::PROBE));

    // The next probe answers: closed, and the ladder resets.
    assert!(cell.claim_probe(epoch));
    table.settle_probe(lease.slot(), epoch, Probed::Served);
    assert!(lease.is_live(), "a successful probe closes the instance");
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!((view.state, view.ok), ("closed", 1));
    assert_eq!(
        reports_for("n6-ladder")
            .iter()
            .map(|(_, state, cause)| (*state, *cause))
            .collect::<Vec<_>>(),
        vec![
            (HealthState::Open, HealthCause::Fault),
            (HealthState::Probing, HealthCause::Cooldown),
            (HealthState::Open, HealthCause::Fault),
            (HealthState::Probing, HealthCause::Cooldown),
            (HealthState::Probing, HealthCause::Cooldown),
            (HealthState::Closed, HealthCause::Probe),
        ],
        "one row per transition; a released probe is no transition, its re-arming is"
    );
}

#[test]
fn a_store_is_probed_by_the_flusher_never_by_a_request() {
    let table = Arc::new(SlotTable::new());
    let lease = tripped(&table, KindCode::Store, "n6-store");
    let (cell, epoch) = (Arc::clone(lease.cell()), lease.epoch());
    let answers = Arc::new(Mutex::new(vec![Probed::Failed, Probed::Answered]));
    let probes = Arc::new(AtomicUsize::new(0));
    let prober: StoreProber = {
        let (answers, probes) = (Arc::clone(&answers), Arc::clone(&probes));
        Arc::new(move || -> ProbeFuture {
            probes.fetch_add(1, Ordering::Relaxed);
            let answer = answers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(0);
            Box::pin(async move { answer })
        })
    };
    table.register_store_prober(lease.slot(), epoch, prober);
    let first = cooldown_left(&table, &lease);
    assert!(
        first <= 3,
        "a store's base cooldown is 2 s (within its jitter): {first} s"
    );

    table.tend(unix_now() + 3_600);
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::OPEN),
        "no request is a store's probe: the word never shows PROBE"
    );
    assert!(!cell.claim_probe(epoch));

    // The flusher's tick: the clock probe fails, the store reopens a rung up.
    let run = |now: u64| {
        for (slot, epoch, prober) in table.store_probes_due(now) {
            let probed = futures::executor::block_on(prober());
            table.settle_probe(slot, epoch, probed);
        }
    };
    run(unix_now() + 3_600);
    assert_eq!(probes.load(Ordering::Relaxed), 1);
    assert_eq!(cell.state(epoch), Some(SlotCell::OPEN));
    assert!(
        cooldown_left(&table, &lease) >= 2,
        "the failed clock probe reopened the store with a cooldown"
    );
    run(unix_now());
    assert_eq!(
        probes.load(Ordering::Relaxed),
        1,
        "inside the cooldown the flusher starts no probe"
    );
    run(unix_now() + 3_600);
    assert_eq!(probes.load(Ordering::Relaxed), 2);
    assert!(
        lease.is_live(),
        "the clock probe answered: the store closes"
    );
    assert_eq!(
        table.breaker(lease.slot()).expect("leased").ok,
        0,
        "a health probe's success is no served answer"
    );
    assert_eq!(
        reports_for("n6-store")
            .iter()
            .map(|(_, state, cause)| (*state, *cause))
            .collect::<Vec<_>>(),
        vec![
            (HealthState::Open, HealthCause::Fault),
            (HealthState::Probing, HealthCause::Cooldown),
            (HealthState::Open, HealthCause::Probe),
            (HealthState::Probing, HealthCause::Cooldown),
            (HealthState::Closed, HealthCause::Probe),
        ]
    );
}

/// Designer 2A-sec-B M1 (b): a recovery probe answered malformed is a failed probe. Its answer closes nothing; its
/// judge's refusal reopens the instance one rung up the ladder, and no later tick closes it.
#[test]
fn a_probe_answered_malformed_reopens_one_rung_up_and_never_closes() {
    let table = Arc::new(SlotTable::new());
    let lease = tripped(&table, KindCode::Hook, "m1-probe");
    let (cell, epoch) = (Arc::clone(lease.cell()), lease.epoch());
    let first = cooldown_left(&table, &lease);
    table.tend(unix_now() + 3_600);
    assert!(cell.claim_probe(epoch), "the probe is admitted");
    table.answered(lease.slot(), epoch, false);
    table.refused(lease.slot(), FaultReason::MissingFail);
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::OPEN),
        "a probe answered malformed closes nothing"
    );
    let second = cooldown_left(&table, &lease);
    assert!(
        second > first + 5,
        "the refused probe reopened with a longer cooldown: {second} s after {first} s"
    );
    table.tend(unix_now());
    table.tend(unix_now());
    assert_eq!(cell.state(epoch), Some(SlotCell::OPEN), "no tick closes it");
    assert_eq!(
        reports_for("m1-probe")
            .iter()
            .map(|(_, state, cause)| (*state, *cause))
            .collect::<Vec<_>>(),
        vec![
            (HealthState::Open, HealthCause::Fault),
            (HealthState::Probing, HealthCause::Cooldown),
            (HealthState::Open, HealthCause::Fault),
        ],
        "never a closed row"
    );
}

/// M1: a probe whose answer no judge refused closes the instance at the watchdog's second tick after it.
#[test]
fn a_probe_answer_no_judge_refused_closes_the_instance() {
    let table = Arc::new(SlotTable::new());
    let lease = tripped(&table, KindCode::Hook, "m1-probe-ok");
    let (cell, epoch) = (Arc::clone(lease.cell()), lease.epoch());
    table.tend(unix_now() + 3_600);
    assert!(cell.claim_probe(epoch));
    table.answered(lease.slot(), epoch, false);
    table.tend(unix_now());
    table.tend(unix_now());
    assert!(lease.is_live(), "the accepted probe closed the instance");
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!((view.state, view.ok), ("closed", 1));
}

/// Designer 2A-sec-B M2: a probe whose call ended in a host fault nobody reported (`Fault(BadInstance)` from the
/// boundary crate's nesting bound or an empty driver step: no fault reached the slot table) is released, so the
/// watchdog's next tick arms it again; the instance never waits on an operator.
#[test]
fn a_probe_ended_by_an_unreported_host_fault_is_rearmed_on_the_next_tick() {
    let table = Arc::new(SlotTable::new());
    let lease = tripped(&table, KindCode::Hook, "m2-host-fault");
    let (cell, epoch) = (Arc::clone(lease.cell()), lease.epoch());
    table.tend(unix_now() + 3_600);
    assert!(cell.claim_probe(epoch), "the probe is admitted");
    table.settle_probe(lease.slot(), epoch, Probed::Faulted);
    assert_eq!(cell.state(epoch), Some(SlotCell::OPEN));
    table.tend(unix_now() + 3_600);
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::PROBE),
        "the next tick arms the probe again"
    );
}

/// Designer 2A-sec-B M3: a probe that ends with no verdict releases the probe IT won, never a later one. The first
/// probe's caller still waits when its instance reopens (a fault charged meanwhile) and a second probe is armed and
/// admitted; the first one's late no-verdict must leave the second out, or a third call would enter beside it.
#[test]
fn a_stale_probes_no_verdict_leaves_the_current_probe_out() {
    let table = Arc::new(SlotTable::new());
    let lease = tripped(&table, KindCode::Hook, "m3-stale");
    let (cell, epoch) = (Arc::clone(lease.cell()), lease.epoch());
    table.tend(unix_now() + 3_600);
    assert!(cell.claim_probe(epoch), "the first probe is admitted");
    let first = table.probe_won(lease.slot());
    table.fault(lease.slot(), false, FaultReason::MissingFail);
    assert_eq!(cell.state(epoch), Some(SlotCell::OPEN), "reopened");
    table.tend(unix_now() + 7_200);
    assert!(cell.claim_probe(epoch), "the second probe is admitted");
    let second = table.probe_won(lease.slot());
    assert_ne!(first, second, "each probe holds its own generation");
    table.settle_probe_won(lease.slot(), epoch, first, Probed::NoVerdict);
    table.tend(unix_now() + 10_800);
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::OPEN),
        "the first probe's late no-verdict released nothing: no third call may enter beside the second probe"
    );
    assert_eq!(
        table.breaker(lease.slot()).expect("leased").state,
        "probing"
    );
    table.settle_probe_won(lease.slot(), epoch, second, Probed::NoVerdict);
    table.tend(unix_now() + 10_800);
    assert_eq!(
        cell.state(epoch),
        Some(SlotCell::PROBE),
        "the second probe's own no-verdict releases it: the next tick arms a probe again"
    );
}
