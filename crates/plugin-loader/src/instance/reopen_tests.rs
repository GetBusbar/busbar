// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N10, as amended by designer 2A B3: the operator's reopen, by kind word and configured
//! instance name, applies to an OPEN instance only: it skips the rest of the cooldown, and it is audited (one
//! `reopened` transition; the verb's own row names the admin principal). It NEVER clears a STOPPED instance in
//! place: an integrity stop means the image answered with a forged or stale token, and the same image is not
//! trusted again on a word. STOPPED ends only with a new lease of a verified image: a restart, or a reload that
//! re-verifies and re-opens the instance. A restart opens every instance fresh, and the stop that caused it stays
//! in the audit log: nothing rewrites or removes it.

use busbar_plugin_abi::fail::FaultReason;

use super::breaker_tests::record;
use super::health_sink_tests::reports_for;
use super::*;

fn leased(table: &Arc<SlotTable>, name: &str) -> SlotLease {
    set_health_sink(super::health_sink_tests::test_sink);
    table.alloc(record(KindCode::Hook, name), &[50_000; 64])
}

fn stopped(table: &Arc<SlotTable>, name: &str) -> SlotLease {
    let lease = leased(table, name);
    table.fault(lease.slot(), false, FaultReason::BadToken);
    assert_eq!(lease.cell().state(lease.epoch()), Some(SlotCell::STOPPED));
    lease
}

#[test]
fn an_open_instance_reopens_by_verb() {
    let table = Arc::new(SlotTable::new());
    let lease = leased(&table, "n10-open");
    for _ in 0..3 {
        table.fault(lease.slot(), false, FaultReason::MissingFail);
    }
    assert_eq!(lease.cell().state(lease.epoch()), Some(SlotCell::OPEN));
    assert_eq!(
        table.reopen_named("plane", "n10-open"),
        Ok(Reopen::Unknown),
        "the kind is part of the name"
    );
    assert!(
        table.reopen_named("nonsense", "n10-open").is_err(),
        "a kind word that names no kind is refused"
    );
    assert_eq!(table.reopen_named("hook", "n10-open"), Ok(Reopen::Reopened));
    assert!(
        lease.cell().is_live(lease.epoch()),
        "the reopened instance serves the next call at once: the rest of the cooldown is skipped"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!(view.state, "closed");
    assert_eq!(view.last_reason, "fault", "the open's cause is kept");
    assert_eq!(
        reports_for("n10-open"),
        vec![
            ("hook", HealthState::Open, HealthCause::Fault),
            ("hook", HealthState::Reopened, HealthCause::Operator),
        ],
        "the reopen is audited: one row, the operator's"
    );
    assert_eq!(
        table.reopen_named("hook", "n10-open"),
        Ok(Reopen::NotOpen),
        "a live instance is not reopened again, and writes no row"
    );
    assert_eq!(reports_for("n10-open").len(), 2);
}

#[test]
fn a_stopped_instance_is_never_reopened_by_verb() {
    let table = Arc::new(SlotTable::new());
    let lease = stopped(&table, "n10-stopped");
    assert_eq!(
        table.reopen_named("hook", "n10-stopped"),
        Ok(Reopen::Stopped),
        "an integrity stop is refused: only a new lease of a verified image clears it"
    );
    assert_eq!(
        lease.cell().state(lease.epoch()),
        Some(SlotCell::STOPPED),
        "the refused reopen changed nothing"
    );
    assert_eq!(
        reports_for("n10-stopped"),
        vec![("hook", HealthState::Stopped, HealthCause::Integrity)],
        "a refused reopen writes no transition"
    );
}

#[test]
fn a_restart_opens_a_stopped_instance_and_the_stop_stays_in_the_audit_log() {
    let before = Arc::new(SlotTable::new());
    let old = stopped(&before, "n10-restart");
    drop(old);
    drop(before);
    // A restart: a new process's slot table leases the same configured instance fresh.
    let after = Arc::new(SlotTable::new());
    let fresh = after.alloc(record(KindCode::Hook, "n10-restart"), &[50_000; 64]);
    assert!(fresh.is_live(), "a start opens every instance fresh");
    let view = after.breaker(fresh.slot()).expect("leased");
    assert_eq!((view.state, view.err, view.trips), ("closed", 0, 0));
    assert_eq!(
        reports_for("n10-restart"),
        vec![("hook", HealthState::Stopped, HealthCause::Integrity)],
        "the stop stays in the audit log, and the start writes no row of its own"
    );
}
