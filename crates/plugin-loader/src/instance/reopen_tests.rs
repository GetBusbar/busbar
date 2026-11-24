// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N10: a STOPPED instance (integrity evidence) never recovers by itself. The operator's
//! reopen, by kind word and configured instance name, is the one way back while the node runs, and it is
//! audited (one `reopened` row). A restart opens every instance fresh, and the stop that caused it stays in the
//! audit log: nothing rewrites or removes it.

use busbar_plugin_abi::fail::FaultReason;

use super::breaker_tests::record;
use super::health_sink_tests::reports_for;
use super::*;

fn stopped(table: &Arc<SlotTable>, name: &str) -> SlotLease {
    set_health_sink(super::health_sink_tests::test_sink);
    let lease = table.alloc(record(KindCode::Hook, name), &[50_000; 64]);
    table.fault(lease.slot(), false, FaultReason::BadToken);
    assert_eq!(lease.cell().state(lease.epoch()), Some(SlotCell::STOPPED));
    lease
}

#[test]
fn a_stopped_instance_reopens_by_verb() {
    let table = Arc::new(SlotTable::new());
    let lease = stopped(&table, "n10-verb");
    assert_eq!(
        table.reopen_named("plane", "n10-verb"),
        Ok(Reopen::Unknown),
        "the kind is part of the name"
    );
    assert!(
        table.reopen_named("nonsense", "n10-verb").is_err(),
        "a kind word that names no kind is refused"
    );
    assert_eq!(table.reopen_named("hook", "n10-verb"), Ok(Reopen::Reopened));
    assert!(
        lease.is_live(),
        "the reopened instance serves the next call"
    );
    let view = table.breaker(lease.slot()).expect("leased");
    assert_eq!(view.state, "closed");
    assert_eq!(view.last_reason, "integrity", "the stop's cause is kept");
    assert_eq!(
        reports_for("n10-verb"),
        vec![
            ("hook", HealthState::Stopped, HealthCause::Integrity),
            ("hook", HealthState::Reopened, HealthCause::Operator),
        ],
        "the reopen is audited: one row, the operator's"
    );
    assert_eq!(
        table.reopen_named("hook", "n10-verb"),
        Ok(Reopen::NotStopped),
        "a live instance is not reopened again, and writes no row"
    );
    assert_eq!(reports_for("n10-verb").len(), 2);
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
