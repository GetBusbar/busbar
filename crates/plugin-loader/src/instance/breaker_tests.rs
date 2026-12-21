// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `SlotCell` state transitions, hang-open/close-on-return, and lock-free gate reads.

use std::sync::mpsc;
use std::time::Duration;

use busbar_plugin_sdk::host_side::watch::{enter, init, leave};

use super::*;
use crate::call::kinds;

// Allocate throwaway leases below this slot so parallel watchdog threads in the test binary do not collide.
const FAR_SLOT: u32 = 4_352;

pub(super) struct Entered;

impl Entered {
    pub(super) fn at(slot: u32, entry: u8) -> Entered {
        init();
        enter(slot, entry);
        Entered
    }
}

impl Drop for Entered {
    fn drop(&mut self) {
        leave();
    }
}

pub(super) fn record(kind: KindCode, name: &str) -> SlotRecord {
    SlotRecord {
        kind,
        name: Arc::from(name),
        scrub: Arc::new(Scrub::new()),
        errors: &ErrorBook::None,
        undeclared_warned: AtomicBool::new(false),
    }
}

pub(super) fn far_lease(
    table: &Arc<SlotTable>,
    kind: KindCode,
    name: &str,
) -> (SlotLease, Vec<SlotLease>) {
    let row = crate::watchdog::ceiling_row(&[], false)
        .expect("the default row")
        .row;
    let mut held = Vec::new();
    loop {
        let lease = table.alloc(record(kind, name), &row);
        if lease.slot() >= FAR_SLOT {
            return (lease, held);
        }
        held.push(lease);
    }
}

#[test]
fn a_hung_call_opens_and_the_returning_call_closes() {
    let table = Arc::new(SlotTable::new());
    let (lease, _held) = far_lease(&table, KindCode::Auth, "n4-hung");
    let epoch = lease.epoch();
    {
        let _verify = Entered::at(lease.slot(), kinds::auth::VERIFY);
        // 22 ticks at 100 ms exceeds the 2 s hard limit.
        for _ in 0..22 {
            crate::watchdog::scan_once(&table);
        }
        assert_eq!(
            lease.cell().state(epoch),
            Some(SlotCell::OPEN),
            "a call stuck past its hard limit opens the instance"
        );
        assert!(!lease.is_live(), "an open instance refuses every call");
        assert_eq!(table.hung_total(), 1, "counted once as a hang");
        crate::watchdog::scan_once(&table);
        assert_eq!(
            lease.cell().state(epoch),
            Some(SlotCell::OPEN),
            "while the call is still stuck the instance stays open"
        );
    }
    crate::watchdog::scan_once(&table);
    assert!(
        lease.is_live(),
        "the stuck call returning closes its instance at once"
    );
    let view = table
        .breaker(lease.slot())
        .expect("a leased slot has a breaker");
    assert_eq!(view.state, "closed");
    assert_eq!(view.last_reason, "hung");
}

#[test]
fn the_hot_path_reads_one_atomic_and_takes_no_lock() {
    assert_eq!(
        core::mem::size_of::<SlotCell>(),
        core::mem::size_of::<core::sync::atomic::AtomicU64>()
            + 64 * core::mem::size_of::<AtomicU32>(),
        "the gate's cell holds the state word and the ceiling row, nothing a transition locks"
    );
    let table = Arc::new(SlotTable::new());
    let lease = table.alloc(record(KindCode::Hook, "n4-gate"), &[50_000; 64]);
    let cell = Arc::clone(lease.cell());
    let epoch = lease.epoch();
    let held = table.hold_transitions();
    let (tx, rx) = mpsc::channel();
    let gate = {
        let cell = Arc::clone(&cell);
        std::thread::spawn(move || {
            let live = cell.is_live(epoch);
            assert!(cell.quarantine(epoch), "the test opens the word itself");
            let open = cell.is_live(epoch);
            let won = cell.shift(epoch, SlotCell::OPEN, SlotCell::PROBE) && cell.claim_probe(epoch);
            let second = cell.claim_probe(epoch);
            let _ = tx.send((live, open, won, second));
        })
    };
    let answered = rx.recv_timeout(Duration::from_secs(10));
    drop(held);
    gate.join().expect("the gate thread returns");
    assert_eq!(
        answered,
        Ok((true, false, true, false)),
        "the gate (one load) and the probe claim (one CAS) take no lock: a healthy call is admitted, an \
         open one refused, exactly one call wins a probe, while the table's transition lock is held"
    );
}

#[test]
fn a_stuck_call_returning_does_not_close_an_instance_reopened_since_its_hang() {
    let table = Arc::new(SlotTable::new());
    let (lease, _held) = far_lease(&table, KindCode::Auth, "m4-reopened");
    let epoch = lease.epoch();
    {
        let _verify = Entered::at(lease.slot(), kinds::auth::VERIFY);
        for _ in 0..22 {
            crate::watchdog::scan_once(&table);
        }
        assert_eq!(
            lease.cell().state(epoch),
            Some(SlotCell::OPEN),
            "the hang opens the instance"
        );
        table.tend(unix_now() + 3_600);
        assert!(
            lease.cell().claim_probe(epoch),
            "the cooldown passed while the call is still stuck: a probe enters"
        );
        table.fault(
            lease.slot(),
            false,
            busbar_plugin_sdk::fail::FaultReason::MissingFail,
        );
        assert_eq!(
            lease.cell().state(epoch),
            Some(SlotCell::OPEN),
            "the probe failed: reopened one rung up"
        );
    }
    crate::watchdog::scan_once(&table);
    assert_eq!(
        lease.cell().state(epoch),
        Some(SlotCell::OPEN),
        "the stuck call returned after a failed probe reopened the instance: it stays open"
    );
}

#[test]
fn every_breaker_state_has_its_own_gauge_value() {
    let view = |state: &'static str| BreakerView {
        kind: "hook",
        instance: Arc::from("gauge"),
        state,
        since: 0,
        cooldown_until: 0,
        ok: 0,
        err: 0,
        trips: 0,
        last_reason: "",
    };
    let gauges: Vec<u8> = ["closed", "probing", "open", "stopped", "closing"]
        .into_iter()
        .map(|state| view(state).gauge())
        .collect();
    assert_eq!(
        gauges,
        [0, 1, 2, 3, 4],
        "closed, probing, open, stopped, closing"
    );
}
