// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 N4: the state word LIVE / OPEN / PROBE / STOPPED mirrors one breaker cell per
//! instance. A call that has not returned at its hard limit (the larger of 20 x its ceiling and 2 s) opens the
//! instance; the stuck call returning closes it at once (the watchdog's next tick). The call gate stays one
//! atomic load: the cell the gate reads holds the word and the ceiling row only, and a gate answers while every
//! lock a transition takes is held.

use std::sync::mpsc;
use std::time::Duration;

use busbar_plugin_sdk::host_side::watch::{enter, init, leave};

use super::*;
use crate::call::kinds;

/// Slots below this are held by throwaway leases, so the case's word carries a slot no other registry of
/// this test binary allocates (slots are dense from 0) and no other watchdog thread's table answers for it.
const FAR_SLOT: u32 = 4_352;

/// Leaves the entry on drop, so a failed assertion cannot leave this thread's word busy.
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

/// An instance of `kind` whose row takes the default method ceilings (50 ms), leased at `FAR_SLOT` or above.
/// The throwaway leases come back too.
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
        // First sight, then 21 ticks of 100 ms: 2.1 s busy, past the 2 s hard limit of a 50 ms ceiling.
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
    // The stuck call returned: the next tick closes the instance, before any cooldown passes.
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
    // What the call gate reads is the slot cell, and the slot cell is the state word and the ceiling row:
    // no lock, no breaker cell, no clock.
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
    // Every lock a breaker transition takes is the table's: hold it, and the gate still answers.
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

/// Designer 2A-sec-B M4: the stuck call returning closes only the opening its hang made. When a later probe failed
/// and reopened the instance meanwhile, the return closes nothing: the instance waits out its new cooldown.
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

/// `busbar_plugin_breaker_state` gives every state `breaker()` states its own documented value: `closing` (the
/// lease is being released) is not exported as `open`.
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
