// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-NESTED (ABI-MIN3-INTERFACE §14): Two OutBufs; a nested entry restores ACTIVE and the watchdog word.
//!
//! WBS rule 10: each arm is ignored for the task that lands the last piece it needs; that task writes
//! the arm's body and un-ignores it in its own MR (red first, then green).

use std::cell::RefCell;

use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::out_bufs::BufQueues;
use busbar_plugin_sdk::host_side::watch::{self, ENTRY_CANCEL, ENTRY_RESUME};

use crate::arena_rig as rig;

const OUTER: u32 = 0x00AB_0001;
const INNER: u32 = 0x00AB_0002;
/// The outer entry's ceiling: two scanner ticks (one tick is 100 ms).
const CEILING_US: u32 = 200_000;

type Report = (u32, u8, u64);

/// One scanner tick: the (slot, entry) of every word of this arm the scanner looked at, and the reports.
fn tick() -> (Vec<(u32, u8)>, Vec<Report>) {
    let seen = RefCell::new(Vec::new());
    let mut reports = Vec::new();
    watch::scan(
        |slot, entry| {
            if slot == OUTER || slot == INNER {
                seen.borrow_mut().push((slot, entry));
            }
            (if slot == OUTER { CEILING_US } else { 0 }, 1)
        },
        |slot, _epoch, entry, busy_ms| {
            if slot == OUTER || slot == INNER {
                reports.push((slot, entry, busy_ms));
            }
        },
    );
    (seen.into_inner(), reports)
}

/// An outer entry (a resume over its own pooled OutBuf) and a nested entry (a cancel over a second one) on one
/// thread, through the real `entry::guard`. While the nested entry runs, the owner and the watched word are its
/// own; when it returns, the outer entry's owner is back, the ACTIVE stack is as deep as before (exactly as many
/// further entries nest as before the nested one ran) and the scanner sees the outer word unchanged, sequence
/// included: its time keeps counting across the nested entry, so a two-tick ceiling is reported at the second tick
/// after first sight, not restarted. The outer OutBuf holds no byte of the nested entry. The watch table and its
/// scanner are process-wide, so the arm runs in its own process.
#[test]
fn a_nested_entry_restores_active_and_the_watchdog_word() {
    rig::own_process(
        "BUSBAR_C_NESTED_OWN_PROCESS",
        "c_nested::a_nested_entry_restores_active_and_the_watchdog_word",
        || rig::fresh(nested_arm),
    );
}

fn nested_arm() {
    watch::init();
    let mut outer_out = BufQueues::global().acquire(4096);
    entry::guard(OUTER, ENTRY_RESUME, &mut outer_out, |outer| {
        assert_eq!(watch::current_slot(), Some(OUTER));
        let room = rig::entries_that_fit(INNER, ENTRY_CANCEL);
        assert_eq!(
            room,
            busbar_plugin_sdk::ffi::host::DEPTH - 1,
            "one entry is ACTIVE"
        );

        // The scanner first sees the outer word; the nested entry runs between two ticks.
        let (seen, reports) = tick();
        assert_eq!(seen, [(OUTER, ENTRY_RESUME)]);
        assert!(reports.is_empty());
        let mut inner_out = BufQueues::global().acquire(4096);
        let ran = entry::guard(INNER, ENTRY_CANCEL, &mut inner_out, |inner| {
            assert_eq!(watch::current_slot(), Some(INNER), "the nested owner");
            assert!(inner.is_empty());
            rig::entries_that_fit(INNER, ENTRY_CANCEL)
        });
        assert_eq!(
            ran,
            Some(room - 1),
            "the nested entry is ACTIVE above the outer one"
        );
        assert_eq!(
            watch::current_slot(),
            Some(OUTER),
            "the outer owner is back"
        );
        assert_eq!(
            rig::entries_that_fit(INNER, ENTRY_CANCEL),
            room,
            "ACTIVE is restored"
        );
        assert!(
            outer.is_empty(),
            "the outer OutBuf holds nothing of the nested entry"
        );
        let (seen, reports) = tick();
        assert_eq!(seen, [(OUTER, ENTRY_RESUME)], "the outer word is back");
        assert!(reports.is_empty(), "one tick since first sight");
        let (_, reports) = tick();
        assert_eq!(
            reports,
            [(OUTER, ENTRY_RESUME, 200)],
            "the outer word kept its sequence: its time kept counting across the nested entry"
        );

        // While a nested entry runs, the scanner sees its word; after it, the outer word again.
        let seen_inside = entry::guard(INNER, ENTRY_CANCEL, &mut inner_out, |_| tick().0);
        assert_eq!(seen_inside, Some(vec![(INNER, ENTRY_CANCEL)]));
        assert_eq!(tick().0, [(OUTER, ENTRY_RESUME)]);
    })
    .expect("the outer entry");
    assert_eq!(watch::current_slot(), None);
    assert!(tick().0.is_empty(), "idle after the outer entry");
}
