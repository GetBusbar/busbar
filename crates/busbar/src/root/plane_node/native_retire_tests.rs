// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The money join of a native entry's retirement: on the cold path an admitted entry leaves the
//! Node book once the batch holding its unit's money tail commits (the custody join of the
//! checkpoint acknowledgement and the FEE-DEBT r1 fee receipt is deleted, DEL6R D3), and a
//! retirement pass costs what changed, not what the book holds.

/// PERF-1 A (T-A2): a retirement pass costs what changed, not what the book holds. 10,000 units
/// are held, none of them able to retire (each live, its line not yet staged, as a stream or a
/// held session is): one pass of the control runtime's upkeep awaits nothing and takes at most 64
/// rounds of the book's lock, and retires nothing. A pass that swept the whole book took a lock
/// round per 64 held units every tick and every journal pulse, so its cost grew with the book.
#[tokio::test]
async fn a_retirement_pass_does_no_work_for_held_units_that_cannot_retire() {
    use std::sync::atomic::Ordering::Relaxed;

    use busbar_contract::UnitKey;
    use busbar_kernel::limits::process_admission::AdmissionClass;

    const HELD: u64 = 10_000;
    let node = super::super::Node::new();
    let held: Vec<_> = (1..=HELD)
        .map(|key| {
            node.reserve_terminal(
                AdmissionClass::Data,
                UnitKey::new(key),
                node.kernel.next_call(),
            )
            .expect("the fixture book holds the unit")
        })
        .collect();
    let (locks, awaits) = (
        node.retire_locks.load(Relaxed),
        node.retire_awaits.load(Relaxed),
    );
    assert_eq!(node.drive_retire().await, 0, "a held unit retired");
    let locks = node.retire_locks.load(Relaxed) - locks;
    let awaits = node.retire_awaits.load(Relaxed) - awaits;
    assert_eq!(
        awaits, 0,
        "one pass awaited {awaits} times over {HELD} units that cannot retire"
    );
    assert!(
        locks <= 64,
        "one pass took {locks} rounds of the book's lock over {HELD} units that cannot retire"
    );
    assert_eq!(node.terminal_pending(), held.len());
}

/// M10 SW-A3 (M10-SW-Q1 option 1): on the cold path an admitted native entry retires when the
/// batch holding its unit's money tail is COMMITTED. A tail handed to the outbox but not yet committed
/// keeps the entry installed, and once the batch commits nothing else holds it.
#[test]
fn on_the_cold_path_an_admitted_entry_retires_once_its_batch_commits() {
    use super::ColdMoneyJoin;
    assert!(
        !ColdMoneyJoin {
            admitted: true,
            tail_committed: false,
        }
        .complete(),
        "an admitted native entry retired before the batch holding its tail committed"
    );
    assert!(
        ColdMoneyJoin {
            admitted: true,
            tail_committed: true,
        }
        .complete(),
        "an admitted native entry whose batch committed was kept installed"
    );
    assert!(
        ColdMoneyJoin {
            admitted: false,
            tail_committed: false,
        }
        .complete(),
        "an entry that opened no money waited for a batch"
    );
}
