// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The money join of a native entry's retirement. An admitted entry leaves the Node book only
//! when its checkpoint removal is acknowledged and its whole fee target set has its receipt; and
//! once both hold it DOES leave. Before FEE-DEBT r1 produced the fee receipt the join was held
//! shut by a constant, so every admitted native unit stayed installed for the life of the process
//! and the shutdown drain reported it unresolved at its cut.

use super::MoneyJoin;

/// The defect: an admitted entry holding both receipts must retire.
#[test]
fn an_admitted_entry_with_its_checkpoint_and_fee_receipts_retires() {
    assert!(
        MoneyJoin {
            admitted: true,
            checkpoint_confirmed: true,
            fee_join_complete: true,
        }
        .complete(),
        "an admitted native entry whose checkpoint is confirmed and whose fee receipt is complete \
         was kept installed"
    );
}

/// Neither receipt stands in for the other, and nothing stands in for either.
#[test]
fn an_admitted_entry_missing_either_receipt_stays_installed() {
    for (checkpoint_confirmed, fee_join_complete) in [(false, false), (true, false), (false, true)]
    {
        assert!(
            !MoneyJoin {
                admitted: true,
                checkpoint_confirmed,
                fee_join_complete,
            }
            .complete(),
            "retired with checkpoint_confirmed={checkpoint_confirmed} \
             fee_join_complete={fee_join_complete}"
        );
    }
}

/// An entry refused before admission opened no money: it has no money join to wait for.
#[test]
fn an_entry_that_was_never_admitted_has_no_money_join() {
    assert!(MoneyJoin {
        admitted: false,
        checkpoint_confirmed: false,
        fee_join_complete: false,
    }
    .complete());
}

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
/// batch holding its unit's money tail is COMMITTED. Neither of today's receipts stands in for the
/// commit: a tail handed to the outbox but not yet committed keeps the entry installed, and once
/// the batch commits nothing else holds it. Dark: the flip wires `ColdMoneyJoin` in place of
/// `MoneyJoin` in `join_native`.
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
