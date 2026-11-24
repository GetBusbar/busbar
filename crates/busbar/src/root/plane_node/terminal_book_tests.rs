// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_kernel::limits::process_admission::ProcessAdmission;

fn budget(entries: u32, operator: u32) -> std::sync::Arc<ProcessAdmission> {
    let bytes = u32::try_from(Layout::new::<Entry>().size()).unwrap();
    ProcessAdmission::with_limits(
        0,
        bytes.checked_mul(entries).unwrap(),
        bytes.checked_mul(operator).unwrap(),
    )
}

/// The units the rooms of both classes hold, walked room by room: the count `len` keeps must match.
fn units_in_rooms(book: &TerminalBook) -> usize {
    book.data
        .entries
        .iter()
        .chain(book.operator.entries.iter())
        .filter(|room| room.unit.is_some())
        .count()
}

fn book(budget: &std::sync::Arc<ProcessAdmission>) -> TerminalBook {
    TerminalBook::new(
        budget.connection_storage(AdmissionClass::Data),
        budget.connection_storage(AdmissionClass::Operator),
    )
}

/// A book entry with no live owners (the test-only original state, nothing staged or funded).
fn unit(node: &super::super::Node) -> RetainedUnit {
    RetainedUnit {
        call: node.kernel.next_call(),
        state: super::super::RetainedState::Original {
            staged: None,
            receipt: None,
            credit: None,
        },
        queued: super::super::retire_queue::Queued::Out,
    }
}

#[test]
fn denial_before_first_backing_preserves_the_original_unit() {
    let node = super::super::Node::new();
    let budget = budget(2, 1);
    let data = budget.connection_storage(AdmissionClass::Data);
    let held = data.try_reserve(Layout::new::<Entry>().size()).unwrap();
    let mut book = book(&budget);
    let original = unit(&node);
    let call = original.call;
    let returned = book
        .insert(AdmissionClass::Data, UnitKey::new(1), original)
        .err()
        .unwrap();
    assert_eq!(returned.call, call);
    assert_eq!(book.len(), 0);
    assert_eq!(book.data.entries.capacity(), 0);
    assert!(book.data.credit.is_none());
    drop(held);
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(1), returned)
        .is_ok());
}

#[test]
fn replacement_needs_full_overlap_and_does_not_borrow_operator_reserve() {
    let node = super::super::Node::new();
    let budget = budget(4, 2);
    let mut book = book(&budget);
    let first = unit(&node);
    let call = first.call;
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(1), first)
        .is_ok());
    // Two-entry replacement plus the original one-entry allocation exceeds Data's two.
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(2), unit(&node))
        .is_err());
    assert_eq!(
        book.get(AdmissionClass::Data, UnitKey::new(1))
            .unwrap()
            .call,
        call
    );
    assert_eq!(book.data.entries.capacity(), 1);
    assert_eq!(
        book.data.credit.as_ref().unwrap().len(),
        Layout::new::<Entry>().size()
    );
    assert!(book
        .insert(AdmissionClass::Operator, UnitKey::new(3), unit(&node))
        .is_ok());
    assert_eq!(book.len(), 2);
    assert!(book
        .get(AdmissionClass::Operator, UnitKey::new(1))
        .is_none());
}

#[test]
fn growth_retains_spare_charge_until_backing_is_destroyed() {
    let node = super::super::Node::new();
    let budget = budget(12, 2);
    let data = budget.connection_storage(AdmissionClass::Data);
    let mut book = book(&budget);
    for key in [3, 1, 2] {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
    }
    let entry_bytes = Layout::new::<Entry>().size();
    assert_eq!(book.data.entries.capacity(), 4);
    assert_eq!(book.data.credit.as_ref().unwrap().len(), 4 * entry_bytes);
    assert!(book.remove(AdmissionClass::Data, UnitKey::new(2)).is_some());
    assert_eq!(book.data.credit.as_ref().unwrap().len(), 4 * entry_bytes);
    let remainder = data.try_reserve(6 * entry_bytes).unwrap();
    assert!(data.try_reserve(1).is_err());
    drop(remainder);
    assert!(book.remove(AdmissionClass::Data, UnitKey::new(1)).is_some());
    assert!(book.remove(AdmissionClass::Data, UnitKey::new(3)).is_some());
    assert_eq!(book.data.entries.capacity(), 0);
    assert!(book.data.credit.is_none());
    assert!(data.try_reserve(10 * entry_bytes).is_ok());
}

#[test]
fn duplicate_key_cannot_create_a_second_owner_in_another_class() {
    let node = super::super::Node::new();
    let budget = budget(8, 4);
    let mut book = book(&budget);
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(7), unit(&node))
        .is_ok());
    let duplicate = unit(&node);
    let call = duplicate.call;
    let returned = book
        .insert(AdmissionClass::Operator, UnitKey::new(7), duplicate)
        .err()
        .unwrap();
    assert_eq!(returned.call, call);
    assert_eq!(book.operator.entries.capacity(), 0);
    assert_eq!(book.len(), 1);
}

#[test]
fn finite_horizon_finishes_despite_arrivals_and_removed_endpoint() {
    let node = super::super::Node::new();
    let budget = budget(64, 32);
    let mut book = book(&budget);
    for (class, key) in [
        (AdmissionClass::Data, 2),
        (AdmissionClass::Operator, 3),
        (AdmissionClass::Data, 5),
    ] {
        assert!(book.insert(class, UnitKey::new(key), unit(&node)).is_ok());
    }
    let upper = book.max_key();
    assert_eq!(upper, 5);
    assert_eq!(
        book.next(None, upper),
        Some((AdmissionClass::Data, UnitKey::new(2)))
    );
    assert!(book.remove(AdmissionClass::Data, UnitKey::new(5)).is_some());
    for key in 6..16 {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
    }
    assert_eq!(
        book.next(Some(2), upper),
        Some((AdmissionClass::Operator, UnitKey::new(3)))
    );
    assert!(book.next(Some(3), upper).is_none());
    assert!(book.next(Some(u64::MAX), u64::MAX).is_none());
    assert!(book.next(None, 0).is_none());
    assert_eq!(units_in_rooms(&book), book.len());
}

#[test]
fn destruction_returns_both_original_backing_credits() {
    let node = super::super::Node::new();
    let budget = budget(8, 4);
    let data = budget.connection_storage(AdmissionClass::Data);
    let operator = budget.connection_storage(AdmissionClass::Operator);
    let mut book = book(&budget);
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(1), unit(&node))
        .is_ok());
    assert!(book
        .insert(AdmissionClass::Operator, UnitKey::new(2), unit(&node))
        .is_ok());
    drop(book);
    let bytes = Layout::new::<Entry>().size();
    let data_all = data.try_reserve(4 * bytes).unwrap();
    let operator_all = operator.try_reserve(4 * bytes).unwrap();
    assert!(operator.try_reserve(1).is_err());
    drop((data_all, operator_all));
}

/// Taking one unit's custody out moves no other unit's: the units after it stay where they are
/// (no shift of the table), and the backing and its exact charge are unchanged.
#[test]
fn removal_moves_no_other_custody_and_keeps_the_exact_charge() {
    let node = super::super::Node::new();
    let budget = budget(8, 2);
    let mut book = book(&budget);
    for key in 1..=4 {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
    }
    let entry_bytes = Layout::new::<Entry>().size();
    let at = |book: &TerminalBook, key: u64| {
        std::ptr::from_ref(book.get(AdmissionClass::Data, UnitKey::new(key)).unwrap())
    };
    let (third, last) = (at(&book, 3), at(&book, 4));
    // The front, then one inside the table.
    assert!(book.remove(AdmissionClass::Data, UnitKey::new(1)).is_some());
    assert!(book.remove(AdmissionClass::Data, UnitKey::new(2)).is_some());
    assert_eq!(at(&book, 3), third, "the front's removal shifted a unit");
    assert_eq!(at(&book, 4), last, "the front's removal shifted a unit");
    assert!(book.get(AdmissionClass::Data, UnitKey::new(1)).is_none());
    assert!(book.get(AdmissionClass::Data, UnitKey::new(2)).is_none());
    assert_eq!(book.len(), 2);
    assert_eq!(book.data.entries.capacity(), 4);
    assert_eq!(book.data.credit.as_ref().unwrap().len(), 4 * entry_bytes);
}

/// A full partition with a removed unit's room takes the next unit in that room when the account
/// has nothing more to give: no new charge, no refusal the old room would not have made.
#[test]
fn a_full_backing_takes_a_unit_into_a_removed_units_room_without_new_charge() {
    let node = super::super::Node::new();
    // Data is six entries: the growth to four overlaps two and four, then two are left over.
    let budget = budget(7, 1);
    let data = budget.connection_storage(AdmissionClass::Data);
    let mut book = book(&budget);
    for key in 1..=4 {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
    }
    let entry_bytes = Layout::new::<Entry>().size();
    assert_eq!(book.data.credit.as_ref().unwrap().len(), 4 * entry_bytes);
    let _rest = data.try_reserve(2 * entry_bytes).unwrap();
    assert!(data.try_reserve(1).is_err(), "the Data account is spent");
    // Inside the table: its room is taken by a later unit, never by a regrowth.
    assert!(book.remove(AdmissionClass::Data, UnitKey::new(2)).is_some());
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(5), unit(&node))
        .is_ok());
    assert_eq!(book.len(), 4);
    assert_eq!(book.data.entries.capacity(), 4);
    assert_eq!(book.data.credit.as_ref().unwrap().len(), 4 * entry_bytes);
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(6), unit(&node))
        .is_err());
    for key in [1, 3, 4, 5] {
        assert!(book.get(AdmissionClass::Data, UnitKey::new(key)).is_some());
    }
    assert_eq!(
        book.next(Some(1), 5),
        Some((AdmissionClass::Data, UnitKey::new(3)))
    );
}

/// Units ending in the order they arrived, the table full: every arrival takes the room the
/// oldest left, and the charge never moves off the four entries the account paid for.
#[test]
fn arrival_order_churn_at_capacity_never_charges_more() {
    let node = super::super::Node::new();
    let budget = budget(7, 1);
    let data = budget.connection_storage(AdmissionClass::Data);
    let mut book = book(&budget);
    for key in 1..=4 {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
    }
    let entry_bytes = Layout::new::<Entry>().size();
    // Nothing is left for a regrowth: every arrival must fit the four entries already paid for.
    let _rest = data.try_reserve(2 * entry_bytes).unwrap();
    for key in 5..=200 {
        assert!(book
            .remove(AdmissionClass::Data, UnitKey::new(key - 4))
            .is_some());
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
        assert_eq!(book.data.credit.as_ref().unwrap().len(), 4 * entry_bytes);
    }
    assert_eq!(book.len(), 4);
    assert_eq!(book.data.entries.capacity(), 4);
    assert_eq!(book.max_key(), 200);
    assert_eq!(
        book.next(None, 200),
        Some((AdmissionClass::Data, UnitKey::new(197)))
    );
}

/// A key whose unit was taken out may enter again; a page walk never yields a removed key, and
/// the last unit out returns the whole charge.
#[test]
fn a_removed_key_reenters_and_the_walk_skips_removed_keys() {
    let node = super::super::Node::new();
    let budget = budget(16, 2);
    let data = budget.connection_storage(AdmissionClass::Data);
    let mut book = book(&budget);
    for key in 1..=6 {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
    }
    for key in [2, 3, 5] {
        assert!(book
            .remove(AdmissionClass::Data, UnitKey::new(key))
            .is_some());
        assert!(book
            .remove(AdmissionClass::Data, UnitKey::new(key))
            .is_none());
    }
    let mut walked = Vec::new();
    let mut last = None;
    while let Some((_, key)) = book.next(last, 6) {
        walked.push(key.get());
        last = Some(key.get());
    }
    assert_eq!(walked, [1, 4, 6]);
    assert_eq!(units_in_rooms(&book), 3);
    let again = unit(&node);
    let call = again.call;
    assert!(book
        .insert(AdmissionClass::Data, UnitKey::new(3), again)
        .is_ok());
    assert_eq!(
        book.get(AdmissionClass::Data, UnitKey::new(3))
            .unwrap()
            .call,
        call
    );
    assert_eq!(book.len(), 4);
    for key in [1, 3, 4, 6] {
        assert!(book
            .remove(AdmissionClass::Data, UnitKey::new(key))
            .is_some());
    }
    assert_eq!(book.len(), 0);
    assert_eq!(book.data.entries.capacity(), 0);
    assert!(book.data.credit.is_none());
    assert!(data.try_reserve(14 * Layout::new::<Entry>().size()).is_ok());
}

/// Explicit remote qualification, not a correctness timing assertion. Uses the
/// actual final RetainedUnit layout and production process byte limits.
#[test]
#[ignore = "run explicitly on the pinned CI runner for terminal book cost qualification"]
fn terminal_book_saturated_cost() {
    use std::time::Instant;

    let node = super::super::Node::new();
    let budget = ProcessAdmission::new(0);
    let mut book = book(&budget);
    let started = Instant::now();
    let mut key = 2u64;
    while book
        .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
        .is_ok()
    {
        key = key.checked_add(2).unwrap();
    }
    let fill = started.elapsed();
    let population = book.len();
    assert!(population >= 64);
    let backing = book.data.credit.as_ref().unwrap().len();
    let upper = book.max_key();
    let started = Instant::now();
    let mut last = None;
    for _ in 0..64 {
        let (_, next) = book.next(last, upper).unwrap();
        last = Some(std::hint::black_box(next.get()));
    }
    let scan = started.elapsed();
    let started = Instant::now();
    for removed in (2..=128).step_by(2) {
        assert!(book
            .remove(AdmissionClass::Data, UnitKey::new(removed))
            .is_some());
    }
    let remove = started.elapsed();
    let started = Instant::now();
    for inserted in (1..128).step_by(2) {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(inserted), unit(&node))
            .is_ok());
    }
    let insert = started.elapsed();
    let data_limit = usize::try_from(
        busbar_kernel::limits::process_admission::BODY_BYTES
            - busbar_kernel::limits::process_admission::OPERATOR_BODY_BYTES,
    )
    .unwrap();
    let _saturated_data = budget
        .connection_storage(AdmissionClass::Data)
        .try_reserve(data_limit - backing)
        .unwrap();
    let started = Instant::now();
    assert!(book
        .insert(AdmissionClass::Operator, UnitKey::new(key), unit(&node))
        .is_ok());
    let operator = started.elapsed();
    eprintln!(
        "terminal_book entry_bytes={} population={population} backing_bytes={backing} fill={fill:?} scan64={scan:?} remove_front64={remove:?} insert_front64={insert:?} operator_insert={operator:?}",
        Layout::new::<Entry>().size(),
    );
}

fn install_reserved(
    node: &super::super::Node,
    class: AdmissionClass,
    keys: std::ops::RangeInclusive<u64>,
) {
    let mut book = node
        .lost
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let book = book.as_mut().expect("fixture Node binds its terminal book");
    for key in keys {
        assert!(book.insert(class, UnitKey::new(key), unit(node)).is_ok());
    }
}

/// The adopted bound: one native pulse examines at most 64 candidates, irrelevant legacy
/// entries included, and resumes from its cursor instead of rescanning the book.
#[tokio::test]
async fn native_pulse_examines_at_most_64_candidates() {
    let node = super::super::Node::new();
    install_reserved(&node, AdmissionClass::Data, 1..=100);
    let mut cursor = None;
    assert_eq!(node.drive_native(&mut cursor).await, 0);
    assert_eq!(
        cursor,
        Some(64),
        "the pulse stopped after 64 examined entries"
    );
    assert_eq!(node.drive_native(&mut cursor).await, 0);
    assert_eq!(
        cursor, None,
        "the remaining 36 completed the finite horizon"
    );
    assert_eq!(
        node.terminal_pending(),
        100,
        "a pulse never removes legacy custody"
    );
}

/// Absent process storage binding refuses a new unit before any effect; no default account.
#[test]
fn unbound_terminal_storage_refuses_before_effects() {
    let node = super::super::Node::new();
    *node
        .lost
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    let call = node.kernel.next_call();
    assert!(node
        .reserve_terminal(AdmissionClass::Data, UnitKey::new(1), call)
        .is_none());
    assert_eq!(node.terminal_pending(), 0);
}

/// Data saturation cannot consume the protected Operator reserve through the Node.
#[test]
fn saturated_data_terminal_storage_keeps_operator_reservations() {
    let node = super::super::Node::new();
    let process = budget(4, 2);
    node.rebind_terminal_storage(&process);
    let data = process.connection_storage(AdmissionClass::Data);
    let _held = data.try_reserve(2 * Layout::new::<Entry>().size()).unwrap();
    assert!(node
        .reserve_terminal(
            AdmissionClass::Data,
            UnitKey::new(1),
            node.kernel.next_call()
        )
        .is_none());
    let operator = node
        .reserve_terminal(
            AdmissionClass::Operator,
            UnitKey::new(2),
            node.kernel.next_call(),
        )
        .expect("the Operator reserve remains available");
    drop(operator);
}

#[test]
fn a_live_partition_releases_its_peak_backing_after_a_burst() {
    let node = super::super::Node::new();
    let account = budget(128, 1);
    let mut book = book(&account);
    for key in 1..=32 {
        assert!(book
            .insert(AdmissionClass::Data, UnitKey::new(key), unit(&node))
            .is_ok());
    }
    for key in 1..=28 {
        assert!(book
            .remove(AdmissionClass::Data, UnitKey::new(key))
            .is_some());
    }
    assert_eq!(book.len(), 4);
    assert_eq!(book.data.entries.capacity(), 8);
    assert_eq!(
        book.data.credit.as_ref().unwrap().len(),
        8 * Layout::new::<Entry>().size()
    );
    for key in 29..=32 {
        assert!(book.data.holds(UnitKey::new(key)));
    }
}

#[tokio::test]
async fn a_pulse_resumes_only_through_its_original_horizon() {
    let node = super::super::Node::new();
    install_reserved(&node, AdmissionClass::Data, 1..=100);
    let mut cursor = None;
    node.drive_native_through(&mut cursor, 64).await;
    assert_eq!(cursor, Some(64));
    node.drive_native_through(&mut cursor, 64).await;
    assert!(cursor.is_none());
    assert_eq!(node.terminal_pending(), 100);
}
