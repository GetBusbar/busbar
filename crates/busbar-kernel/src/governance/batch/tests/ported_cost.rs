// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PORTED from governance/tests/unit_checkpoint_cost_tests.rs (deleted at D2/D5).
//!
//! The source suite times a selected dispatch and a usage update of the running checkpoint; under
//! ruling (a) the selected money path is deleted, so its timings go with it. The one money-carrier
//! assertion it makes is kept: `b_checkpoint_usage_update_and_selected_dispatch` (cost_tests:176)
//! asserts the money a unit carries never copies its captured audit ("an update or a dispatch
//! shares it and allocates for what it changes"). On the cold path the carrier is the unit's
//! tail beside its line in the outbox item: carrying it, and reading a sealed range's tails back,
//! must allocate for the tail only, never a copy of the line, at the audit bound (1 MiB).

use std::sync::Arc;

use super::ported_support::*;
use crate::governance::batch::{decode_range, CellKey, MoneyTail, OutboxItem, Segment};

/// The captured-audit bound the source suite measured at (`partitions::MAX_AUDIT_BYTES`, which
/// moves at D5; restated here so this file outlives the move).
const AUDIT_BOUND: usize = 1024 * 1024;

/// The bytes this thread allocated while `f` ran.
fn allocated<T>(f: impl FnOnce() -> T) -> (T, u64) {
    crate::ThreadAllocated::reset();
    let out = f();
    (out, crate::ThreadAllocated::bytes())
}

/// A finished unit's tail on a three-bucket chain: one request, fractional widgets, dated gadgets.
fn unit_tail() -> MoneyTail {
    let mut cells: Vec<(CellKey, i128)> = Vec::new();
    for bucket in [KEY, BUCKET, POOL] {
        cells.push((cell(bucket, Segment::Requests), 1));
        cells.push((cell(bucket, unit(LANE, "widgets", None)), micros("1.5")));
        cells.push((cell(bucket, unit(LANE, "gadgets", era_a())), 1));
    }
    tail_of(&cells)
}

#[test]
fn carrying_a_unit_s_money_beside_its_line_never_copies_the_line() {
    let money = unit_tail();
    let mut encoded = Vec::new();
    money.encode_into(&mut encoded).expect("the tail encodes");
    for audit in [4 * 1024, AUDIT_BOUND] {
        let line: Arc<[u8]> = Arc::from(vec![b'a'; audit]);
        let at = line.as_ptr();
        let (item, bytes) =
            allocated(|| OutboxItem::line_with(Arc::clone(&line), &money).expect("carried"));
        assert!(
            bytes < AUDIT_BOUND as u64 / 16,
            "carrying the money of a unit with a {audit}-byte audit allocated {bytes} bytes"
        );
        assert_eq!(
            item.audit_line().map(|line| line.as_ptr()),
            Some(at),
            "the line is shared, never copied"
        );
        assert_eq!(
            item.tail()
                .expect("the tail rides beside the line")
                .as_bytes(),
            &encoded[..],
            "the tail's bytes do not depend on the audit's size ({audit} bytes)"
        );
    }
}

#[test]
fn reading_a_sealed_range_s_money_allocates_for_the_tails_only() {
    let money = unit_tail();
    let items: Vec<OutboxItem<Arc<[u8]>>> = (0..4)
        .map(|_| {
            OutboxItem::line_with(Arc::from(vec![b'a'; AUDIT_BOUND]), &money).expect("carried")
        })
        .collect();
    let (tails, bytes) = allocated(|| decode_range(&items, 0..4).expect("the range decodes"));
    assert_eq!(tails, vec![money; 4], "every unit's money, once, in order");
    assert!(
        bytes < AUDIT_BOUND as u64,
        "reading four units' money beside four {AUDIT_BOUND}-byte lines allocated {bytes} bytes"
    );
}
