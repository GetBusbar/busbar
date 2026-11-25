// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The bounded types hold their bounds, and the constants are the design's numbers.

use busbar_contract::bounded::{
    BoundedVec, FactValue, Facts, Labels, SlabBytes, MAX_KEYS, MAX_LEGS, MAX_LEG_REPLIES,
    MAX_NEEDMORE_FRAMES, MAX_RECORD_BYTES, MAX_SESSION_UPSTREAMS, MAX_USAGE_LINES,
    SCRATCH_BASE_BYTES,
};
use busbar_contract::kinds::RecordBytes;

/// Every pinned number is the number the design pins.
#[test]
fn the_constants_are_the_designs_numbers() {
    assert_eq!(MAX_KEYS, 32);
    assert_eq!(MAX_USAGE_LINES, 16);
    assert_eq!(MAX_RECORD_BYTES, 512);
    assert_eq!(MAX_NEEDMORE_FRAMES, 256);
    assert_eq!(MAX_SESSION_UPSTREAMS, 8);
    assert_eq!(MAX_LEGS, 8);
    assert_eq!(MAX_LEG_REPLIES, 2);
    assert_eq!(SCRATCH_BASE_BYTES, 4 * 1024);
}

/// A fact map refuses the thirty-third distinct key and keeps the thirty-two it has.
#[test]
fn a_fact_map_refuses_past_its_key_ceiling() {
    let keys: Vec<String> = (0..=MAX_KEYS).map(|i| format!("key-{i}")).collect();
    let mut facts = Facts::new();
    for key in keys.iter().take(MAX_KEYS) {
        facts
            .set(key.as_str(), FactValue::Int(1))
            .expect("a key inside the ceiling is accepted");
    }
    assert_eq!(facts.len(), MAX_KEYS);

    let refused = facts.set(keys[MAX_KEYS].as_str(), FactValue::Int(1));
    assert!(refused.is_err(), "the map accepted a key past its ceiling");
    assert_eq!(facts.len(), MAX_KEYS, "a refused write changed the map");
}

/// Writing a key twice replaces it rather than consuming a second slot.
#[test]
fn a_fact_map_is_last_write_wins() {
    let mut facts = Facts::new();
    facts
        .set("lane", FactValue::Str("first"))
        .expect("accepted");
    facts
        .set("lane", FactValue::Str("second"))
        .expect("accepted");
    assert_eq!(facts.len(), 1);
    assert_eq!(facts.get("lane"), Some(FactValue::Str("second")));
}

/// Updating an existing key of a full map succeeds: the ceiling bounds distinct keys, not writes.
#[test]
fn a_full_fact_map_still_replaces_an_existing_key() {
    let keys: Vec<String> = (0..MAX_KEYS).map(|i| format!("key-{i}")).collect();
    let mut facts = Facts::new();
    for key in &keys {
        facts
            .set(key.as_str(), FactValue::Int(1))
            .expect("accepted");
    }
    facts
        .set("key-0", FactValue::Int(2))
        .expect("replacing an existing key in a full map is accepted");
    assert_eq!(facts.len(), MAX_KEYS);
    assert_eq!(facts.get("key-0"), Some(FactValue::Int(2)));
}

/// Labels are bounded the same way, because an unbounded label set is an unbounded time series.
#[test]
fn labels_are_bounded_like_facts() {
    let keys: Vec<String> = (0..=MAX_KEYS).map(|i| format!("label-{i}")).collect();
    let mut labels = Labels::new();
    for key in keys.iter().take(MAX_KEYS) {
        labels.set(key.as_str(), "v").expect("accepted");
    }
    assert!(labels.set(keys[MAX_KEYS].as_str(), "v").is_err());
    assert_eq!(labels.get("label-0"), Some("v"));
}

/// A bounded list refuses past its capacity and hands the item back rather than dropping it.
#[test]
fn a_bounded_list_refuses_past_its_capacity() {
    let mut legs: BoundedVec<u8, MAX_LEGS> = BoundedVec::new();
    for i in 0..MAX_LEGS {
        legs.push(u8::try_from(i).expect("small"))
            .expect("accepted");
    }
    assert!(legs.is_full());
    let refused = legs.push(99).expect_err("the list accepted a ninth leg");
    assert_eq!(refused.item, 99, "the refused item was not handed back");
    assert_eq!(refused.capacity, MAX_LEGS);
    assert_eq!(legs.len(), MAX_LEGS);
}

/// A journal record refuses past the record ceiling and hands back the length it was given.
#[test]
fn a_journal_record_refuses_past_the_record_ceiling() {
    let ok = RecordBytes::new(vec![0u8; MAX_RECORD_BYTES]).expect("at the ceiling is accepted");
    assert_eq!(ok.as_slice().len(), MAX_RECORD_BYTES);

    let too_big = RecordBytes::new(vec![0u8; MAX_RECORD_BYTES + 1]);
    assert_eq!(too_big.unwrap_err(), MAX_RECORD_BYTES + 1);
}

/// Slab bytes own, and are not the banned reference-counted buffer.
#[test]
fn slab_bytes_window_what_they_own() {
    let owned = [1u8, 2, 3, 4];
    let slab = SlabBytes::window(std::sync::Arc::from(&owned[..]), 1, 3);
    assert_eq!(slab.as_slice(), &[2, 3]);
    assert_eq!(slab.len(), 2);

    let clamped = SlabBytes::window(std::sync::Arc::from(&owned[..]), 3, 99);
    assert_eq!(clamped.as_slice(), &[4]);
    let inverted = SlabBytes::window(std::sync::Arc::from(&owned[..]), 3, 1);
    assert!(inverted.is_empty());
}
