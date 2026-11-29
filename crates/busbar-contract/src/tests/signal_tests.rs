// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `crates/busbar-contract/src/signal.rs`.

use super::*;
use crate::json::JsonContainerTrait as _;

/// Signal names accepted by configuration agree with their serialized spelling.
#[test]
fn signal_names_match_serde() {
    for &s in Signal::ALL {
        let derived = crate::json::to_value(&s).unwrap();
        assert_eq!(derived, crate::json::Value::from(s.name()));
    }

    for &s in Signal::ALL {
        let parsed: Signal = crate::json::from_value(&crate::json::json!(s.name())).unwrap();
        assert_eq!(parsed, s);
    }

    let mut bits: Vec<u32> = Signal::ALL.iter().map(|s| s.bit()).collect();
    bits.sort();
    bits.dedup();
    assert_eq!(bits.len(), Signal::ALL.len());
    assert_eq!(bits, (0..Signal::ALL.len() as u32).collect::<Vec<_>>());
}

/// An empty bag flattens to zero keys — the "declared nothing" wire delta is truly zero.
#[test]
fn empty_bag_serializes_as_empty_map() {
    let bag = SignalBag::new();
    let v = crate::json::to_value(&bag).unwrap();
    assert_eq!(v, crate::json::json!({}));
    assert!(bag.is_empty());
}

/// A populated bag serializes each entry under its stable name, scalar-typed.
#[test]
fn populated_bag_serializes_flat_scalars() {
    let mut bag = SignalBag::new();
    bag.push(
        Signal::CandidateBreakerState,
        SignalValue::Str(Cow::Borrowed("closed")),
    );
    bag.push(Signal::CandidateErrorRate, SignalValue::F64(0.125));
    let v = crate::json::to_value(&bag).unwrap();
    assert_eq!(v["candidate_breaker_state"], "closed");
    assert_eq!(v["candidate_error_rate"], 0.125);
    assert_eq!(bag.len(), 2);
}

/// A populated bag is NOT empty — the other half of `is_empty`'s contract (only the empty case was
#[test]
fn populated_bag_is_not_empty() {
    let mut bag = SignalBag::new();
    assert!(bag.is_empty());
    bag.push(Signal::RequestedMember, SignalValue::Bool(true));
    assert!(!bag.is_empty());
}

/// `SignalBag::get` finds a previously-pushed value BY KEY (not by position, not the first/last
#[test]
fn get_finds_by_signal_key_and_none_when_absent() {
    let mut bag = SignalBag::new();
    bag.push(
        Signal::RequestedMember,
        SignalValue::Str(Cow::Borrowed("gpt")),
    );
    bag.push(Signal::RequestTotalChars, SignalValue::U64(42));

    assert_eq!(
        bag.get(Signal::RequestTotalChars),
        Some(&SignalValue::U64(42))
    );
    assert_eq!(
        bag.get(Signal::RequestedMember),
        Some(&SignalValue::Str(Cow::Borrowed("gpt")))
    );
    assert_eq!(bag.get(Signal::CandidateErrorRate), None);
}

/// `iter` yields every pushed `(Signal, SignalValue)` pair, in push order.
#[test]
fn iter_yields_every_pushed_entry_in_order() {
    let mut bag = SignalBag::new();
    bag.push(Signal::RequestedMember, SignalValue::I64(1));
    bag.push(Signal::RequestTotalChars, SignalValue::I64(2));
    bag.push(Signal::RequestMessageCount, SignalValue::I64(3));
    let collected: Vec<_> = bag.iter().map(|(s, v)| (*s, v.clone())).collect();
    assert_eq!(
        collected,
        vec![
            (Signal::RequestedMember, SignalValue::I64(1)),
            (Signal::RequestTotalChars, SignalValue::I64(2)),
            (Signal::RequestMessageCount, SignalValue::I64(3)),
        ]
    );
}

/// `spilled` is `false` for the empty bag and for a bag within the inline `SmallVec` capacity (4);
#[test]
fn spilled_reflects_heap_overflow_of_the_inline_capacity() {
    let mut bag = SignalBag::new();
    assert!(!bag.spilled(), "empty bag must not report spilled");
    for _ in 0..4 {
        bag.push(Signal::RequestedMember, SignalValue::Bool(true));
    }
    assert!(!bag.spilled(), "within inline capacity (4) must not spill");
    bag.push(Signal::RequestedMember, SignalValue::Bool(true));
    assert!(
        bag.spilled(),
        "past inline capacity (4) must spill to the heap"
    );
}

/// A signal pushed more than once serializes as one key holding all its values in push order.
#[test]
fn a_repeated_signal_serializes_as_one_array_in_push_order() {
    let mut bag = SignalBag::new();
    bag.push(Signal::RequestedMember, SignalValue::Bool(true));
    super::route_cost::append(
        &mut bag,
        [
            super::route_cost::Term {
                class: "a",
                price_per_unit: Some(1.0),
                expected_units: 2.0,
            },
            super::route_cost::Term {
                class: "b",
                price_per_unit: None,
                expected_units: 3.0,
            },
        ],
    );
    let v = crate::json::to_value(&bag).unwrap();
    let arr = v["candidate_route_cost"].as_array().expect("array");
    assert_eq!(arr.len(), 7, "{v}");
    assert_eq!(arr[0], crate::json::json!(true));
    assert_eq!(arr[1], crate::json::json!("a"));
    assert_eq!(arr[4], crate::json::json!("b"));
    assert_eq!(v["requested_member"], crate::json::json!(true));
}

/// A hook's `signals:` as a config document states it, read the way config load reads it.
#[derive(Debug, Deserialize)]
struct Stated {
    #[serde(default, deserialize_with = "configured")]
    signals: Vec<Signal>,
}

/// RED before the retired signal was dropped at load: `response_units_out` was accepted in a
/// hook's `signals:` and did nothing (hook 2.0 sends it to no hook).
///
/// An old config that still names it loads: it is dropped, a warning names the setting and the
/// signal, and the signals that still mean something are kept in their order.
///
/// Rewritten by the owner's UD-07 ("restore core hook signal candidate_error_rate
/// (plane-neutral); response_units_out stays out of core"): `candidate_error_rate` was dropped
/// here too; it is a live signal again, so a 1.5.5 config that names it keeps it.
#[test]
fn the_retired_signal_loads_with_a_warning_and_is_gone() {
    let mut warned = Vec::new();
    let kept = keep_live(
        vec![
            Signal::CandidateBreakerState,
            Signal::CandidateErrorRate,
            Signal::ResponseUnitsOut,
            Signal::CandidateLatencyP95Ms,
        ],
        |signal| warned.push(signal),
    );
    assert_eq!(
        kept,
        [
            Signal::CandidateBreakerState,
            Signal::CandidateErrorRate,
            Signal::CandidateLatencyP95Ms
        ]
    );
    assert_eq!(
        warned,
        [Signal::ResponseUnitsOut],
        "one warning for each retired signal that was stated"
    );
    for signal in warned {
        let line = retired_warning(signal);
        assert!(line.contains("signals"), "it names the setting: {line}");
        assert!(line.contains(signal.name()), "and the signal: {line}");
        assert!(line.contains("dropped"), "and says what was done: {line}");
    }

    // The same through a config document: it loads, the retired one is not in what was loaded,
    // and the restored `candidate_error_rate` is, where the config named it.
    let stated: Stated = crate::json::parse_str(
        r#"{"signals": ["candidate_error_rate", "candidate_breaker_state", "response_units_out"]}"#,
    )
    .expect("an old config that names a retired signal still loads");
    assert_eq!(
        stated.signals,
        [Signal::CandidateErrorRate, Signal::CandidateBreakerState]
    );
    let only_retired: Stated =
        crate::json::parse_str(r#"{"signals": ["response_units_out"]}"#).unwrap();
    assert!(only_retired.signals.is_empty());
}

/// F35: the retired entries are `request_message_count` and `request_system_chars` (a chat request's
/// turn count and system text, which a plane states as its own projection fields) and
/// `response_units_out` (a plane's usage, not core vocabulary;
/// `candidate_error_rate` is core's own breaker fact and was restored by the owner's UD-07), and
/// retiring or restoring one moves no signal's bit: the catalog stays append-only.
#[test]
fn only_the_plane_shaped_signals_are_retired_and_candidate_error_rate_is_live() {
    let retired: Vec<Signal> = Signal::ALL
        .iter()
        .copied()
        .filter(|signal| signal.retired())
        .collect();
    assert_eq!(
        retired,
        [
            Signal::RequestMessageCount,
            Signal::RequestSystemChars,
            Signal::ResponseUnitsOut
        ]
    );
    assert_eq!(Signal::RequestMessageCount.bit(), 2);
    assert_eq!(Signal::RequestSystemChars.bit(), 3);
    assert!(!Signal::CandidateErrorRate.retired());
    assert_eq!(Signal::CandidateErrorRate.bit(), 5);
    assert_eq!(Signal::ResponseUnitsOut.bit(), 8);
}

/// A name that is no signal at all is still refused at load: dropping the retired one does not
/// make `signals:` accept a misspelling.
#[test]
fn a_signal_that_never_existed_is_still_refused_at_load() {
    assert!(crate::json::parse_str::<Stated>(r#"{"signals": ["candidate_eror_rate"]}"#).is_err());
    let none: Stated = crate::json::parse_str("{}").unwrap();
    assert!(none.signals.is_empty());
}

/// LEGACY the retired engine crate's `src/engine/tests/signal_catalog_tests.rs::default_path_allocates_no_signals_container`.
#[test]
fn a_bag_of_up_to_four_signals_never_spills_onto_the_heap() {
    let mut bag = SignalBag::new();
    assert!(bag.is_empty() && !bag.spilled(), "the default path's bag");
    for (signal, value) in [
        (
            Signal::CandidateBreakerState,
            SignalValue::Str(Cow::Borrowed("closed")),
        ),
        (Signal::CandidateErrorRate, SignalValue::F64(0.0)),
        (Signal::CandidateLatencyP95Ms, SignalValue::U64(1)),
        (Signal::RequestedMember, SignalValue::Bool(true)),
    ] {
        bag.push(signal, value);
        assert!(!bag.spilled(), "{} entries stay inline", bag.len());
    }
    assert_eq!(bag.len(), 4);
}

#[test]
fn interleaved_repeated_signals_keep_their_values_in_order() {
    let mut bag = SignalBag::new();
    for value in 0..64u64 {
        bag.push(Signal::RequestTotalChars, SignalValue::U64(value));
        bag.push(Signal::RequestMessageCount, SignalValue::U64(100 + value));
    }
    let tree = crate::json::to_value(&bag).unwrap();
    assert_eq!(
        tree[Signal::RequestTotalChars.name()],
        crate::json::json!((0..64u64).collect::<Vec<_>>())
    );
    assert_eq!(
        tree[Signal::RequestMessageCount.name()],
        crate::json::json!((100..164u64).collect::<Vec<_>>())
    );
}

/// F35: a 1.5.5 config that names the chat-shaped request signals still loads; they are dropped
/// with a warning, and the kind-level size signal beside them is kept.
#[test]
fn the_chat_shaped_request_signals_load_and_are_dropped() {
    let stated: Stated = crate::json::parse_str(
        r#"{"signals": ["request_message_count", "request_total_chars", "request_system_chars"]}"#,
    )
    .expect("an old config that names them still loads");
    assert_eq!(stated.signals, [Signal::RequestTotalChars]);
}
