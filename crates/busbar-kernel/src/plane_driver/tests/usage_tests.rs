// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.4: cumulative USAGE per (class, source), the cancel table and the ledger mapping.

use super::*;

fn rec(amount: u64, scale: u32, source: u32) -> UsageRec {
    UsageRec {
        amount,
        scale,
        source,
    }
}

fn cancel(far_end_answered: bool, streamed: bool) -> Ending {
    Ending::Cancel {
        cause: ReasonCode::ClientGone,
        far_end_answered,
        streamed,
    }
}

fn amounts(bill: &Bill<'_>) -> Vec<(String, u64)> {
    match bill {
        Bill::Usage(kept) => kept
            .iter()
            .map(|r| (r.class.to_string(), r.amount))
            .collect(),
        _ => Vec::new(),
    }
}

/// INTERFACE-MOVE row 20 (doctor-authorised change): one class keeps its one running value; the retired
/// sources 2 (estimated) and 3 (floor) are refused, never kept.
#[test]
fn one_class_keeps_one_value_and_a_retired_source_is_refused() {
    let mut usage = SessionUsage::declaring(&["tokens"]);
    usage.answer("tokens", rec(7, 0, SRC_REPORTED)).unwrap();
    usage.answer("tokens", rec(9, 0, SRC_REPORTED)).unwrap();
    for retired in [2, 3] {
        assert_eq!(
            usage.answer("tokens", rec(5, 0, retired)),
            Err(UsageInvalid::Source)
        );
    }
    let kept: Vec<_> = usage.last().iter().map(|r| (r.source, r.amount)).collect();
    assert_eq!(kept, vec![(SRC_REPORTED, 9)]);
}

#[test]
fn the_cancel_table() {
    let mut usage = SessionUsage::declaring(&["tokens", "floor"]);
    usage.answer("tokens", rec(40, 0, SRC_REPORTED)).unwrap();
    usage.answer("floor", rec(3, 0, SRC_REPORTED)).unwrap();

    // Client gone after streaming: the billing sources only (rule 2).
    assert_eq!(
        amounts(&bill(cancel(true, true), &usage)),
        vec![("tokens".into(), 40), ("floor".into(), 3)]
    );
    // Before any upstream head: nothing and no estimate (rule 1).
    assert_eq!(bill(cancel(false, false), &usage), Bill::Nothing);
    assert_eq!(bill(cancel(false, true), &usage), Bill::Nothing);
    // After the head, before a byte reached the client: 0 (rule 3).
    assert_eq!(bill(cancel(true, false), &usage), Bill::Nothing);
    // A failed session (a plane FAULT, a quarantine, a failed end, a refused USAGE) bills exactly
    // the usage it accepted, once (owner decision P087B: "a session bills exactly the usage it
    // accepted, whatever its ending"), and only its billing sources (rule 2): never an estimate.
    assert_eq!(
        amounts(&bill(Ending::Failed, &usage)),
        vec![("tokens".into(), 40), ("floor".into(), 3)]
    );
    // A normal end posts every kept value (INTERFACE-MOVE row 20: no estimate is ever kept).
    assert_eq!(amounts(&bill(Ending::End, &usage)).len(), 2);
}

#[test]
fn only_an_end_with_no_usage_is_estimated() {
    let usage = SessionUsage::declaring(&["tokens"]);
    assert_eq!(bill(Ending::End, &usage), Bill::Estimate);
    assert_eq!(bill(cancel(true, true), &usage), Bill::Nothing);
    assert_eq!(bill(Ending::Failed, &usage), Bill::Nothing);
}

#[test]
fn a_cancel_bills_only_streamed_billing_sources() {
    assert!(cancel_bills_reported_units(true));
    assert!(!cancel_bills_reported_units(false));
    assert!(source_bills(SRC_REPORTED));
    assert!(!source_bills(2) && !source_bills(3) && !source_bills(0));
}

#[test]
fn a_bad_usage_is_refused_and_not_kept() {
    let mut usage = SessionUsage::declaring(&["tokens", "cache_write_30m:a.b"]);
    assert_eq!(
        usage.answer("", rec(1, 0, SRC_REPORTED)),
        Err(UsageInvalid::Class)
    );
    assert_eq!(
        usage.answer("Tokens", rec(1, 0, SRC_REPORTED)),
        Err(UsageInvalid::Class)
    );
    assert_eq!(
        usage.answer(&"a".repeat(MAX_CLASS + 1), rec(1, 0, SRC_REPORTED)),
        Err(UsageInvalid::Class)
    );
    assert_eq!(
        usage.answer("tokens", rec(1, MAX_SCALE + 1, SRC_REPORTED)),
        Err(UsageInvalid::Scale)
    );
    assert_eq!(
        usage.answer("tokens", rec(1, 0, 4)),
        Err(UsageInvalid::Source)
    );
    assert!(usage.is_empty());
    usage
        .answer("cache_write_30m:a.b", rec(1, MAX_SCALE, SRC_REPORTED))
        .unwrap();
}

fn plane_declares(classes: &[&str]) -> std::sync::Arc<[busbar_ports::plane::UsageClass]> {
    classes
        .iter()
        .map(|class| busbar_ports::plane::UsageClass {
            class: (*class).into(),
            unit: busbar_plugin_sdk::plane::UNIT_COUNT,
            expected_units: None,
        })
        .collect()
}

/// NEEDS 142 (USAGE-BOUND): with N classes declared, the N+1st distinct class is refused at its
/// first report, nothing of it is kept, and the kept set never outgrows what was sized at open.
#[test]
fn usage_class_undeclared_is_refused_and_the_kept_set_never_grows() {
    let declared = ["tokens", "request"];
    let mut usage = SessionUsage::declared(plane_declares(&declared));
    let sized = usage.last.capacity();
    assert!(sized >= declared.len() * SOURCES.len());
    for source in SOURCES {
        for class in declared {
            usage.answer(class, rec(1, 0, source)).unwrap();
        }
    }
    let revision = usage.revision();
    assert_eq!(usage.last().len(), declared.len() * SOURCES.len());

    assert!(!usage.declares("images"));
    assert_eq!(
        usage.answer("images", rec(2, 0, SRC_REPORTED)),
        Err(UsageInvalid::Class)
    );
    for at in 0..1_000 {
        let class = format!("flood_{at}");
        assert_eq!(
            usage.answer(&class, rec(1, 0, SRC_REPORTED)),
            Err(UsageInvalid::Class)
        );
    }
    assert_eq!(usage.last().len(), declared.len() * SOURCES.len());
    assert_eq!(usage.last.capacity(), sized);
    assert_eq!(usage.revision(), revision);
    assert!(usage.last().iter().all(|kept| usage.declares(&kept.class)));
}

/// NEEDS 142: there is no unbounded session. A session that declared nothing (the `Default` a result
/// starts from) keeps no class at all: every class is refused and nothing is kept.
#[test]
fn usage_class_none_declared_keeps_nothing() {
    let mut usage = SessionUsage::default();
    for at in 0..100 {
        assert_eq!(
            usage.answer(&format!("class_{at}"), rec(1, 0, SRC_REPORTED)),
            Err(UsageInvalid::Class)
        );
    }
    assert!(usage.is_empty());
    assert_eq!(usage.revision(), 0);
}

/// The audited class is the first refused one only, cut to the describe's name limit, and plane
/// text outside the class alphabet never reaches the row.
#[test]
fn usage_class_undeclared_is_noted_once_cut_and_escaped() {
    let mut usage = SessionUsage::declaring(&["tokens"]);
    assert_eq!(usage.undeclared(), None);
    usage.refuse_undeclared(&"y".repeat(MAX_CLASS * 2));
    usage.refuse_undeclared("later");
    assert_eq!(usage.undeclared(), Some("y".repeat(MAX_CLASS).as_str()));
    let mut row = String::new();
    audited_class("Bad\nrow é", &mut row);
    assert_eq!(row, "?ad?row??");
    audited_class("cache_write_30m:a.b", &mut row);
    assert_eq!(row, "cache_write_30m:a.b");
}

/// Declared classes keep exact money: the accepted values are billed once, exactly as reported,
/// and a refused undeclared report prices nothing (P087B).
#[test]
fn usage_class_declared_still_totals_exactly() {
    let mut usage = SessionUsage::declared(plane_declares(&["tokens", "request"]));
    usage.answer("tokens", rec(40, 0, SRC_REPORTED)).unwrap();
    usage.answer("request", rec(1, 0, SRC_REPORTED)).unwrap();
    assert_eq!(
        usage.answer("images", rec(2, 0, SRC_REPORTED)),
        Err(UsageInvalid::Class)
    );
    usage.answer("tokens", rec(41, 0, SRC_REPORTED)).unwrap();
    let Bill::Usage(kept) = bill(Ending::End, &usage) else {
        panic!("end bills the kept values");
    };
    let mapped = declared().map(kept);
    assert!(mapped.dropped.is_empty());
    assert_eq!(
        mapped.lines,
        vec![
            UsageLine {
                class: TOKENS,
                quantity: Count::from_micros(41_000_000),
                source: QuantitySource::Count,
                estimated: false,
            },
            UsageLine {
                class: REQUEST,
                quantity: Count::from_micros(1_000_000),
                source: QuantitySource::Count,
                estimated: false,
            },
        ]
    );
    assert_eq!(
        amounts(&bill(Ending::Failed, &usage)),
        vec![("tokens".into(), 41), ("request".into(), 1)]
    );
}

#[test]
fn scale_maps_to_micro_units_and_rounds_half_even() {
    assert_eq!(scaled(5, 0), Some((Count::from_micros(5_000_000), false)));
    assert_eq!(
        scaled(1_234_567, 6),
        Some((Count::from_micros(1_234_567), false))
    );
    assert_eq!(scaled(15, 7), Some((Count::from_micros(2), true)));
    assert_eq!(scaled(25, 7), Some((Count::from_micros(2), true)));
    assert_eq!(scaled(35, 7), Some((Count::from_micros(4), true)));
    assert_eq!(scaled(26, 7), Some((Count::from_micros(3), true)));
    assert_eq!(scaled(30, 7), Some((Count::from_micros(3), false)));
    assert_eq!(scaled(1_500, 9), Some((Count::from_micros(2), true)));
    assert_eq!(
        scaled(u64::MAX, 0),
        Some((Count::from_micros(i128::from(u64::MAX) * 1_000_000), false))
    );
    assert_eq!(scaled(1, 10), None);
}

const TOKENS: MeterClassId = MeterClassId::new("tokens");
const REQUEST: MeterClassId = MeterClassId::new("request");

fn declared() -> DeclaredClasses {
    DeclaredClasses::new(vec![
        DeclaredClass {
            class: TOKENS,
            unit: busbar_plugin_sdk::plane::UNIT_COUNT,
            expected_units: f64::NAN,
        },
        DeclaredClass {
            class: REQUEST,
            unit: busbar_plugin_sdk::plane::UNIT_COUNT,
            expected_units: 1.0,
        },
    ])
}

#[test]
fn an_undeclared_class_is_dropped_and_named_for_the_audit() {
    let mut usage = SessionUsage::declaring(&["tokens", "images", "request"]);
    usage.answer("tokens", rec(40, 0, SRC_REPORTED)).unwrap();
    usage.answer("images", rec(2, 0, SRC_REPORTED)).unwrap();
    usage.answer("request", rec(1, 0, SRC_REPORTED)).unwrap();
    // A later running total of the same (class, source) replaces the earlier one in its place.
    usage.answer("tokens", rec(15, 7, SRC_REPORTED)).unwrap();
    let Bill::Usage(kept) = bill(Ending::End, &usage) else {
        panic!("end bills the kept values");
    };
    let mapped = declared().map(kept);
    assert_eq!(mapped.dropped, vec![Box::<str>::from("images")]);
    assert_eq!(mapped.rounded, vec![Box::<str>::from("tokens")]);
    assert_eq!(
        mapped.lines,
        vec![
            UsageLine {
                class: TOKENS,
                quantity: Count::from_micros(2),
                source: QuantitySource::Count,
                estimated: false,
            },
            UsageLine {
                class: REQUEST,
                quantity: Count::from_micros(1_000_000),
                source: QuantitySource::Count,
                estimated: false,
            },
        ]
    );
}

/// F2 (2B-UNITS U3/U5): THE ESTIMATE IS EVERY DECLARED UNIT'S. A plane's estimate before the call is
/// read the same way whatever ABI unit its class states (`UNIT_COUNT`, `UNIT_BYTES`,
/// `UNIT_MILLISECONDS`, `UNIT_CHARACTERS`): its largest EXPECT, else the class's declared
/// `expected_units`, rounded up to the count scale. No unit is special: each one's estimate reaches
/// a budget of that class by its name (`units::total_of`), exactly as a counted class's does.
#[test]
fn every_declared_unit_has_its_estimate_read_the_same_way() {
    use busbar_plugin_sdk::plane::{UNIT_BYTES, UNIT_CHARACTERS, UNIT_COUNT, UNIT_MILLISECONDS};
    let declared = |class: &str, unit: u32, expected_units: Option<f64>| UsageClass {
        class: class.into(),
        unit,
        expected_units,
    };
    let classes: Arc<[UsageClass]> = Arc::from(vec![
        declared("f2_calls", UNIT_COUNT, None),
        declared("f2_payload", UNIT_BYTES, None),
        declared("f2_runtime", UNIT_MILLISECONDS, Some(9.0)),
        declared("f2_text", UNIT_CHARACTERS, Some(40.0)),
        declared("f2_unsaid", UNIT_BYTES, None),
    ]);
    let stated = [
        ("f2_calls", 7_u64, 0_u32),
        ("f2_payload", 2_048, 0),
        ("f2_payload", 1_024, 0),
        // 1.5 at scale 3: the EXPECT wins over the class default of 9.
        ("f2_runtime", 1_500, 3),
        // A class the plane did not declare is no estimate.
        ("f2_other", 5, 0),
    ];
    let estimates = UnitEstimates::of(&classes, stated.iter().copied());
    let got: Vec<(&str, Count)> = estimates.each().collect();
    assert_eq!(
        got,
        vec![
            ("f2_calls", Count::from_micros(7_000_000)),
            ("f2_payload", Count::from_micros(2_048_000_000)),
            ("f2_runtime", Count::from_micros(1_500_000)),
            ("f2_text", Count::from_micros(40_000_000)),
        ],
        "every declared unit is estimated alike; a class with neither an EXPECT nor a default has none"
    );
    // The estimate reaches a budget on each class by its own name, whatever its unit.
    for (class, count) in &got {
        assert_eq!(
            crate::governance::units::total_of(class, "f2plane/f2set", estimates.each()),
            Ok(*count),
            "the budget of `{class}` reserves its own estimate"
        );
    }
}

/// SDK rc.2 money ruling: a plane states its ledger as generic LEDGER rows `{thing, count}`, per answer and
/// ADDITIVE: core sums every row of a thing over the session and posts the sum once, at its end. A thing the
/// plane did not declare is refused; a sum past the count range is refused, never wrapped.
#[test]
fn ledger_rows_add_per_thing() {
    let mut usage = SessionUsage::declaring(&["tokens.out", "connections"]);
    usage.ledger("tokens.out", 7).unwrap();
    usage.ledger("connections", 1).unwrap();
    usage.ledger("tokens.out", 5).unwrap();
    let kept: Vec<(String, u64)> = usage
        .last()
        .iter()
        .map(|r| (r.class.to_string(), r.amount))
        .collect();
    assert_eq!(
        kept,
        vec![("tokens.out".into(), 12), ("connections".into(), 1)]
    );
    let revision = usage.revision();
    usage.ledger("connections", 0).unwrap();
    assert_eq!(usage.revision(), revision, "a zero row changes nothing");
    assert_eq!(
        usage.ledger("tokens.out", u64::MAX),
        Err(UsageInvalid::Overflow)
    );
    assert_eq!(usage.ledger("images", 1), Err(UsageInvalid::Class));
    assert_eq!(usage.last()[0].amount, 12, "a refused row keeps nothing");
}

/// SDK rc.2 money ruling: the expectation a hook's cost term and the budget reserve read is the OPERATOR's
/// (`<plane>.expected_units.<thing>`), never the plane's: the plane states none. A thing the operator gives
/// no expectation has none; an expectation of a thing the plane does not ledger, or one that is not a
/// finite count at or above zero, is refused.
#[test]
fn expectations_are_the_operators() {
    let classes = plane_declares(&["tokens.in", "tokens.out"]);
    let mut expected = std::collections::BTreeMap::new();
    expected.insert(String::from("tokens.in"), 1500.0);
    let filled = with_expected(&classes, &expected).expect("a declared thing");
    assert_eq!(filled[0].expected_units, Some(1500.0));
    assert_eq!(filled[1].expected_units, None);
    let estimates = UnitEstimates::of(&filled);
    assert_eq!(
        estimates.each().collect::<Vec<_>>(),
        vec![("tokens.in", Count::from_micros(1_500_000_000))]
    );
    let mut undeclared = expected.clone();
    undeclared.insert(String::from("images"), 1.0);
    assert!(with_expected(&classes, &undeclared).is_err());
    for bad in [f64::NAN, f64::INFINITY, -1.0] {
        let mut wrong = std::collections::BTreeMap::new();
        wrong.insert(String::from("tokens.out"), bad);
        assert!(with_expected(&classes, &wrong).is_err(), "{bad}");
    }
}
