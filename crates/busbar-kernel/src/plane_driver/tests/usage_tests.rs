// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.4: latest-total LEDGER rows per thing, the cancel table and the ledger mapping.

use super::*;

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

/// One thing keeps one total: the LATEST row replaces the earlier (7 then 2 is 2, never 9), and the one source it
/// keeps is the reported one.
#[test]
fn one_thing_keeps_the_latest_total_of_its_rows() {
    let mut usage = SessionUsage::declaring(&["tokens"]);
    usage.ledger("tokens", 7_000_000).unwrap();
    usage.ledger("tokens", 2_000_000).unwrap();
    let kept: Vec<_> = usage.last().iter().map(|r| (r.source, r.amount)).collect();
    assert_eq!(kept, vec![(SRC_REPORTED, 2_000_000)]);
}

#[test]
fn the_cancel_table() {
    let mut usage = SessionUsage::declaring(&["tokens", "floor"]);
    usage.ledger("tokens", 40_000_000).unwrap();
    usage.ledger("floor", 3_000_000).unwrap();

    // Client gone after streaming: the billing sources only (rule 2).
    assert_eq!(
        amounts(&bill(cancel(true, true), &usage)),
        vec![("tokens".into(), 40_000_000), ("floor".into(), 3_000_000)]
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
        vec![("tokens".into(), 40_000_000), ("floor".into(), 3_000_000)]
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
    assert!(!source_bills(0) && !source_bills(2));
}

#[test]
fn a_bad_usage_is_refused_and_not_kept() {
    let mut usage = SessionUsage::declaring(&["tokens", "cache_write_30m:a.b"]);
    assert_eq!(usage.ledger("", 1), Err(UsageInvalid::Class));
    assert_eq!(usage.ledger("Tokens", 1), Err(UsageInvalid::Class));
    assert_eq!(
        usage.ledger(&"a".repeat(MAX_CLASS + 1), 1),
        Err(UsageInvalid::Class)
    );
    assert!(usage.is_empty());
    usage.ledger("cache_write_30m:a.b", 1).unwrap();
    usage.ledger("cache_write_30m:a.b", u64::MAX).unwrap();
    assert_eq!(
        usage.last()[0].amount,
        u64::MAX,
        "the latest total stands: nothing sums, nothing overflows"
    );
}

fn plane_declares(classes: &[&str]) -> std::sync::Arc<[busbar_ports::plane::UsageClass]> {
    classes
        .iter()
        .map(|class| busbar_ports::plane::UsageClass {
            class: (*class).into(),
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
    for class in declared {
        usage.ledger(class, 1).unwrap();
    }
    let revision = usage.revision();
    assert_eq!(usage.last().len(), declared.len() * SOURCES.len());

    assert!(!usage.declares("images"));
    assert_eq!(usage.ledger("images", 2), Err(UsageInvalid::Class));
    for at in 0..1_000 {
        let class = format!("flood_{at}");
        assert_eq!(usage.ledger(&class, 1), Err(UsageInvalid::Class));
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
            usage.ledger(&format!("class_{at}"), 1),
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
    usage.ledger("tokens", 40_000_000).unwrap();
    usage.ledger("request", 1_000_000).unwrap();
    assert_eq!(usage.ledger("images", 2), Err(UsageInvalid::Class));
    usage.ledger("tokens", 41_000_000).unwrap();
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
        vec![("tokens".into(), 41_000_000), ("request".into(), 1_000_000)]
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
            unit: 1,
            expected_units: f64::NAN,
        },
        DeclaredClass {
            class: REQUEST,
            unit: 1,
            expected_units: 1.0,
        },
    ])
}

#[test]
fn an_undeclared_class_is_dropped_and_named_for_the_audit() {
    let mut usage = SessionUsage::declaring(&["tokens", "images", "request"]);
    usage.ledger("tokens", 40_000_000).unwrap();
    usage.ledger("images", 2_000_000).unwrap();
    usage.ledger("request", 1_000_000).unwrap();
    // A later row of the same thing REPLACES the earlier one, in its place: a lower total corrects it down.
    usage.ledger("tokens", 42_000_000).unwrap();
    usage.ledger("tokens", 41_500_000).unwrap();
    let Bill::Usage(kept) = bill(Ending::End, &usage) else {
        panic!("end bills the kept values");
    };
    let mapped = declared().map(kept);
    assert_eq!(mapped.dropped, vec![Box::<str>::from("images")]);
    assert!(mapped.rounded.is_empty());
    assert_eq!(
        mapped.lines,
        vec![
            UsageLine {
                class: TOKENS,
                quantity: Count::from_micros(41_500_000),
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

/// F2 (2B-UNITS U3/U5): THE ESTIMATE IS EVERY DECLARED THING'S. A plane's estimate before the call is read the
/// same way for every thing it declares: the operator's `expected_units` of it (SDK rc.2: the plane states none),
/// rounded up to the count scale. A thing with none has no estimate; each estimate reaches a budget of that
/// class by its name (`units::total_of`).
#[test]
fn every_declared_unit_has_its_estimate_read_the_same_way() {
    let declared = |class: &str, expected_units: Option<f64>| UsageClass {
        class: class.into(),
        expected_units,
    };
    let classes: Arc<[UsageClass]> = Arc::from(vec![
        declared("f2_calls", None),
        declared("f2_payload", Some(2_048.0)),
        declared("f2_runtime", Some(1.5)),
        declared("f2_text", Some(40.0)),
        declared("f2_unsaid", None),
    ]);
    let estimates = UnitEstimates::of(&classes);
    let got: Vec<(&str, Count)> = estimates.each().collect();
    assert_eq!(
        got,
        vec![
            ("f2_payload", Count::from_micros(2_048_000_000)),
            ("f2_runtime", Count::from_micros(1_500_000)),
            ("f2_text", Count::from_micros(40_000_000)),
        ],
        "every declared thing is estimated alike; a thing the operator gave no expectation has none"
    );
    // The estimate reaches a budget on each class by its own name.
    for (class, count) in &got {
        assert_eq!(
            crate::governance::units::total_of(class, "f2plane/f2set", estimates.each()),
            Ok(*count),
            "the budget of `{class}` reserves its own estimate"
        );
    }
}

/// SDK rc.2 money ruling (owner final): a LEDGER row is the request's total so far of a thing, in millionths of
/// a unit. Core keeps the LATEST total per thing and bills the final one: a lower total lowers the bill, the same
/// row twice changes nothing, rows of different things are independent. An undeclared thing is refused.
#[test]
fn latest_total_wins_per_thing() {
    let mut usage = SessionUsage::declaring(&["tokens", "request"]);
    usage.ledger("tokens", 7_000_000).unwrap();
    usage.ledger("request", 1_000_000).unwrap();
    usage.ledger("tokens", 12_000_000).unwrap();
    let kept = |usage: &SessionUsage| -> Vec<(String, u64)> {
        usage
            .last()
            .iter()
            .map(|r| (r.class.to_string(), r.amount))
            .collect()
    };
    assert_eq!(
        kept(&usage),
        vec![("tokens".into(), 12_000_000), ("request".into(), 1_000_000)]
    );
    // A correction is a lower total: the bill follows it.
    usage.ledger("tokens", 5_000_000).unwrap();
    assert_eq!(kept(&usage)[0].1, 5_000_000);
    let Bill::Usage(billed) = bill(Ending::End, &usage) else {
        panic!("end bills the kept totals");
    };
    let mapped = declared().map(billed);
    assert_eq!(mapped.lines[0].quantity, Count::from_micros(5_000_000));
    // The same row twice changes nothing, not even the revision.
    let revision = usage.revision();
    usage.ledger("tokens", 5_000_000).unwrap();
    usage.ledger("request", 1_000_000).unwrap();
    assert_eq!(usage.revision(), revision, "a duplicate row is idempotent");
    assert_eq!(usage.ledger("images", 1), Err(UsageInvalid::Class));
    assert_eq!(kept(&usage)[0].1, 5_000_000, "a refused row keeps nothing");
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

/// LIM-MAX_CLASS: a ledger thing is `[a-z0-9_.:]{1,64}` (docs/configuration.md). With both a
/// 64-byte and a 65-byte class declared, the 64-byte one is kept and the 65-byte one is refused by
/// its length alone (it is declared), and nothing of it is kept.
#[test]
fn max_class_keeps_n_bytes_and_refuses_n_plus_one() {
    assert_eq!(MAX_CLASS, 64);
    let at_limit = "a".repeat(MAX_CLASS);
    let over = "b".repeat(MAX_CLASS + 1);
    let mut usage = SessionUsage::declaring(&[at_limit.as_str(), over.as_str()]);
    assert!(usage.declares(&at_limit) && usage.declares(&over));

    assert_eq!(usage.ledger(&over, 5), Err(UsageInvalid::Class));
    assert!(usage.is_empty(), "the 65-byte class keeps nothing");

    usage.ledger(&at_limit, 7).expect("a 64-byte class is kept");
    let kept: Vec<(&str, u64)> = usage.last().iter().map(|r| (&*r.class, r.amount)).collect();
    assert_eq!(kept, vec![(at_limit.as_str(), 7)]);
    assert_eq!(usage.ledger(&over, 9), Err(UsageInvalid::Class));
    assert_eq!(usage.last().len(), 1);
}
