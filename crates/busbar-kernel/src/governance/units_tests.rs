// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The declared unit totals: a plane no part of core knows declares a total, and every question
//! about it is answered from the declaration.

use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use super::*;

fn total(plane: &str, name: &str, classes: &[&str], limit: bool, reserve: bool) -> UnitTotal {
    UnitTotal {
        name: name.into(),
        plane: plane.into(),
        fallback: false,
        classes: classes
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
        limit,
        reserve,
    }
}

fn lane(plane: &str, subject: &str) -> String {
    format!("{plane}{PLANE_LANE_SEP}{subject}")
}

fn whole(n: i128) -> Count {
    Count::from_integer(n).unwrap()
}

#[test]
fn a_declared_total_is_limitable_by_its_own_name_and_sums_only_its_planes_members() {
    install_unit_totals(vec![total(
        "units-fixture-a",
        "widget_points",
        &["widgets", "gadgets"],
        true,
        true,
    )])
    .unwrap();
    assert_eq!(limit_name("widget_points"), Some("widget_points"));
    assert!(reserves("widget_points"));
    let own = lane("units-fixture-a", "line-1");
    let other = lane("units-fixture-other", "line-1");
    assert!(counts_toward("widget_points", &own, "widgets"));
    assert!(counts_toward("widget_points", &own, "gadgets"));
    // A class the total does not sum, and the same class name on another plane's lane.
    assert!(!counts_toward("widget_points", &own, "sprockets"));
    assert!(!counts_toward("widget_points", &other, "widgets"));
    // An unqualified lane belongs to the fallback plane, which this one is not.
    assert!(!counts_toward("widget_points", "line-1", "widgets"));
    let counts = [
        ("widgets", whole(27)),
        ("gadgets", whole(3)),
        ("sprockets", whole(1000)),
    ];
    assert_eq!(
        total_of("widget_points", &own, counts.iter().copied()),
        Ok(whole(30))
    );
    assert_eq!(
        total_of("widget_points", &other, counts.iter().copied()),
        Ok(Count::ZERO)
    );
}

#[test]
fn a_total_that_is_not_limitable_is_no_limit_key_and_an_unknown_name_is_none() {
    install_unit_totals(vec![total(
        "units-fixture-b",
        "report_only_points",
        &["widgets"],
        false,
        false,
    )])
    .unwrap();
    assert_eq!(limit_name("report_only_points"), None);
    assert!(!reserves("report_only_points"));
    assert_eq!(limit_name("never_declared_points"), None);
    // It still sums for a report.
    assert!(counts_toward(
        "report_only_points",
        &lane("units-fixture-b", "x"),
        "widgets"
    ));
}

#[test]
fn the_fallback_plane_owns_the_unqualified_lanes() {
    let mut legacy = total(
        "units-fixture-c",
        "legacy_points",
        &["widgets"],
        true,
        false,
    );
    legacy.fallback = true;
    install_unit_totals(vec![legacy]).unwrap();
    assert!(counts_toward("legacy_points", "bare-lane", "widgets"));
    assert!(counts_toward(
        "legacy_points",
        &lane("units-fixture-c", "x"),
        "widgets"
    ));
}

#[test]
fn installing_the_same_total_again_changes_nothing_and_a_changed_one_is_refused() {
    let first = total(
        "units-fixture-d",
        "stable_points",
        &["widgets"],
        true,
        false,
    );
    install_unit_totals(vec![first.clone()]).unwrap();
    assert_eq!(install_unit_totals(vec![first]), Ok(()));
    let changed = total(
        "units-fixture-d",
        "stable_points",
        &["widgets", "gadgets"],
        true,
        false,
    );
    assert_eq!(
        install_unit_totals(vec![changed]),
        Err(TotalFault::Repeated)
    );
    let own = lane("units-fixture-d", "x");
    assert!(!counts_toward("stable_points", &own, "gadgets"));
}

#[test]
fn a_total_is_refused_for_a_bad_name_a_core_word_or_its_classes() {
    let refused = |t: UnitTotal| install_unit_totals(vec![t]).unwrap_err();
    assert_eq!(
        refused(total(
            "units-fixture-e",
            "Bad-Name",
            &["widgets"],
            true,
            false
        )),
        TotalFault::Name
    );
    assert_eq!(
        refused(total("units-fixture-e", "", &["widgets"], true, false)),
        TotalFault::Name
    );
    for word in ["requests", "budget", "concurrent", "per"] {
        assert_eq!(
            refused(total("units-fixture-e", word, &["widgets"], true, false)),
            TotalFault::CoreWord,
            "{word}"
        );
    }
    assert_eq!(
        refused(total("units-fixture-e", "empty_points", &[], true, false)),
        TotalFault::Classes
    );
    assert_eq!(
        refused(total(
            "units-fixture-e",
            "twice_points",
            &["widgets", "widgets"],
            true,
            false
        )),
        TotalFault::RepeatedClass
    );
    // A refused installation installs nothing, the good total beside the bad one included.
    assert_eq!(
        install_unit_totals(vec![
            total("units-fixture-e", "good_points", &["widgets"], true, false),
            total("units-fixture-e", "budget", &["widgets"], true, false),
        ]),
        Err(TotalFault::CoreWord)
    );
    assert_eq!(limit_name("good_points"), None);
}

#[test]
fn a_plane_declares_at_most_the_bound() {
    let many: Vec<UnitTotal> = (0..=MAX_TOTALS_PER_PLANE)
        .map(|n| {
            total(
                "units-fixture-f",
                &format!("bound_points_{n}"),
                &["widgets"],
                true,
                false,
            )
        })
        .collect();
    assert_eq!(install_unit_totals(many), Err(TotalFault::TooMany));
    assert_eq!(limit_name("bound_points_0"), None);
}

/// Until the plane kind carries the declaration item, the caps every existing configuration
/// writes keep their exact meaning with no total installed for them.
#[test]
fn the_bridged_name_stays_a_limit_key_and_is_listed_first() {
    let bridged = limit_name("tokens").expect("the bridged total is limitable");
    assert!(!reserves(bridged));
    let mut names = Vec::new();
    each_limit_name(|name| names.push(name));
    assert_eq!(names.first().copied(), Some(bridged));
    let distinct: std::collections::BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(distinct.len(), names.len(), "each name once: {names:?}");
}
