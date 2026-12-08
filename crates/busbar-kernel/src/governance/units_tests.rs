// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one list of units: a plane no part of core knows declares a sum, and every question about
//! it is answered from the declaration.

use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use super::*;

fn sum(plane: &str, name: &str, classes: &[&str]) -> UnitSum {
    UnitSum {
        name: name.into(),
        plane: plane.into(),
        fallback: false,
        classes: classes
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
    }
}

fn lane(plane: &str, subject: &str) -> String {
    format!("{plane}{PLANE_LANE_SEP}{subject}")
}

fn whole(n: i128) -> Count {
    Count::from_integer(n).unwrap()
}

#[test]
fn a_declared_sum_is_a_unit_by_its_own_name_and_adds_only_its_planes_members() {
    install_unit_sums(vec![sum(
        "units-fixture-a",
        "widget_points",
        &["widgets", "gadgets"],
    )])
    .unwrap();
    assert_eq!(unit_name("widget_points"), Some("widget_points"));
    assert!(is_sum("widget_points"));
    let own = lane("units-fixture-a", "line-1");
    let other = lane("units-fixture-other", "line-1");
    assert!(counts_toward("widget_points", &own, "widgets"));
    assert!(counts_toward("widget_points", &own, "gadgets"));
    // A class the sum does not add, and the same class name on another plane's lane.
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

/// A single class is a unit under its own name: its count is the class's count, on any lane that
/// ledgers it, and nothing else counts toward it.
#[test]
fn a_class_counts_toward_the_unit_of_its_own_name() {
    let own = lane("units-fixture-h", "line-1");
    assert!(!is_sum("sprockets"));
    assert!(counts_toward("sprockets", &own, "sprockets"));
    assert!(!counts_toward("sprockets", &own, "widgets"));
    let counts = [("widgets", whole(27)), ("sprockets", whole(4))];
    assert_eq!(
        total_of("sprockets", &own, counts.iter().copied()),
        Ok(whole(4))
    );
}

#[test]
fn a_name_nothing_declares_is_no_unit() {
    assert_eq!(unit_name("never_declared_points"), None);
    assert!(!is_sum("never_declared_points"));
}

#[test]
fn the_fallback_plane_owns_the_unqualified_lanes() {
    let mut legacy = sum("units-fixture-c", "legacy_points", &["widgets"]);
    legacy.fallback = true;
    install_unit_sums(vec![legacy]).unwrap();
    assert!(counts_toward("legacy_points", "bare-lane", "widgets"));
    assert!(counts_toward(
        "legacy_points",
        &lane("units-fixture-c", "x"),
        "widgets"
    ));
}

#[test]
fn installing_the_same_sum_again_changes_nothing_and_a_changed_one_is_refused() {
    let first = sum("units-fixture-d", "stable_points", &["widgets"]);
    install_unit_sums(vec![first.clone()]).unwrap();
    assert_eq!(install_unit_sums(vec![first]), Ok(()));
    let changed = sum("units-fixture-d", "stable_points", &["widgets", "gadgets"]);
    assert_eq!(install_unit_sums(vec![changed]), Err(SumFault::Repeated));
    let own = lane("units-fixture-d", "x");
    assert!(!counts_toward("stable_points", &own, "gadgets"));
}

#[test]
fn a_sum_is_refused_for_a_bad_name_a_core_word_or_its_classes() {
    let refused = |s: UnitSum| install_unit_sums(vec![s]).unwrap_err();
    assert_eq!(
        refused(sum("units-fixture-e", "Bad-Name", &["widgets"])),
        SumFault::Name
    );
    assert_eq!(
        refused(sum("units-fixture-e", "", &["widgets"])),
        SumFault::Name
    );
    for word in ["requests", "budget", "concurrent", "per"] {
        assert_eq!(
            refused(sum("units-fixture-e", word, &["widgets"])),
            SumFault::CoreWord,
            "{word}"
        );
    }
    assert_eq!(
        refused(sum("units-fixture-e", "empty_points", &[])),
        SumFault::Classes
    );
    assert_eq!(
        refused(sum(
            "units-fixture-e",
            "twice_points",
            &["widgets", "widgets"]
        )),
        SumFault::RepeatedClass
    );
    // A refused installation installs nothing, the good sum beside the bad one included.
    assert_eq!(
        install_unit_sums(vec![
            sum("units-fixture-e", "good_points", &["widgets"]),
            sum("units-fixture-e", "budget", &["widgets"]),
        ]),
        Err(SumFault::CoreWord)
    );
    assert_eq!(unit_name("good_points"), None);
}

#[test]
fn a_plane_declares_at_most_the_bound() {
    let many: Vec<UnitSum> = (0..=MAX_SUMS_PER_PLANE)
        .map(|n| {
            sum(
                "units-fixture-f",
                &format!("bound_points_{n}"),
                &["widgets"],
            )
        })
        .collect();
    assert_eq!(install_unit_sums(many), Err(SumFault::TooMany));
    assert_eq!(unit_name("bound_points_0"), None);
}

/// The kernel's tests read the fixture plane's sum as a declaration (`test_hooks`): it is a unit
/// like any declared sum, listed first because it was declared first, and each name is listed
/// once. Core derives no sum of its own: the bridge that did is gone.
#[test]
fn the_fixture_planes_sum_is_a_declared_unit_and_every_name_is_listed_once() {
    let declared = unit_name("tokens").expect("the fixture plane declares the sum");
    assert!(is_sum(declared));
    assert!(declared_sums()
        .iter()
        .any(|sum| *sum.name == *declared && *sum.plane == *crate::test_hooks::FIXTURE_PLANE));
    let mut names = Vec::new();
    each_unit_name(|name| names.push(name));
    assert_eq!(names.first().copied(), Some(declared));
    let distinct: std::collections::BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(distinct.len(), names.len(), "each name once: {names:?}");
    // The list is the one every surface reads: each listed name is a unit.
    for name in names {
        assert_eq!(unit_name(name), Some(name));
    }
}

/// No class counts toward a sum by its name alone: the fixture plane's sum adds its classes on its
/// own lanes (here the unqualified ones), and the same class on a lane of a plane that declared no
/// such sum counts toward nothing of it. Core once counted the four reserved names toward this
/// sum on every lane; nothing in core names them now.
#[test]
fn a_class_counts_toward_a_sum_only_on_the_lanes_of_the_plane_that_declared_it() {
    let foreign = lane("units-fixture-i", "line-1");
    let counts = [("input", whole(5)), ("output", whole(2))];
    assert!(counts_toward("tokens", "bare-lane", "input"));
    assert!(!counts_toward("tokens", &foreign, "input"));
    assert_eq!(
        total_of("tokens", "bare-lane", counts.iter().copied()),
        Ok(whole(7))
    );
    assert_eq!(
        total_of("tokens", &foreign, counts.iter().copied()),
        Ok(Count::ZERO)
    );
}

#[test]
fn a_configured_name_is_kept_once_and_a_bad_one_is_not_kept() {
    let first = intern_unit_name("configured_only_points").unwrap();
    let again = intern_unit_name("configured_only_points").unwrap();
    assert!(std::ptr::eq(first, again), "the same text is kept once");
    assert_eq!(first, "configured_only_points");
    // A class's grammar is kept too (dots and colons).
    assert_eq!(
        intern_unit_name("fixture.request_bytes"),
        Some("fixture.request_bytes")
    );
    assert_eq!(intern_unit_name("Not A Name"), None);
    assert_eq!(intern_unit_name(""), None);
    // Keeping a name declares nothing: it is no unit until a plane declares it.
    assert_eq!(unit_name("configured_only_points"), None);
    // A declared name comes back as the declaration's own text.
    install_unit_sums(vec![sum(
        "units-fixture-g",
        "declared_first_points",
        &["widgets"],
    )])
    .unwrap();
    let declared = unit_name("declared_first_points").unwrap();
    assert!(std::ptr::eq(
        intern_unit_name("declared_first_points").unwrap(),
        declared
    ));
}

#[test]
fn an_earlier_name_resolves_to_the_class_its_plane_declared() {
    let name = |word: &str, class: &str| LegacyName {
        word: word.into(),
        class: class.into(),
    };
    install_legacy_names(vec![
        name("old_widget_count", "widgets"),
        name("old_widget_price", "widgets"),
        name("old_gadget_count", "gadgets"),
    ])
    .unwrap();
    assert_eq!(legacy_class("old_widget_count"), Some("widgets"));
    assert_eq!(legacy_class("old_gadget_count"), Some("gadgets"));
    assert_eq!(legacy_class("never_a_column"), None);
    // A reader holding only its own member names finds the member of a class.
    let columns = ["old_gadget_count", "old_widget_count"];
    assert_eq!(
        legacy_word_of("widgets", &columns),
        Some("old_widget_count")
    );
    assert_eq!(legacy_word_of("sprockets", &columns), None);
    // The same pair again changes nothing; the word for another class is refused.
    assert_eq!(
        install_legacy_names(vec![name("old_widget_count", "widgets")]),
        Ok(())
    );
    assert_eq!(
        install_legacy_names(vec![name("old_widget_count", "gadgets")]),
        Err(Box::<str>::from("old_widget_count"))
    );
    assert_eq!(legacy_class("old_widget_count"), Some("widgets"));
}

#[test]
fn a_total_uses_the_same_unit_declarations_for_every_class() {
    let unit = "published_mid_total";
    let plane = "units-fixture-mid-total";
    let own = lane(plane, "line");
    let counts = [(unit, whole(3)), ("widgets", whole(5))];
    let during_publish = counts.into_iter().inspect(|(class, _)| {
        if *class == "widgets" {
            install_unit_sums(vec![sum(plane, unit, &["widgets"])]).unwrap();
        }
    });
    assert_eq!(total_of(unit, &own, during_publish), Ok(whole(3)));
    assert_eq!(total_of(unit, &own, counts), Ok(whole(5)));
}

/// A sum adds at most 64 classes: 64 are admitted, 65 are refused as a class-count fault.
#[test]
fn max_sum_classes_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_SUM_CLASSES, 64);
    let classes = |n: usize| (0..n).map(|i| format!("class_{i}")).collect::<Vec<_>>();
    let sum_of = |plane: &str, n: usize| {
        let names = classes(n);
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        sum(plane, "capped_points", &refs)
    };
    assert_eq!(install_unit_sums(vec![sum_of("units-cap-at", 64)]), Ok(()));
    assert_eq!(
        install_unit_sums(vec![sum_of("units-cap-over", 65)]),
        Err(SumFault::Classes)
    );
    assert_eq!(
        install_unit_sums(vec![sum_of("units-cap-none", 0)]),
        Err(SumFault::Classes)
    );
}
