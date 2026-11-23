// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic rate-card price view: a priced class, a configured-but-unholdable class, and an
//! absent class are three different answers and must never collapse into one another.

use super::ClassRates;

fn fixture() -> ClassRates {
    ClassRates::from_pairs([
        ("widgets", Some(1_500)),
        ("gadgets", None),
        ("widget_points", Some(0)),
    ])
}

#[test]
fn a_priced_class_reads_its_exact_rate() {
    let rates = fixture();
    assert_eq!(rates.get("widgets"), Some(Some(1_500)));
    assert_eq!(
        rates.get("widget_points"),
        Some(Some(0)),
        "a zero rate is a real, free price, not unpriced"
    );
}

#[test]
fn an_unholdable_rate_reads_none_not_zero() {
    let rates = fixture();
    assert_eq!(rates.get("gadgets"), Some(None));
    assert_ne!(rates.get("gadgets"), Some(Some(0)));
}

#[test]
fn an_absent_class_is_unpriced() {
    let rates = fixture();
    assert_eq!(rates.get("sprockets"), None);
    assert_eq!(rates.get(""), None);
    assert_eq!(rates.get("Widgets"), None, "class names match exactly");
    assert_eq!(ClassRates::default().get("widgets"), None);
    assert!(ClassRates::default().is_empty());
}

#[test]
fn iter_yields_every_pair_in_first_seen_order() {
    let rates = fixture();
    let mut it = rates.iter();
    assert_eq!(it.next(), Some(("widgets", Some(1_500))));
    assert_eq!(it.next(), Some(("gadgets", None)));
    assert_eq!(it.next(), Some(("widget_points", Some(0))));
    assert_eq!(it.next(), None);
    assert_eq!(rates.len(), 3);
}

#[test]
fn a_repeated_class_with_one_rate_keeps_it() {
    let rates = ClassRates::from_pairs([
        (String::from("widgets"), Some(7)),
        (String::from("widgets"), Some(7)),
    ]);
    assert_eq!(rates.len(), 1);
    assert_eq!(rates.get("widgets"), Some(Some(7)));
}

#[test]
fn a_repeated_class_with_conflicting_rates_refuses_instead_of_picking_one() {
    let rates = ClassRates::from_pairs([
        ("widgets", Some(7)),
        ("gadgets", Some(2)),
        ("widgets", Some(9)),
    ]);
    assert_eq!(rates.len(), 2);
    assert_eq!(rates.get("widgets"), Some(None));
    assert_eq!(rates.get("gadgets"), Some(Some(2)));
    // A conflict never turns back into a price, even if a later pair repeats an earlier rate.
    let again = ClassRates::from_pairs([
        ("widgets", Some(7)),
        ("widgets", Some(9)),
        ("widgets", None),
        ("widgets", Some(7)),
    ]);
    assert_eq!(again.get("widgets"), Some(None));
}
