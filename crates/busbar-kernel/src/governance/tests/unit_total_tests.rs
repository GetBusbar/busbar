// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A budget cell's count of any unit by name: the bridged sum reads exactly what the fixed reader
//! reads, and a sum a plane declared reads only its own members on its own plane's lanes.

use std::collections::BTreeMap;

use busbar_contract::records::RESERVED_UNITS;

use super::units::{each_unit_name, install_unit_sums, UnitSum};
use super::*;

const FIXTURE_PLANE: &str = "s1-fixture";
const FIXTURE_SUM: &str = "s1_widget_points";

fn lane(plane: &str, subject: &str) -> String {
    let mut lane = String::from(plane);
    lane.push(PLANE_LANE_SEP);
    lane.push_str(subject);
    lane
}

fn counts(rows: &[(&str, u64)]) -> BTreeMap<String, Count> {
    rows.iter()
        .map(|(class, n)| (String::from(*class), whole_count(*n)))
        .collect()
}

/// The sum core still derives itself: the first name the unit list prints, read from the list
/// rather than written here.
fn bridged_name() -> &'static str {
    let mut first = None;
    each_unit_name(|name| {
        first.get_or_insert(name);
    });
    first.expect("the unit list names the bridged sum first")
}

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: FIXTURE_SUM.into(),
        plane: FIXTURE_PLANE.into(),
        fallback: false,
        classes: vec![Box::<str>::from("widgets"), Box::<str>::from("gadgets")].into(),
    }])
    .expect("the fixture sum installs");
}

#[test]
fn the_bridged_unit_total_equals_the_fixed_reader_over_reserved_and_open_classes() {
    let era = RawRateEra::legacy(0);
    let mut cell = BudgetCell::fresh(0);
    let [a, b, c, d] = RESERVED_UNITS;
    cell.accrue_raw(
        "lane-one",
        era,
        &counts(&[(a, 11), (b, 13), (c, 17), (d, 19), ("widgets", 1_000)]),
    )
    .unwrap();
    cell.accrue_raw(
        &lane("s1-other", "line"),
        era,
        &counts(&[(a, 2), (d, 3), ("widgets", 500)]),
    )
    .unwrap();
    let bridged = bridged_name();
    assert_eq!(cell.unit_total(bridged), cell.total_tokens());
    // The four reserved classes on both lanes, and never the open class.
    assert_eq!(
        cell.unit_total(bridged),
        whole_count(11 + 13 + 17 + 19 + 2 + 3)
    );
    // An open class is a unit by its own name, on every lane that holds it.
    assert_eq!(cell.unit_total("widgets"), whole_count(1_500));
    // A fresh cell holds nothing of any unit.
    assert_eq!(BudgetCell::fresh(0).unit_total(bridged), Count::ZERO);
}

#[test]
fn a_declared_sum_totals_only_its_members_on_its_own_planes_lanes() {
    install_fixture();
    let era = RawRateEra::legacy(0);
    let own = lane(FIXTURE_PLANE, "line-1");
    let own_too = lane(FIXTURE_PLANE, "line-2");
    let other = lane("s1-other", "line-1");
    let mut cell = BudgetCell::fresh(0);
    let [a, ..] = RESERVED_UNITS;
    cell.accrue_raw(
        &own,
        era,
        &counts(&[("widgets", 5), ("gadgets", 2), ("sprockets", 100), (a, 7)]),
    )
    .unwrap();
    cell.accrue_raw(&own_too, era, &counts(&[("gadgets", 4)]))
        .unwrap();
    // The same class names on another plane's lane, and on an unqualified lane this plane does
    // not own, count toward nothing of this sum.
    cell.accrue_raw(
        &other,
        era,
        &counts(&[("widgets", 1_000), ("gadgets", 1_000)]),
    )
    .unwrap();
    cell.accrue_raw("bare-lane", era, &counts(&[("widgets", 3_000)]))
        .unwrap();
    assert_eq!(cell.unit_total(FIXTURE_SUM), whole_count(5 + 2 + 4));
    // A class that is no member stays its own unit, untouched by the sum.
    assert_eq!(cell.unit_total("sprockets"), whole_count(100));
    // The bridged reader is unchanged by the installed sum.
    assert_eq!(cell.unit_total(bridged_name()), cell.total_tokens());
    // A name nothing declares holds nothing.
    assert_eq!(cell.unit_total("never_declared_points"), Count::ZERO);
}

#[test]
fn unit_series_lists_only_the_members_of_the_named_sum_on_the_lane() {
    install_fixture();
    let own = lane(FIXTURE_PLANE, "line-1");
    let other = lane("s1-other", "line-1");
    let [a, ..] = RESERVED_UNITS;
    let held = counts(&[("widgets", 5), ("gadgets", 2), ("sprockets", 100), (a, 7)]);
    let series = unit_series(FIXTURE_SUM, &own, &held);
    assert_eq!(series.len(), 2, "{series:?}");
    assert!(series.contains(&(String::from("widgets"), whole_count(5))));
    assert!(series.contains(&(String::from("gadgets"), whole_count(2))));
    assert!(unit_series(FIXTURE_SUM, &other, &held).is_empty());
    assert_eq!(
        unit_series("sprockets", &own, &held),
        vec![(String::from("sprockets"), whole_count(100))]
    );
}

/// The derived usage view carries one count per sum of the list, the cell's rows plus the
/// observed lanes, and its leading entry is the first name of the list (the bridged sum): the
/// figure the report's fixed member keeps, equal to what the fixed reader gave.
#[test]
fn the_derived_view_counts_every_sum_and_leads_with_the_first_name_of_the_list() {
    use crate::persistence::observations::BudgetTotal;
    install_fixture();
    let era = RawRateEra::legacy(0);
    let own = lane(FIXTURE_PLANE, "line-1");
    let mut cell = BudgetCell::fresh(0);
    let [a, b, ..] = RESERVED_UNITS;
    cell.accrue_raw(&own, era, &counts(&[("widgets", 5), (a, 7)]))
        .unwrap();
    let observed = BudgetTotal {
        units: BTreeMap::from([(own.clone(), counts(&[("gadgets", 4), (b, 3)]))]),
        ..BudgetTotal::default()
    };
    let (lead, units) = super::state::native_runtime::sum_counts(&cell, &observed).unwrap();
    assert_eq!(
        lead,
        cell.total_tokens().checked_add(whole_count(3)).unwrap(),
        "the leading figure is the fixed reader's count plus the observed members"
    );
    assert_eq!(units.first(), Some(&(bridged_name(), lead)));
    assert_eq!(
        units
            .iter()
            .find(|(name, _)| *name == FIXTURE_SUM)
            .map(|(_, total)| *total),
        Some(whole_count(5 + 4)),
        "a declared sum counts its members on the cell and on the observed lane"
    );
    assert!(
        units.iter().all(|(name, _)| super::units::is_sum(name)),
        "the view lists sums only"
    );
    let (alone, _) =
        super::state::native_runtime::sum_counts(&cell, &BudgetTotal::default()).unwrap();
    assert_eq!(alone, cell.total_tokens());
}

#[test]
fn reporting_refuses_an_overflowing_sum_of_representable_raw_counts() {
    use crate::persistence::observations::BudgetTotal;
    install_fixture();
    let mut cell = BudgetCell::fresh(0);
    let era = RawRateEra::legacy(0);
    for (key, n) in [("line-1", Count::MAX), ("line-2", Count::ONE)] {
        cell.accrue_raw(
            &lane(FIXTURE_PLANE, key),
            era,
            &BTreeMap::from([("widgets".to_owned(), n)]),
        )
        .unwrap();
    }
    assert!(super::state::native_runtime::sum_counts(&cell, &BudgetTotal::default()).is_err());
}

#[test]
fn a_shared_class_name_counts_on_a_lane_outside_the_sum_owner() {
    install_fixture();
    assert!(super::units::counts_toward(
        FIXTURE_SUM,
        &lane("other", "x"),
        FIXTURE_SUM
    ));
    assert!(!super::units::counts_toward(
        FIXTURE_SUM,
        &lane(FIXTURE_PLANE, "x"),
        FIXTURE_SUM
    ));
}
