// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The fleet cap judges a count cap by the unit the bucket names: a made-up unit a plane declared
//! is refused at its cap under its own name, and counts only its own members on its own plane's
//! lanes.

use std::collections::BTreeMap;

use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::RawRateEra;

use super::*;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::PLANE_LANE_SEP;

const FIXTURE_PLANE: &str = "s4-fleet-fixture";
const FIXTURE_SUM: &str = "s4_widget_points";
const BUCKET: &str = "group:s4-fleet@day";
const CAP: u64 = 100;
const WINDOW: u64 = 0;

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: FIXTURE_SUM.into(),
        plane: FIXTURE_PLANE.into(),
        fallback: false,
        classes: vec![Box::<str>::from("widgets"), Box::<str>::from("gadgets")].into(),
    }])
    .expect("the fixture sum installs");
}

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

fn post(cell: &mut BudgetCell, lane: &str, rows: &[(&str, u64)]) {
    cell.accrue_raw(lane, RawRateEra::legacy(0), &counts(rows))
        .expect("fixture accrual");
}

/// A capped bucket whose only cap is the count cap in `unit_caps`, as the resolved cost model
/// lends a group bucket's named caps to its chain.
fn bucket<'a>(unit_caps: &'a [(&'static str, u64)]) -> crate::cost::ChainBucket<'a> {
    crate::cost::ChainBucket {
        bucket_id: BUCKET,
        group_name: Some("s4-fleet"),
        window: "day",
        unit_caps,
        ..crate::cost::ChainBucket::default()
    }
}

fn enabled() -> FleetCaps {
    let fleet = FleetCaps::default();
    fleet.enabled.store(true, Ordering::Release);
    fleet
}

#[test]
fn a_made_up_unit_cap_is_refused_at_the_fleet_cap_under_its_own_name() {
    install_fixture();
    let cost = crate::cost::CostBasis::flat(0);
    let unit_caps = [(FIXTURE_SUM, CAP)];
    let bucket = bucket(&unit_caps);
    let cap_micros = u128::try_from(whole_count(CAP).micros()).unwrap();
    let caps = caps_of(&bucket).expect("a named count cap makes the bucket capped");
    assert_eq!(
        caps,
        Caps {
            requests: None,
            spend: None,
        }
    );
    let named = units_of(&bucket);
    assert_eq!(&named[..], &[(FIXTURE_SUM, cap_micros)]);
    let fleet = enabled();
    let mut cell = BudgetCell::fresh(WINDOW);

    // No lease yet: refused under the unit's name, as one waiting on its first top-up.
    assert_eq!(
        fleet.check(&bucket, Some(&cell), WINDOW, &cost, 0),
        Err(Short {
            metric: FIXTURE_SUM,
            exhausted: false,
        })
    );

    // The fleet granted this node the whole cap and has no more to give.
    let base = figures_with(&caps, &named, Some(&cell), WINDOW, &cost).unwrap();
    let mut lease = Lease::open(WINDOW, caps, named, base);
    lease.granted = Figures {
        units: [cap_micros].into_iter().collect(),
        ..Figures::default()
    };
    lease.exhausted = true;
    fleet.leases().insert(String::from(BUCKET), lease);

    let own = lane(FIXTURE_PLANE, "line-1");
    post(&mut cell, &own, &[("widgets", CAP - 3), ("gadgets", 2)]);
    // Another plane's lane with the same class names, and a class the sum does not add on the
    // plane's own lane, count toward nothing of this unit.
    post(
        &mut cell,
        &lane("s4-fleet-other", "line-1"),
        &[("widgets", 1_000), ("gadgets", 1_000)],
    );
    post(&mut cell, &own, &[("sprockets", 1_000)]);
    assert_eq!(cell.unit_total(FIXTURE_SUM), whole_count(CAP - 1));
    assert_eq!(
        fleet.check(&bucket, Some(&cell), WINDOW, &cost, 0),
        Ok(()),
        "one under the cap admits"
    );

    post(&mut cell, &own, &[("gadgets", 1)]);
    assert_eq!(
        fleet.check(&bucket, Some(&cell), WINDOW, &cost, 0),
        Err(Short {
            metric: FIXTURE_SUM,
            exhausted: true,
        }),
        "at the cap the fleet refuses under the unit's name"
    );
    // The bucket caps no budget: its budget is never read as spent.
    assert!(!fleet.budget_spent(&bucket, Some(&cell), WINDOW, &cost));
}

#[test]
fn a_bucket_with_no_named_count_cap_judges_no_count() {
    let unit_caps: [(&'static str, u64); 0] = [];
    assert_eq!(caps_of(&bucket(&unit_caps)), None);
    let named = [("s4_other_points", 7)];
    let named = bucket(&named);
    assert_eq!(&units_of(&named)[..], &[("s4_other_points", cap_micros(7))]);
    assert_eq!(
        first_metric(&caps_of(&named).unwrap(), &units_of(&named)),
        "s4_other_points"
    );
}
