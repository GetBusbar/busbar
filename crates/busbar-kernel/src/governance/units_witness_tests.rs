// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE WITNESS of the one list of units, written before the code that satisfies it: a plane core
//! has never heard of declares a sum, and the operator's surfaces take its name exactly as they
//! take any other unit's. Red until the limit grammar reads its unit names from the list
//! (`governance::units`) and a budget may name a unit; it turns green in that change and no line
//! of core names the fixture.

use super::*;
use crate::config::LimitCfg;

fn fixture() {
    install_unit_sums(vec![UnitSum {
        name: "widget_points".into(),
        plane: "units-witness".into(),
        fallback: false,
        classes: ["widgets", "gadgets"]
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
    }])
    .unwrap();
}

fn limit(yaml: &str) -> Result<LimitCfg, String> {
    busbar_contract::yaml::from_str::<LimitCfg>(yaml).map_err(|refusal| refusal.to_string())
}

/// A rate limit on a declared unit: `{ <unit>: <amount>, per: <window> }`.
#[test]
fn a_declared_unit_is_rate_limited_under_its_own_name() {
    fixture();
    let parsed =
        limit("{ widget_points: 50, per: minute }").expect("a declared unit is a limit key");
    assert_eq!(parsed.amount, 50);
    // A single class is a unit too.
    limit("{ widgets: 5, per: hour }").expect("a class is a limit key");
}

/// A hard budget on a declared unit, in the grammar of the money budget: `budget` is the cap,
/// `of` names what is counted; without `of` it is money, as every existing configuration writes.
#[test]
fn a_declared_unit_takes_a_monthly_hard_budget() {
    fixture();
    let parsed = limit("{ budget: 10000, of: widget_points, per: month }")
        .expect("a budget may name a declared unit");
    assert_eq!(parsed.amount, 10000);
    limit("{ budget: 10000, of: widget_points, per: month, on_exhaustion: finish }")
        .expect("a unit budget takes the money budget's settings");
    // The money budget is unchanged.
    assert_eq!(
        limit("{ budget: 1000000, per: month }").unwrap().amount,
        1_000_000
    );
}

/// The limit and the budget surfaces accept the identical name set: every name of the one list.
#[test]
fn limits_and_budgets_accept_every_name_of_the_one_list() {
    fixture();
    let mut names = Vec::new();
    each_unit_name(|name| names.push(name));
    assert!(names.contains(&"widget_points"));
    for name in names {
        limit(&format!("{{ \"{name}\": 1, per: day }}"))
            .unwrap_or_else(|refusal| panic!("limit on `{name}`: {refusal}"));
        limit(&format!("{{ budget: 1, of: \"{name}\", per: month }}"))
            .unwrap_or_else(|refusal| panic!("budget of `{name}`: {refusal}"));
    }
}
