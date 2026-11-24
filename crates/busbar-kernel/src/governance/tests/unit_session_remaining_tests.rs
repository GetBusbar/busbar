// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The REMAINING COUNT of every budget of a unit on a unit's chain, carried beside the money
//! micros in [`SessionRemaining`]: the least per unit, split hard / finish as money is, read from
//! the bucket's settled count in the window (design c3, the live cut of a budget on any unit).

use std::collections::BTreeMap;

use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::{UnitRate, PLANE_LANE_SEP};

use super::{SessionRemaining, UnitRemaining};
use crate::config::groups::{GroupCfg, LimitCfg};
use crate::cost::CostBasis;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{GovState, VirtualKey};

/// One unit bucket's row: bucket id, unit, used, remaining, remaining micros.
type UnitRow<'a> = (
    &'a str,
    Option<&'a str>,
    Option<Count>,
    Option<Count>,
    Option<i64>,
);

/// The plane that declares the fixture sum: a name no other test uses.
const PLANE: &str = "blive-remaining-own";
/// A plane that ledgers a class of the same name but declares no sum.
const OTHER_PLANE: &str = "blive-remaining-other";
const SUM: &str = "widget_points";
/// 2023-11-14 22:13:20 UTC: mid-month.
const NOW: u64 = 1_700_000_000;

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: SUM.into(),
        plane: PLANE.into(),
        fallback: false,
        classes: vec!["widgets".into(), "gadgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
}

fn lane(plane: &str) -> String {
    format!("{plane}{PLANE_LANE_SEP}line-1")
}

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

/// Group `g` with `limits` (one limit map each, through the config grammar), over a `rate_card`
/// that prices both planes' classes (a lane with no price leaves its spend underivable, which
/// the money figures read as dry; that is money's rule, not the unit budget's).
fn rates(limits: &[String]) -> CostBasis {
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: limits
                .iter()
                .map(|yaml| {
                    busbar_contract::yaml::from_str::<LimitCfg>(yaml).expect("the limit parses")
                })
                .collect(),
            ..Default::default()
        },
    )]);
    let rate = || crate::config::RateEntryCfg {
        units: BTreeMap::from([
            (
                "widgets".into(),
                UnitRate::from_whole_micros(1).expect("a rate"),
            ),
            (
                "gadgets".into(),
                UnitRate::from_whole_micros(1).expect("a rate"),
            ),
        ]),
    };
    let prices = BTreeMap::from([(lane(PLANE), rate()), (lane(OTHER_PLANE), rate())]);
    CostBasis::resolve_parts(Some(&prices), 0, &groups)
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: id.into(),
        generation_hash: format!("h:{id}"),
        name: id.into(),
        enabled: true,
        group: Some("g".into()),
        revision: 1,
        ..Default::default()
    }
}

fn counts(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(c, n)| (c.to_string(), *n)).collect()
}

fn whole(n: i128) -> Count {
    Count::from_integer(n).expect("a whole count")
}

#[tokio::test]
async fn the_remaining_count_of_each_unit_budget_is_carried_split_hard_and_finish() {
    install_fixture();
    let g = gov().await;
    let cm = rates(&[
        format!("{{ budget: 100, of: {SUM}, per: month }}"),
        format!("{{ budget: 80, of: {SUM}, per: month }}"),
        format!("{{ budget: 500, of: {SUM}, per: day, on_exhaustion: finish }}"),
    ]);
    let k = key("vk_blive_remaining_split");
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(PLANE),
        &counts(&[("widgets", 30), ("gadgets", 10)]),
        NOW,
    );
    // The same class names on a plane that declares no such sum count nothing toward it.
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OTHER_PLANE),
        &counts(&[("widgets", 1_000)]),
        NOW,
    );
    let remaining = g.session_budget_remaining(&cm, &k, NOW, "", "");
    assert_eq!(remaining.hard, None, "no money budget on the chain");
    assert_eq!(remaining.finish, None);
    assert_eq!(
        remaining.units.as_slice(),
        &[UnitRemaining {
            unit: SUM,
            hard: Some(whole(40)),
            finish: Some(whole(460)),
            finish_limit: Some(busbar_contract::kept::Text::fixed("group:g@day")),
        }],
        "the least hard cap (80) less the 40 counted; the finish budget's 500 less 40, named by its bucket"
    );
}

#[tokio::test]
async fn a_unit_budget_past_its_cap_has_none_left_and_a_chain_without_one_carries_no_unit() {
    install_fixture();
    let g = gov().await;
    let cm = rates(&[format!("{{ budget: 10, of: {SUM}, per: month }}")]);
    let k = key("vk_blive_remaining_dry");
    g.record_usage(&cm, &k, "", &lane(PLANE), &counts(&[("gadgets", 25)]), NOW);
    let remaining = g.session_budget_remaining(&cm, &k, NOW, "", "");
    assert_eq!(remaining.units.len(), 1);
    assert_eq!(
        remaining.units[0].hard,
        Some(Count::ZERO),
        "never below zero"
    );

    let money_only = rates(&["{ budget: 1, per: month }".to_string()]);
    let remaining = g.session_budget_remaining(&money_only, &k, NOW, "", "");
    assert!(remaining.units.is_empty(), "money is never a unit budget");
    assert!(remaining.hard.is_some(), "the money figure is unchanged");
    assert_eq!(SessionRemaining::default().units.len(), 0);
}

#[tokio::test]
async fn the_money_rows_carry_no_unit_facts_and_serialize_byte_identically() {
    install_fixture();
    let g = gov().await;
    let cm = rates(&[
        "{ budget: 1, per: month }".to_string(),
        format!("{{ budget: 100, of: {SUM}, per: month }}"),
    ]);
    let k = key("vk_blive_remaining_rows");
    g.record_usage(&cm, &k, "", &lane(PLANE), &counts(&[("widgets", 40)]), NOW);
    let states = g.budget_state(&cm, &k, NOW);
    assert!(!states.is_empty());
    // The money rows come first, one per bucket; the state of each budget of a unit follows them.
    let mut buckets: Vec<&str> = states.iter().map(|s| s.bucket_id.as_str()).collect();
    buckets.sort();
    buckets.dedup();
    let (money_rows, unit_rows) = states.split_at(buckets.len());
    assert!(
        money_rows
            .iter()
            .all(|s| s.unit.is_none() && s.used.is_none() && s.remaining.is_none()),
        "the money rows carry no unit facts"
    );
    let month = money_rows
        .iter()
        .find(|s| s.bucket_id == "group:g@month")
        .expect("the group's monthly bucket");
    assert_eq!(
        unit_rows,
        [busbar_contract::hooks::BudgetBucketState {
            unit: Some(SUM.into()),
            used: Some(whole(40)),
            remaining: Some(whole(60)),
            remaining_micros: None,
            ..month.clone()
        }],
        "one state per (bucket, unit): the unit named, its count used and left, no money remaining"
    );

    // A money row serializes byte-identically: the unit fields are absent, not null.
    let money = busbar_contract::hooks::BudgetBucketState {
        bucket_id: "k".into(),
        budget_group: None,
        member_set: None,
        spend_micros_at_current_rate: 5,
        remaining_micros: Some(7),
        window_start: 0,
        budget_period: "total".into(),
        unit: None,
        used: None,
        remaining: None,
    };
    assert_eq!(
        busbar_contract::json::to_string(&money).expect("serializes"),
        r#"{"bucket_id":"k","budget_group":null,"spend_micros_at_current_rate":5,"remaining_micros":7,"window_start":0,"budget_period":"total"}"#
    );
    let read: busbar_contract::hooks::BudgetBucketState =
        busbar_contract::json::parse_str(r#"{"bucket_id":"k","budget_group":null,"spend_micros_at_current_rate":5,"remaining_micros":7,"window_start":0,"budget_period":"total"}"#)
            .expect("a row without the unit fields reads");
    assert_eq!(read, money);

    // The state of a budget of a unit names the unit with its exact counts.
    let unit = busbar_contract::hooks::BudgetBucketState {
        unit: Some(SUM.into()),
        used: Some(whole(40)),
        remaining: Some(whole(60)),
        remaining_micros: None,
        spend_micros_at_current_rate: 0,
        ..money
    };
    let unit_json = busbar_contract::json::to_string(&unit).expect("serializes");
    assert!(
        unit_json.contains(r#""unit":"widget_points","used":40,"remaining":60"#),
        "{unit_json}"
    );
    let back: busbar_contract::hooks::BudgetBucketState =
        busbar_contract::json::parse_str(&unit_json).expect("reads back");
    assert_eq!(back, unit);
}

/// One state per (bucket, unit): two budgets of one unit on one bucket are one state, the
/// tighter cap's, and each bucket's budget of the unit is its own state, after every money row.
#[tokio::test]
async fn each_bucket_states_each_unit_once_with_its_tightest_budget() {
    install_fixture();
    let g = gov().await;
    let cm = rates(&[
        format!("{{ budget: 100, of: {SUM}, per: month }}"),
        format!("{{ budget: 80, of: {SUM}, per: month }}"),
        format!("{{ budget: 500, of: {SUM}, per: day }}"),
    ]);
    let k = key("vk_hfacts_unit_states");
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(PLANE),
        &counts(&[("widgets", 30), ("gadgets", 10)]),
        NOW,
    );
    let states = g.budget_state(&cm, &k, NOW);
    let units: Vec<UnitRow<'_>> = states
        .iter()
        .filter(|s| s.unit.is_some())
        .map(|s| {
            (
                s.bucket_id.as_str(),
                s.unit.as_deref(),
                s.used,
                s.remaining,
                s.remaining_micros,
            )
        })
        .collect();
    let mut by_bucket = units;
    by_bucket.sort_by(|a, b| a.0.cmp(b.0));
    assert_eq!(
        by_bucket,
        [
            (
                "group:g@day",
                Some(SUM),
                Some(whole(40)),
                Some(whole(460)),
                None
            ),
            (
                "group:g@month",
                Some(SUM),
                Some(whole(40)),
                Some(whole(40)),
                None
            ),
        ],
        "{states:?}"
    );
    let first_unit = states
        .iter()
        .position(|s| s.unit.is_some())
        .expect("a unit state");
    assert!(
        states[first_unit..].iter().all(|s| s.unit.is_some()),
        "the unit states follow every money row: {states:?}"
    );
}

#[tokio::test]
async fn zero_observation_refreshes_prune_only_their_own_window() {
    use crate::persistence::observations::BudgetTotal;

    let state = gov().await;
    let reserved = BudgetTotal {
        reserved_nanos: 5000,
        ..BudgetTotal::default()
    };
    state.cache_observation_total("group", 1, reserved.clone());
    state.cache_observation_total("group", 2, reserved.clone());
    for window in 2..100 {
        state.cache_observation_total("group", window, BudgetTotal::default());
    }
    {
        let view = state.observation_view.read().unwrap();
        assert_eq!(view["group"].len(), 1);
        assert_eq!(view["group"][&1], reserved);
    }
    state.cache_observation_total("group", 1, BudgetTotal::default());
    assert!(state.observation_view.read().unwrap().is_empty());
}
