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
use crate::cost::CostModel;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{GovState, VirtualKey};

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
fn rates(limits: &[String]) -> CostModel {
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
        ..Default::default()
    };
    let prices = BTreeMap::from([(lane(PLANE), rate()), (lane(OTHER_PLANE), rate())]);
    CostModel::resolve_parts(Some(&prices), 0, &groups)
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
    let remaining = g.session_budget_remaining(&cm, &k, NOW, "");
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
    let remaining = g.session_budget_remaining(&cm, &k, NOW, "");
    assert_eq!(remaining.units.len(), 1);
    assert_eq!(
        remaining.units[0].hard,
        Some(Count::ZERO),
        "never below zero"
    );

    let money_only = rates(&["{ budget: 1, per: month }".to_string()]);
    let remaining = g.session_budget_remaining(&money_only, &k, NOW, "");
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
    assert!(
        states
            .iter()
            .all(|s| s.unit.is_none() && s.used.is_none() && s.remaining.is_none()),
        "the money rows carry no unit facts"
    );

    // A money row serializes byte-identically: the unit fields are absent, not null.
    let money = busbar_contract::hooks::BudgetBucketState {
        bucket_id: "k".into(),
        budget_group: None,
        pool: None,
        spend_micros_at_current_rate: 5,
        remaining_micros: Some(7),
        window_start: 0,
        budget_period: "total".into(),
        unit: None,
        used: None,
        remaining: None,
    };
    assert_eq!(
        serde_json::to_string(&money).expect("serializes"),
        r#"{"bucket_id":"k","budget_group":null,"spend_micros_at_current_rate":5,"remaining_micros":7,"window_start":0,"budget_period":"total"}"#
    );
    let read: busbar_contract::hooks::BudgetBucketState =
        serde_json::from_str(r#"{"bucket_id":"k","budget_group":null,"spend_micros_at_current_rate":5,"remaining_micros":7,"window_start":0,"budget_period":"total"}"#)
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
    let unit_json = serde_json::to_string(&unit).expect("serializes");
    assert!(
        unit_json.contains(r#""unit":"widget_points","used":40,"remaining":60"#),
        "{unit_json}"
    );
    let back: busbar_contract::hooks::BudgetBucketState =
        serde_json::from_str(&unit_json).expect("reads back");
    assert_eq!(back, unit);
}
