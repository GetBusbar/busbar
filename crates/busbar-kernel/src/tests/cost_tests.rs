// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::config::RateEntryCfg;
use busbar_contract::json::{self, JsonValueTrait};
use busbar_contract::records::VirtualKey;
use busbar_contract::test_units::{
    RESERVED_UNITS, UNIT_CACHE_READ, UNIT_CACHE_WRITE, UNIT_INPUT, UNIT_OUTPUT,
};
use busbar_kernel_ledger::cost::{whole, Money, MoneyError, Tally, STANDARD_TIER_BP};
use std::collections::BTreeMap;

fn bucket_money<'a>(
    model: &CostBasis,
    rows: impl IntoIterator<Item = (&'a str, &'a BTreeMap<String, u64>)>,
    billable_requests: u64,
) -> Result<Money, MoneyError> {
    let mut tally = Tally::at_rate_card(model.rate_card());
    for (lane, units) in rows {
        tally.row(lane, 0, STANDARD_TIER_BP, unit_counts(units), whole(0))?;
    }
    tally.fee(0, STANDARD_TIER_BP, whole(billable_requests))?;
    tally.money()
}

/// A card of lanes each pricing input and output at the given nano-units per unit and both cache
/// classes at 0.
fn card(entries: &[(&str, u64, u64)]) -> BTreeMap<String, RateEntryCfg> {
    entries
        .iter()
        .map(|(m, i, o)| {
            (
                m.to_string(),
                RateEntryCfg::of([
                    (UNIT_INPUT, *i),
                    (UNIT_OUTPUT, *o),
                    (UNIT_CACHE_READ, 0),
                    (UNIT_CACHE_WRITE, 0),
                ]),
            )
        })
        .collect()
}

fn resolve_card_fee(
    rate_card: Option<&BTreeMap<String, RateEntryCfg>>,
    per_request_fee: i64,
) -> CostBasis {
    CostBasis::resolve_parts(rate_card, per_request_fee, &BTreeMap::new())
}

fn limit(metric: LimitMetric, amount: u64, per: Option<LimitWindow>) -> LimitCfg {
    LimitCfg {
        selected: None,
        of: None,
        metric,
        amount,
        per,
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

#[test]
fn selected_resource_limits_never_enter_request_money_buckets() {
    let groups = busbar_contract::yaml::from_str("team:\n  limits:\n    - {requests: 9, per: minute}\n    - {id: rpm, upstream_resource: p/r, per_key: true, enforcement: process, requests: 1, per: minute}\n    - {id: tpm, upstream_resource: p/r, per_key: true, enforcement: process, tokens: 2, per: minute}").unwrap();
    let cost = CostBasis::resolve_parts(None, 0, &groups);
    let group = cost.group_named("team").unwrap();
    assert_eq!(group.buckets.len(), 1);
    assert_eq!(group.buckets[0].requests_cap, Some(9));
    assert_eq!(
        group.buckets[0].unit_cap(LimitMetric::Unit("tokens").as_str()),
        None
    );
}

fn group(parent: Option<&str>, limits: Vec<LimitCfg>) -> GroupCfg {
    GroupCfg {
        parent: parent.map(str::to_string),
        enabled: true,
        limits,
        ..Default::default()
    }
}

pub(crate) fn key(group: Option<&str>) -> VirtualKey {
    VirtualKey {
        id: "vk_1".into(),
        generation_hash: "h".into(),
        name: "k".into(),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: group.map(String::from),
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

fn toks4(input: u64, output: u64, cache_read: u64, cache_write: u64) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for (k, v) in [
        (UNIT_INPUT, input),
        (UNIT_OUTPUT, output),
        (UNIT_CACHE_READ, cache_read),
        (UNIT_CACHE_WRITE, cache_write),
    ] {
        if v != 0 {
            m.insert(k.to_string(), v);
        }
    }
    m
}

fn toks(input: u64, output: u64) -> BTreeMap<String, u64> {
    toks4(input, output, 0, 0)
}

#[test]
fn absent_rate_card_prices_tokens_at_zero() {
    let cm = resolve_card_fee(None, 3);
    assert!(!cm.pricing_enabled());
    assert!(!cm.lane_unpriced("anything"), "no card = nothing to miss");
    let t = toks(1_000_000, 1_000_000);
    let spend = bucket_money(&cm, [("anything", &t)], 5)
        .and_then(Money::minor_i64)
        .expect("the one function prices");
    assert_eq!(spend, 15, "tokens derive to 0; 5 requests x 3c fee remain");
}

#[test]
fn present_rate_card_derives_integer_spend() {
    let c = card(&[("gpt-5", 2_500, 10_000)]);
    let cm = resolve_card_fee(Some(&c), 0);
    assert!(cm.pricing_enabled());
    let t = toks(1_000_000, 1_000_000);
    let spend = bucket_money(&cm, [("gpt-5", &t)], 0)
        .and_then(Money::minor_i64)
        .expect("the one function prices");
    assert_eq!(spend, 1250);

    let micros = bucket_money(&cm, [("gpt-5", &t)], 0)
        .and_then(Money::micros_i64)
        .expect("the one function prices");
    assert_eq!(micros, 12_500_000);
}

#[test]
fn nano_scale_keeps_sub_micro_precision() {
    let c = BTreeMap::from([(
        "m".to_string(),
        RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 3125),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    let cm = resolve_card_fee(Some(&c), 0);
    let t = toks(8, 0);
    assert_eq!(
        bucket_money(&cm, [("m", &t)], 0).and_then(Money::micros_i64),
        Ok(25)
    );
}

#[test]
fn unknown_model_with_card_is_unpriced_and_refuses() {
    let c = card(&[("gpt-5", 1_000, 1_000)]);
    let cm = resolve_card_fee(Some(&c), 0);
    assert!(cm.lane_unpriced("mystery-model"));
    assert!(!cm.lane_unpriced("gpt-5"));
    let t = toks(1_000_000, 0);
    assert_eq!(
        bucket_money(&cm, [("mystery-model", &t)], 0).and_then(Money::minor_i64),
        Err(busbar_kernel_ledger::cost::MoneyError::LaneUnpriced {
            rate_card_seq: None,
            lane: "mystery-model".to_string(),
        })
    );
}

#[test]
fn reprice_on_read_recomputes_derived_spend() {
    let t = toks(1_000_000, 0);
    let wrong = resolve_card_fee(Some(&card(&[("m", 10_000, 0)])), 0);
    let fixed = resolve_card_fee(Some(&card(&[("m", 5_000, 0)])), 0);
    assert_eq!(
        bucket_money(&wrong, [("m", &t)], 0).and_then(Money::minor_i64),
        Ok(1000)
    );
    assert_eq!(
        bucket_money(&fixed, [("m", &t)], 0).and_then(Money::minor_i64),
        Ok(500),
        "same tokens, corrected rate: derived spend halves on next read"
    );
}

#[test]
fn canonical_money_refuses_an_overflow_never_wraps_or_pins() {
    let cm = resolve_card_fee(Some(&card(&[("m", 1_000_000_000_000_000_000, 0)])), 0);
    let t = toks(u64::MAX, 0);
    assert_eq!(
        bucket_money(&cm, [("m", &t)], 0).and_then(Money::minor_i64),
        Err(busbar_kernel_ledger::cost::MoneyError::Overflow),
        "an over-range total is a refusal, never a pinned figure"
    );
    assert_eq!(
        bucket_money(&cm, [("m", &t)], 0).and_then(Money::micros_i64),
        Err(busbar_kernel_ledger::cost::MoneyError::Overflow)
    );
}

#[test]
fn rate_card_is_sole_cost_source_and_drives_routing_scalar() {
    let c = card(&[("gpt-5", 2_500, 10_000)]);
    let r = c["gpt-5"].class_rates();
    assert_eq!(
        (r.get(UNIT_INPUT), r.get(UNIT_OUTPUT)),
        (Some(Some(2_500)), Some(Some(10_000))),
        "nano-unit rates come straight from the card"
    );

    // Routing reads each class's price off the card (micro-units per unit); the lane's mean of
    // its input and output is the same 6.25 the retired one-number routing scalar gave.
    let cm = resolve_card_fee(Some(&c), 0);
    let input = cm.routing_price("gpt-5", UNIT_INPUT).expect("priced");
    let output = cm.routing_price("gpt-5", UNIT_OUTPUT).expect("priced");
    assert_eq!((input, output), (2.5, 10.0));
    let scalar = (input + output) / 2.0;
    assert!((scalar - 6.25).abs() < f64::EPSILON);

    let err = crate::tests::read_pool("members:\n  - model: gpt-5\n    cost_per_mtok: 4\n")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("cost_per_mtok"),
        "the removed member cost key must fail loudly: {err}"
    );
}

#[test]
fn group_limits_resolve_to_per_window_buckets() {
    let groups = BTreeMap::from([(
        "bob".to_string(),
        group(
            None,
            vec![
                limit(LimitMetric::Requests, 10, Some(LimitWindow::Minute)),
                limit(LimitMetric::Unit("tokens"), 500, Some(LimitWindow::Minute)),
                limit(LimitMetric::Requests, 1000, Some(LimitWindow::Day)),
                limit(LimitMetric::Budget, 200, Some(LimitWindow::Month)),
                limit(LimitMetric::Concurrent, 5, None),
            ],
        ),
    )]);
    let cm = CostBasis::resolve_parts(None, 0, &groups);
    let g = cm.group_named("bob").expect("resolved");
    assert!(g.enabled);
    assert_eq!(g.concurrent_cap, Some(5));
    assert_eq!(g.buckets.len(), 3, "minute, day, month");
    let minute = g.buckets.iter().find(|b| b.window == "minute").unwrap();
    assert_eq!(minute.bucket_id, "group:bob@minute");
    assert_eq!(minute.requests_cap, Some(10));
    assert_eq!(
        minute.unit_cap(LimitMetric::Unit("tokens").as_str()),
        Some(500)
    );
    assert_eq!(minute.budget_cap, None);
    let day = g.buckets.iter().find(|b| b.window == "day").unwrap();
    assert_eq!(day.requests_cap, Some(1000));
    let month = g.buckets.iter().find(|b| b.window == "month").unwrap();
    assert_eq!(month.budget_cap, Some(200));
    for b in &g.buckets {
        assert_eq!(
            b.unit_cap(LimitMetric::Unit("tokens").as_str()),
            (b.window == "minute").then_some(500)
        );
    }
    let k = key(Some("bob"));
    for b in cm.chain_for(&k).expect("resolves").iter() {
        assert_eq!(
            b.unit_cap(LimitMetric::Unit("tokens").as_str()),
            (b.bucket_id == "group:bob@minute").then_some(500)
        );
    }
}

#[test]
fn duplicate_metric_same_window_keeps_the_minimum() {
    let groups = BTreeMap::from([(
        "g".to_string(),
        group(
            None,
            vec![
                limit(LimitMetric::Requests, 100, Some(LimitWindow::Minute)),
                limit(LimitMetric::Requests, 7, Some(LimitWindow::Minute)),
                limit(LimitMetric::Concurrent, 9, None),
                limit(LimitMetric::Concurrent, 3, None),
            ],
        ),
    )]);
    let cm = CostBasis::resolve_parts(None, 0, &groups);
    let g = cm.group_named("g").unwrap();
    assert_eq!(g.buckets[0].requests_cap, Some(7));
    assert_eq!(g.concurrent_cap, Some(3));
}

#[test]
fn an_empty_group_plan_matches_only_an_ungrouped_key() {
    let groups = BTreeMap::from([("team".to_owned(), group(None, Vec::new()))]);
    let cm = CostBasis::resolve_parts(None, 0, &groups);
    let ungrouped = key(None);
    let empty = cm.plan_chain(&ungrouped).expect("ungrouped plan");
    assert!(cm.admitted_chain(&ungrouped, &empty).is_some());
    let grouped = key(Some("team"));
    assert!(cm.admitted_chain(&grouped, &empty).is_none());
    let rebuilt = cm
        .chain_carried(&grouped, Some(&empty))
        .expect("known group");
    assert_eq!(rebuilt.group_indices(), &[0]);
}

#[test]
fn chain_resolves_key_then_group_window_buckets() {
    let groups = BTreeMap::from([
        (
            "acme".to_string(),
            group(
                None,
                vec![limit(LimitMetric::Budget, 10_000, Some(LimitWindow::Month))],
            ),
        ),
        (
            "growth".to_string(),
            group(
                Some("acme"),
                vec![
                    limit(LimitMetric::Requests, 50, Some(LimitWindow::Minute)),
                    limit(LimitMetric::Budget, 2_000, Some(LimitWindow::Month)),
                ],
            ),
        ),
    ]);
    let cm = CostBasis::resolve_parts(None, 0, &groups);
    let k = key(Some("growth"));
    let chain = cm.chain_for(&k).expect("resolves");
    let got: Vec<(String, &str, Option<u64>, Option<i64>)> = chain
        .iter()
        .map(|b| {
            (
                b.bucket_id.to_string(),
                b.window,
                b.requests_cap,
                b.budget_cap,
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            ("vk_1".to_string(), "total", None, None),
            ("group:growth@minute".to_string(), "minute", Some(50), None),
            ("group:growth@month".to_string(), "month", None, Some(2_000)),
            ("group:acme@month".to_string(), "month", None, Some(10_000)),
        ]
    );

    let names: Vec<&str> = chain
        .group_indices()
        .iter()
        .map(|&i| cm.groups()[i].name.as_str())
        .collect();
    assert_eq!(names, vec!["growth", "acme"]);

    let solo = key(None);
    let chain = cm.chain_for(&solo).expect("resolves");
    assert_eq!(chain.len(), 1);
    let b = chain.iter().next().unwrap();
    assert!(b.group_name.is_none());
    assert_eq!(b.window, "total");
    assert_eq!(
        (
            b.requests_cap,
            b.unit_cap(LimitMetric::Unit("tokens").as_str()),
            b.budget_cap
        ),
        (None, None, None)
    );
    assert!(chain.group_indices().is_empty());
}

#[test]
fn unit_caps_keep_the_minimum_per_name_and_ride_the_chain() {
    let total = LimitMetric::Unit("tokens").as_str();
    let groups = BTreeMap::from([(
        "widgets".to_string(),
        group(
            None,
            vec![
                limit(LimitMetric::Unit("tokens"), 900, Some(LimitWindow::Minute)),
                limit(LimitMetric::Requests, 4, Some(LimitWindow::Minute)),
                limit(LimitMetric::Unit("tokens"), 300, Some(LimitWindow::Minute)),
                limit(LimitMetric::Unit("tokens"), 600, Some(LimitWindow::Minute)),
                limit(LimitMetric::Budget, 70, Some(LimitWindow::Day)),
            ],
        ),
    )]);
    let cm = CostBasis::resolve_parts(None, 0, &groups);
    let g = cm.group_named("widgets").unwrap();
    let minute = g.buckets.iter().find(|b| b.window == "minute").unwrap();
    assert_eq!(minute.unit_cap(total), Some(300));
    assert_eq!(minute.unit_caps.len(), 1, "one entry per name");
    assert_eq!(minute.unit_cap("gadgets"), None);
    let day = g.buckets.iter().find(|b| b.window == "day").unwrap();
    assert!(
        day.unit_caps.is_empty(),
        "requests and budget are not count caps here"
    );
    assert_eq!(day.unit_cap(total), None);

    let k = key(Some("widgets"));
    let chain = cm.chain_for(&k).expect("resolves");
    let got: Vec<(String, Option<u64>)> = chain
        .iter()
        .map(|b| (b.bucket_id.to_string(), b.unit_cap(total)))
        .collect();
    assert_eq!(
        got,
        vec![
            ("vk_1".to_string(), None),
            ("group:widgets@minute".to_string(), Some(300)),
            ("group:widgets@day".to_string(), None),
        ]
    );
}

#[test]
fn chain_with_missing_group_fails_closed_naming_it() {
    let cm = CostBasis::resolve_parts(None, 0, &BTreeMap::new());
    let k = key(Some("ghost"));
    match cm.chain_for(&k) {
        Err(missing) => assert_eq!(missing, "ghost"),
        Ok(_) => panic!("a missing group must fail chain resolution"),
    }
}

#[test]
fn four_tier_card_prices_each_tier_against_its_own_rate() {
    let c = BTreeMap::from([(
        "quad".to_string(),
        RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 2000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 500),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 4000),
        ]),
    )]);
    let cm = resolve_card_fee(Some(&c), 0);
    let t = toks4(10_000_000, 1_000_000, 2_000_000, 500_000);

    assert_eq!(
        bucket_money(&cm, [("quad", &t)], 0).and_then(Money::minor_i64),
        Ok(1500),
        "each tier must bill against its own rate; a swapped cache_read/cache_write mapping changes this"
    );
    let r = c["quad"].class_rates();
    assert_eq!(
        (
            r.get(UNIT_INPUT).flatten(),
            r.get(UNIT_OUTPUT).flatten(),
            r.get(UNIT_CACHE_READ).flatten(),
            r.get(UNIT_CACHE_WRITE).flatten()
        ),
        (Some(1_000), Some(2_000), Some(500), Some(4_000)),
        "nano rates carry all four tiers straight from the card"
    );
}

#[test]
fn cent_derivation_truncates_toward_zero_never_rounds_up() {
    let cm = resolve_card_fee(Some(&card(&[("m", 1_000, 0)])), 0);
    let just_under = bucket_money(&cm, [("m", &toks(19_999, 0))], 0)
        .and_then(Money::minor_i64)
        .expect("the one function prices");
    assert_eq!(
        just_under, 1,
        "1.9999 cents must floor to 1, not round up to 2"
    );
    let on_boundary = bucket_money(&cm, [("m", &toks(20_000, 0))], 0)
        .and_then(Money::minor_i64)
        .expect("the one function prices");
    assert_eq!(on_boundary, 2, "exactly 2.0 cents is 2");
    let just_over = bucket_money(&cm, [("m", &toks(20_001, 0))], 0)
        .and_then(Money::minor_i64)
        .expect("the one function prices");
    assert_eq!(just_over, 2, "2.0001 cents still floors to 2");
}

#[test]
fn sub_cent_contributions_across_models_sum_before_flooring() {
    let cm = resolve_card_fee(Some(&card(&[("a", 5_000, 0), ("b", 5_000, 0)])), 0);
    let ta = toks(1_000, 0);
    let tb = toks(1_000, 0);
    assert_eq!(
        bucket_money(&cm, [("a", &ta)], 0).and_then(Money::minor_i64),
        Ok(0),
        "one 0.5-cent model alone floors to 0"
    );
    assert_eq!(
        bucket_money(&cm, [("a", &ta), ("b", &tb)], 0).and_then(Money::minor_i64),
        Ok(1),
        "two 0.5-cent models sum to a whole cent — nanos accumulate before the single divide"
    );
}

#[test]
fn explicit_zero_rate_model_is_known_and_derives_zero() {
    let c = BTreeMap::from([(
        "freebie".to_string(),
        RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 0),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    let cm = resolve_card_fee(Some(&c), 0);
    assert!(cm.pricing_enabled());
    assert!(
        !cm.lane_unpriced("freebie"),
        "an all-zero entry is present, not missing"
    );
    let t = toks4(u64::MAX, u64::MAX, u64::MAX, u64::MAX);
    assert_eq!(
        bucket_money(&cm, [("freebie", &t)], 0).and_then(Money::minor_i64),
        Ok(0),
        "a zero-rated model bills nothing regardless of volume"
    );
}

#[test]
fn partial_card_prices_known_models_and_refuses_the_missing_one() {
    let c = card(&[("priced", 2_000, 0)]);
    let cm = resolve_card_fee(Some(&c), 0);
    assert!(!cm.lane_unpriced("priced"));
    assert!(cm.lane_unpriced("absent"));
    let known = toks(1_000_000, 0);
    let absent = toks(9_999_999, 0);
    assert_eq!(
        bucket_money(&cm, [("priced", &known), ("absent", &absent)], 0).and_then(Money::minor_i64),
        Err(busbar_kernel_ledger::cost::MoneyError::LaneUnpriced {
            rate_card_seq: None,
            lane: "absent".to_string(),
        }),
        "the missing model refuses the derivation; it never derives 0"
    );
    assert_eq!(
        bucket_money(&cm, [("priced", &known)], 0).and_then(Money::minor_i64),
        Ok(200),
        "the priced model alone prices as it always did"
    );
}

#[test]
fn flat_fee_refuses_an_overflow_and_zero_billable_requests_add_nothing() {
    let cm = resolve_card_fee(None, i64::MAX);
    let z = toks(0, 0);
    assert_eq!(
        bucket_money(&cm, [("m", &z)], u64::MAX).and_then(Money::minor_i64),
        Err(busbar_kernel_ledger::cost::MoneyError::Overflow),
        "i64::MAX fee * u64::MAX requests is refused, never wrapped and never pinned"
    );
    assert_eq!(
        bucket_money(&cm, [("m", &z)], 0).and_then(Money::minor_i64),
        Ok(0),
        "with no billable requests the flat fee contributes nothing"
    );
}

#[test]
fn negative_per_request_fee_clamps_to_zero() {
    let cm = resolve_card_fee(None, -5);
    assert_eq!(cm.request_fee_on(""), 0);
    assert_eq!(
        bucket_money(&cm, [("m", &toks(0, 0))], 100).and_then(Money::minor_i64),
        Ok(0),
        "a negative fee must never credit a bucket: 100 requests at a clamped-0 fee is 0"
    );
}

#[test]
fn micro_projection_fee_is_cents_times_ten_thousand() {
    let cm = resolve_card_fee(None, 3);
    let z = toks(0, 0);

    assert_eq!(
        bucket_money(&cm, [("m", &z)], 5).and_then(Money::micros_i64),
        Ok(150_000)
    );
    assert_eq!(
        bucket_money(&cm, [("m", &z)], 5).and_then(Money::minor_i64),
        Ok(15),
        "the same fee in cents is 15 — the micro projection is exactly 10_000x"
    );
    assert_eq!(
        bucket_money(&cm, [("m", &z)], 0).and_then(Money::micros_i64),
        Ok(0),
        "no billable requests: no fee in the micro projection either"
    );
}

#[test]
fn derived_spend_lands_exactly_on_an_integer_budget_cap() {
    let cm = resolve_card_fee(Some(&card(&[("m", 1_000, 0)])), 0);
    assert_eq!(
        bucket_money(&cm, [("m", &toks(1_000_000, 0))], 0).and_then(Money::minor_i64),
        Ok(100),
        "spend lands exactly on the integer cap value the budget check compares against"
    );
    assert_eq!(
        bucket_money(&cm, [("m", &toks(1_010_000, 0))], 0).and_then(Money::minor_i64),
        Ok(101),
        "one full cent more of tokens derives strictly above the cap"
    );
}

/// The rate card entry's intake is exact: a rate finer than one nano-unit is refused at parse,
/// naming its unit, never rounded; a whole nano-rate converts exactly; an explicit zero is the free
/// row. The 1.5.5 float intake's figures (0.0015, 0.0014, 0.002, 0; and the non-finite rates) are
/// pinned on the function the upgrade converts with: busbar-kernel-ledger
/// `the_1_5_5_float_intake_refuses_a_rate_finer_than_one_nano_unit` and
/// `the_1_5_5_float_intake_never_turns_an_unholdable_rate_into_a_figure`.
#[test]
fn a_rate_entry_refuses_a_rate_finer_than_one_nano_unit() {
    for sub_nano in ["0.0015", "0.0014"] {
        let err = busbar_contract::yaml::from_str::<RateEntryCfg>(&format!(
            "units: {{ {UNIT_INPUT}: \"{sub_nano}\" }}\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&format!("units.{UNIT_INPUT}"))
                && err.contains("finer than one nano-unit"),
            "{sub_nano} is refused, never rounded: {err}"
        );
    }
    let whole: RateEntryCfg = busbar_contract::yaml::from_str(&format!(
        "units: {{ {UNIT_CACHE_READ}: \"0.002\", {UNIT_CACHE_WRITE}: 0 }}\n"
    ))
    .expect("exact rates");
    let r = whole.class_rates();
    assert_eq!(
        r.get(UNIT_CACHE_READ),
        Some(Some(2)),
        "a whole nano-rate converts exactly"
    );
    assert_eq!(
        r.get(UNIT_CACHE_WRITE),
        Some(Some(0)),
        "an explicit zero is the free row"
    );
}

/// One lane's four rates in nano-units per unit, the fixture the one-function tests below price.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct FourRates {
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
}

impl FourRates {
    /// The four rates a card entry prices (an unpriced class at 0, as the old fixture read it).
    fn of(entry: &RateEntryCfg) -> Self {
        let r = entry.class_rates();
        let at = |class: &str| r.get(class).flatten().unwrap_or(0);
        FourRates {
            input: at(UNIT_INPUT),
            output: at(UNIT_OUTPUT),
            cache_read: at(UNIT_CACHE_READ),
            cache_write: at(UNIT_CACHE_WRITE),
        }
    }
}

fn reserved_rate(rate: &FourRates, unit: &str) -> u64 {
    match unit {
        busbar_contract::test_units::UNIT_INPUT => rate.input,
        busbar_contract::test_units::UNIT_OUTPUT => rate.output,
        busbar_contract::test_units::UNIT_CACHE_READ => rate.cache_read,
        busbar_contract::test_units::UNIT_CACHE_WRITE => rate.cache_write,
        other => panic!("`{other}` is not a reserved class"),
    }
}

fn one_nanos(
    rate: &FourRates,
    units: &BTreeMap<String, u64>,
) -> Result<u128, busbar_kernel_ledger::cost::MoneyError> {
    use busbar_kernel_ledger::cost::{
        nanos_of_exact, whole, LaneClass, RateCard, Tally, STANDARD_TIER_BP,
    };
    let card = RateCard::from_nano_rates(
        RESERVED_UNITS
            .iter()
            .map(|u| (LaneClass::new("m", *u), reserved_rate(rate, u))),
        0,
    );
    let mut tally = Tally::at_rate_card(&card);
    tally.row(
        "m",
        0,
        STANDARD_TIER_BP,
        RESERVED_UNITS
            .iter()
            .filter_map(|u| units.get(*u).map(|n| (*u, whole(*n)))),
        whole(0),
    )?;
    nanos_of_exact(tally.exact()?)
}

const ONE_FUNCTION_MAX_NANOS: u128 = (i128::MAX / 1_000_000) as u128;

fn maxed_units() -> BTreeMap<String, u64> {
    RESERVED_UNITS
        .iter()
        .map(|u| ((*u).to_string(), u64::MAX))
        .collect()
}

const MAX_RATE: FourRates = FourRates {
    input: u64::MAX,
    output: u64::MAX,
    cache_read: u64::MAX,
    cache_write: u64::MAX,
};

#[test]
fn four_maximal_products_are_refused_rather_than_wrapped_or_pinned() {
    assert_eq!(
        one_nanos(&MAX_RATE, &maxed_units()),
        Err(busbar_kernel_ledger::cost::MoneyError::Overflow),
        "four maximal reserved products must be REFUSED, never wrapped and never pinned"
    );
}

#[test]
fn the_one_function_is_byte_identical_to_the_unguarded_sum_wherever_that_sum_fits() {
    fn unguarded_reference(rate: &FourRates, units: &BTreeMap<String, u64>) -> Option<u128> {
        RESERVED_UNITS.iter().try_fold(0u128, |acc, u| {
            let n = units.get(*u).copied().unwrap_or(0);
            let product = (n as u128).checked_mul(reserved_rate(rate, u) as u128)?;
            acc.checked_add(product)
        })
    }

    let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let edges: [u64; 10] = [
        0,
        1,
        2,
        1_000,
        1_000_000,
        9_200_000_000_000,
        u32::MAX as u64,
        u64::MAX / 4,
        u64::MAX - 1,
        u64::MAX,
    ];

    let mut agreed_ordinary = 0usize;
    let mut refused = 0usize;

    let mut check = |rate: FourRates, units: &BTreeMap<String, u64>| {
        let got = one_nanos(&rate, units);
        match unguarded_reference(&rate, units) {
            Some(want) if want <= ONE_FUNCTION_MAX_NANOS => {
                assert_eq!(
                    got,
                    Ok(want),
                    "delegation changed an ORDINARY answer: rate={rate:?} units={units:?}"
                );
                agreed_ordinary += 1;
            }
            _ => {
                assert_eq!(
                    got,
                    Err(busbar_kernel_ledger::cost::MoneyError::Overflow),
                    "an input past the one function's range must be REFUSED: \
                     rate={rate:?} units={units:?}"
                );
                refused += 1;
            }
        }
    };

    for &n in &edges {
        for &r in &edges {
            let rate = FourRates {
                input: r,
                output: r,
                cache_read: r,
                cache_write: r,
            };
            let all: BTreeMap<String, u64> = RESERVED_UNITS
                .iter()
                .map(|u| ((*u).to_string(), n))
                .collect();
            check(rate, &all);

            for u in RESERVED_UNITS {
                let mut one = BTreeMap::new();
                one.insert(u.to_string(), n);
                check(rate, &one);
            }
        }
    }

    for _ in 0..10_000 {
        let rate = FourRates {
            input: next() % 100_000_000,
            output: next() % 100_000_000,
            cache_read: next() % 100_000_000,
            cache_write: next() % 100_000_000,
        };
        let units: BTreeMap<String, u64> = RESERVED_UNITS
            .iter()
            .map(|u| ((*u).to_string(), next() % 10_000_000_000))
            .collect();
        check(rate, &units);
    }

    for _ in 0..10_000 {
        let rate = FourRates {
            input: next(),
            output: next(),
            cache_read: next(),
            cache_write: next(),
        };
        let units: BTreeMap<String, u64> = RESERVED_UNITS
            .iter()
            .map(|u| ((*u).to_string(), next()))
            .collect();
        check(rate, &units);
    }

    println!(
        "one-function equivalence: {agreed_ordinary} ordinary inputs agreed exactly, \
         {refused} inputs past the range refused"
    );
    assert!(
        // The one function's range is an `i128` at scale 15 — narrower than the old fold's `u128`
        // of nano-units — so fewer of the adversarial draws fit; the ordinary ten thousand still do.
        agreed_ordinary > 10_000,
        "expected the ordinary-input agreement arm to run in bulk, ran {agreed_ordinary}"
    );
    assert!(
        refused > 100,
        "expected the refusing arm to be exercised, ran {refused}"
    );
}

#[test]
fn the_one_function_does_not_wrap_an_astronomical_bill_down_to_nearly_free() {
    let rate = FourRates {
        input: u64::MAX,
        output: 1u64 << 32,
        cache_read: 0,
        cache_write: 0,
    };
    let mut units = BTreeMap::new();
    units.insert(UNIT_INPUT.to_string(), u64::MAX);
    units.insert(UNIT_OUTPUT.to_string(), 1u64 << 33);

    let product_input = (u64::MAX as u128) * (u64::MAX as u128);
    assert_eq!(
        product_input,
        (1u128 << 127) + ((1u128 << 127) - (1u128 << 65) + 1),
        "the single product is 2^128 - 2^65 + 1, which does fit"
    );

    assert_eq!(
        one_nanos(&rate, &units),
        Err(busbar_kernel_ledger::cost::MoneyError::Overflow),
        "a total one past the ceiling is REFUSED — never wrapped to 1, never pinned at the top"
    );
}

/// A rate card entry of four units parsed from config text, as the live intake reads it.
fn entry_of(units: &str) -> RateEntryCfg {
    busbar_contract::yaml::from_str(&format!("units: {{ {units} }}\n"))
        .unwrap_or_else(|e| panic!("`{units}` is a rate card entry: {e}"))
}

#[test]
fn a_fractional_cent_rate_prices_exactly_through_the_live_intake() {
    let c = BTreeMap::from([(
        "m".to_string(),
        entry_of(&format!(
            "{UNIT_INPUT}: \"0.1\", {UNIT_OUTPUT}: \"0.2\", {UNIT_CACHE_READ}: 0, \
             {UNIT_CACHE_WRITE}: 0"
        )),
    )]);
    let cm = resolve_card_fee(Some(&c), 0);
    let r = FourRates::of(&c["m"]);
    assert_eq!(
        (r.input, r.output),
        (100, 200),
        "the intake carries exact nano-units"
    );
    assert_eq!(
        one_nanos(&r, &toks(1, 1)),
        Ok(300),
        "0.1 + 0.2 is exactly 0.3"
    );
    assert_eq!(one_nanos(&r, &toks(3, 7)), Ok(3 * 100 + 7 * 200));
    assert_eq!(
        bucket_money(&cm, [("m", &toks(1_000_000, 1_000_000))], 0).and_then(Money::micros_i64),
        Ok(300_000),
        "0.1 + 0.2 units per Mtok over a million of each is 300 000 micro-units exactly"
    );
    let drifted = busbar_contract::yaml::from_str::<RateEntryCfg>(&format!(
        "units: {{ {UNIT_INPUT}: \"0.30000000000000004\" }}\n"
    ))
    .unwrap_err()
    .to_string();
    assert!(
        drifted.contains(&format!("units.{UNIT_INPUT}")),
        "0.30000000000000004 is not a whole nano-rate: refused, never rounded to 300: {drifted}"
    );
}

#[test]
fn a_large_count_times_a_rate_has_no_float_drift() {
    let c = card(&[("m", 300, 0)]);
    let cm = resolve_card_fee(Some(&c), 0);
    let r = FourRates::of(&c["m"]);
    let count: u64 = (1 << 53) + 1;
    assert_eq!(
        one_nanos(&r, &toks(count, 0)),
        Ok(u128::from(count) * 300),
        "every token of a count past f64's integer range is billed"
    );
    assert_eq!(
        bucket_money(&cm, [("m", &toks(count, 0))], 0).and_then(Money::micros_i64),
        Ok(i64::try_from(u128::from(count) * 300 / 1_000).expect("fits")),
        "the micro projection truncates the exact figure once"
    );
}

/// Every money fixture rate, written as config text, enters the rate card at its 1.5.5 figure
/// `round(rate * 1000)` nano-units and prices a count at it. (The same rates through the 1.5.5 float
/// intake: busbar-kernel-ledger
/// `the_1_5_5_float_intake_prices_every_money_fixture_rate_at_its_1_5_5_figure`.)
#[test]
fn the_intake_prices_every_money_fixture_rate_at_its_1_5_5_figure() {
    for rate in [
        0.0, 1.0, 100_000.0, 200_000.0, 1e6, 2e6, 1e7, 2e7, 2.5, 10.0, 3.125, 15.0, 0.075, 3.75,
        0.3, 1.25, 0.001,
    ] {
        let v155 = (rate * 1000.0_f64).round() as u64;
        let entry = entry_of(&format!(
            "{UNIT_INPUT}: \"{rate}\", {UNIT_OUTPUT}: \"{rate}\", {UNIT_CACHE_READ}: 0, \
             {UNIT_CACHE_WRITE}: 0"
        ));
        let r = FourRates::of(&entry);
        assert_eq!(
            (r.input, r.output),
            (v155, v155),
            "{rate} converts as 1.5.5 did"
        );
        assert_eq!(
            one_nanos(&r, &toks(1_234_567, 7_654_321)),
            Ok(u128::from(v155) * (1_234_567 + 7_654_321)),
            "{rate} prices a count as 1.5.5 did"
        );
    }
}

/// The cache-write unit prices at exactly the rate the entry writes for it: at the input rate when
/// the entry writes the input rate there (what a 1.5.5 entry that omitted, nulled or zeroed its
/// write rate is converted to, by the upgrade: busbar-migrate tests/rate_card_units.rs
/// `a_1_5_5_write_rate_converts_to_the_rate_1_5_5_billed_writes_at`), `0` as a deliberate free
/// unit, any other rate as written. Built from config, as a card is.
#[test]
fn the_cache_write_unit_prices_at_the_rate_the_entry_writes() {
    // 50 input, 20 cache-write, 9 output, scaled so each figure is whole cents.
    let t = toks4(50_000_000, 9_000_000, 0, 20_000_000);
    let price = |write: &str| {
        let entry = entry_of(&format!(
            "{UNIT_INPUT}: \"2.5\", {UNIT_OUTPUT}: 10, {UNIT_CACHE_READ}: 0, \
             {UNIT_CACHE_WRITE}: {write}"
        ));
        let c = BTreeMap::from([("m".to_string(), entry)]);
        let cm = resolve_card_fee(Some(&c), 0);
        let money = bucket_money(&cm, [("m", &t)], 0)
            .and_then(Money::minor_i64)
            .expect("the one function prices");
        (money, cm.routing_price("m", UNIT_CACHE_WRITE))
    };
    // (50 + 20) x 2.5 + 9 x 10 = 265 units.
    assert_eq!(
        price("\"2.5\""),
        (26_500, Some(2.5)),
        "a write priced at the input rate"
    );
    // 50 x 2.5 + 9 x 10 = 215 units: the configured free class.
    assert_eq!(
        price("0"),
        (21_500, Some(0.0)),
        "an explicit 0 is a deliberate free class"
    );
    // 50 x 2.5 + 20 x 3.125 + 9 x 10 = 277.5 units.
    assert_eq!(
        price("\"3.125\""),
        (27_750, Some(3.125)),
        "an explicit write rate is used as written"
    );

    // An entry that leaves the unit out serializes with it absent, and reads back without it: an
    // unset write rate is never emitted as 0.
    let omitted = entry_of(&format!("{UNIT_INPUT}: \"2.5\", {UNIT_OUTPUT}: 10"));
    let bytes = json::to_value(&omitted).expect("serializes");
    assert!(
        bytes
            .get("units")
            .and_then(|units| units.get(UNIT_CACHE_WRITE))
            .is_none(),
        "an unset write rate is not emitted as 0: {bytes}"
    );
    let back: RateEntryCfg = json::from_value(&bytes).expect("round-trips");
    assert_eq!(back, omitted);
    assert_eq!(back.class_rates().get(UNIT_CACHE_WRITE), None);
}

// Admission against a named count cap written straight into a resolved bucket: a child of this
// module because the cap reaches the bucket through the private group list.
#[path = "../governance/tests/unit_cap_admission_tests.rs"]
mod unit_cap_admission_tests;

/// `routing_prices` read off each entry's generic price view is the entry's `units`, each class at
/// its exact nanos as micro-units per unit, bit for bit, on the fixtures with and without an open
/// class `widgets`; `routing_price` answers exactly for a class the rate card prices and None for one it
/// does not. (The 1.5.5 rate-field reading this test once compared against is retired; its rates that
/// the rate card cannot hold are pinned on the 1.5.5 float intake in busbar-kernel-ledger.)
#[test]
fn routing_prices_from_the_price_view_are_the_entry_units() {
    use busbar_kernel_ledger::cost::UnitRate;
    let with_widgets = |mut entry: RateEntryCfg| {
        entry
            .units
            .insert("widgets".into(), UnitRate::from_nanos(7_000));
        entry
    };
    let mut units_lane = RateEntryCfg::default();
    for (class, nanos) in RESERVED_UNITS.iter().zip([3_000u64, 15_000, 300]) {
        units_lane
            .units
            .insert((*class).into(), UnitRate::from_nanos(nanos));
    }
    let fixtures = [
        card(&[("m", 2_500, 10_000)])
            .remove("m")
            .expect("the fixture lane"),
        RateEntryCfg::of([
            (UNIT_INPUT, 3000),
            (UNIT_OUTPUT, 15000),
            (UNIT_CACHE_READ, 300),
            (UNIT_CACHE_WRITE, 3000),
        ]),
        RateEntryCfg::of([
            (UNIT_INPUT, 3000),
            (UNIT_OUTPUT, 15000),
            (UNIT_CACHE_READ, 300),
            (UNIT_CACHE_WRITE, 3750),
        ]),
        RateEntryCfg::of([
            (UNIT_INPUT, 2500),
            (UNIT_OUTPUT, 10000),
            (UNIT_CACHE_READ, 0),
            (UNIT_CACHE_WRITE, 3125),
        ]),
        RateEntryCfg::of([
            (UNIT_INPUT, 2),
            (UNIT_OUTPUT, 1),
            (UNIT_CACHE_READ, 2),
            (UNIT_CACHE_WRITE, 0),
        ]),
        RateEntryCfg::default(),
        units_lane,
    ];
    for fixture in fixtures {
        for entry in [fixture.clone(), with_widgets(fixture)] {
            let want: BTreeMap<String, f64> = entry
                .units
                .iter()
                .map(|(class, price)| (class.clone(), price.nanos_per_unit() as f64 / 1_000.0))
                .collect();
            let rate_card = BTreeMap::from([("m".to_string(), entry.clone())]);
            let cm = resolve_card_fee(Some(&rate_card), 0);
            let got = &cm.routing_prices["m"];
            assert_eq!(
                got.iter()
                    .map(|(class, price)| (class.clone(), price.to_bits()))
                    .collect::<Vec<_>>(),
                want.iter()
                    .map(|(class, price)| (class.clone(), price.to_bits()))
                    .collect::<Vec<_>>(),
                "{entry:?}"
            );
            let classes: std::collections::BTreeSet<&str> = want
                .keys()
                .map(String::as_str)
                .chain(RESERVED_UNITS)
                .chain(["widgets", "gadgets"])
                .collect();
            for class in classes {
                assert_eq!(
                    cm.routing_price("m", class).map(f64::to_bits),
                    want.get(class).map(|price| price.to_bits()),
                    "{class} of {entry:?}"
                );
            }
            if entry.units.contains_key("widgets") {
                assert_eq!(cm.routing_price("m", "widgets"), Some(7.0));
            }
        }
    }
}
