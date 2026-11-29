// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rate card accepts a sum name: a lane that prices a sum its plane declared, and none of the
//! sum's members, prices each member at the sum's rate (so a count of the sum times the rate is
//! exactly the members' counts times it); a lane that prices a sum and one of its members is
//! refused naming both; a sum of another plane is an unknown unit; the config reads back as
//! written, under the sum's name.

use std::collections::BTreeMap;

use busbar_kernel_ledger::cost::{
    compose_plane_rate_cards, nanos_of_exact, whole, Tally, PLANE_LANE_SEP, STANDARD_TIER_BP,
};

use super::judge_plane_rate_card;
use crate::config::rate_card::RateCardFields;
use crate::config::RateEntryCfg;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::plane_driver::registry::{BillableClass, PlaneDeclaration};

/// This file's plane: three classes, one sum over two of them.
const PLANE: &str = "rate-sum-widgetry";
/// Another plane, whose sum this file's plane's lanes do not price.
const OTHER: &str = "rate-sum-elsewhere";

static SUM_PLANE: PlaneDeclaration = PlaneDeclaration {
    key: PLANE,
    fallback: false,
    config_section: "widgetry",
    scope_kinds: &[],
    subject_noun: "widget thing",
    admin_noun: "widget-thing",
    audit_kind: "widget-thing",
    signing_domain: None,
    signing_kid_prefix: None,
    owned_config_sections: &[],
    price_optional: &[],
    billable_classes: &[
        BillableClass {
            class: "widgets",
            family: "count",
        },
        BillableClass {
            class: "gadgets",
            family: "count",
        },
        BillableClass {
            class: "gizmos",
            family: "count",
        },
    ],
    class_parents: &[],
    fee_units: &[],
    metric_families: &[],
    record_kinds: &[],
    required_config_sections: &[],
    trust_keys: &[],
    served_op_classes: &[],
    record_attributes: &[],
    caller_credential_refusal: None,
    metric_labels: &[],
    member_paths: &[],
    member_set_paths: &[],
    words: busbar_contract::member_set::MemberSetWords::CORE,
    want_keys: &[],
};

/// Install this file's sums: `widget_points` over widgets and gadgets for [`PLANE`], and
/// `gizmo_points` over widgets for [`OTHER`]. Installing again changes nothing.
fn install() {
    let sum = |plane: &str, name: &str, classes: &[&str]| UnitSum {
        name: name.into(),
        plane: plane.into(),
        fallback: false,
        classes: classes
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
    };
    install_unit_sums(vec![
        sum(PLANE, "widget_points", &["widgets", "gadgets"]),
        sum(OTHER, "gizmo_points", &["widgets"]),
    ])
    .expect("this file's sums install");
}

/// The rate card key of [`PLANE`]'s lane `line`.
fn lane() -> String {
    format!("{PLANE}{PLANE_LANE_SEP}line")
}

/// A composed rate card: [`PLANE`]'s one lane `line` priced by `entry`, as the configuration
/// composes it.
fn rate_card(entry: RateEntryCfg) -> BTreeMap<String, RateEntryCfg> {
    let planes = BTreeMap::from([(
        PLANE.to_string(),
        BTreeMap::from([("line".to_string(), entry)]),
    )]);
    compose_plane_rate_cards(None, &planes).expect("a plane's rate card composes")
}

/// [`judge_plane_rate_card`] of [`SUM_PLANE`] over `rate_card`: the refusals, and the unpriced lanes as
/// `(lane, classes)`.
fn judge(rate_card: &BTreeMap<String, RateEntryCfg>) -> (Vec<String>, Vec<(String, String)>) {
    let mut errors = Vec::new();
    let gaps = judge_plane_rate_card(&SUM_PLANE, rate_card, false, &[], &mut errors)
        .into_iter()
        .map(|gap| (gap.lane, gap.classes))
        .collect();
    (errors, gaps)
}

/// The spend, in exact nano-units, of 27 widgets and 3 gadgets on the lane, through the real
/// pricer (`CostBasis::resolve_parts`, the one tally).
fn spend(rate_card: &BTreeMap<String, RateEntryCfg>) -> u128 {
    let cost = crate::cost::CostBasis::resolve_parts(Some(rate_card), 0, &BTreeMap::new());
    let mut tally = Tally::at_rate_card(cost.rate_card());
    tally
        .row(
            &lane(),
            0,
            STANDARD_TIER_BP,
            [("widgets", whole(27)), ("gadgets", whole(3))],
            whole(0),
        )
        .expect("the lane prices both members");
    nanos_of_exact(tally.exact().expect("the tally is exact")).expect("the spend is whole nanos")
}

/// 1. A lane pricing the sum alone prices each member at that rate: 27 widgets and 3 gadgets at
///    rate r cost exactly 30 x r, the same as pricing each member at r; the money rate card holds
///    the members, never the sum's own name.
#[test]
fn a_lane_pricing_a_sum_alone_prices_each_member_at_that_rate() {
    install();
    const RATE: u64 = 1_234;
    let by_sum = rate_card(RateEntryCfg::of([("widget_points", RATE)]));
    assert_eq!(spend(&by_sum), u128::from(30 * RATE));
    let by_members = rate_card(RateEntryCfg::of([("widgets", RATE), ("gadgets", RATE)]));
    assert_eq!(spend(&by_sum), spend(&by_members));

    let cost = crate::cost::CostBasis::resolve_parts(Some(&by_sum), 0, &BTreeMap::new());
    let rates = cost
        .rate_card()
        .lane_rates(&lane())
        .expect("the rate card names the lane");
    for member in ["widgets", "gadgets"] {
        assert!(rates.class_priced(member), "{member} is priced");
        assert_eq!(rates.nanos_per_unit(member), RATE);
    }
    assert!(
        !rates.class_priced("widget_points"),
        "the sum itself is no class on the rate card"
    );
    assert!(
        !rates.class_priced("gizmos"),
        "a class outside the sum stays unpriced"
    );

    // The rate card the rate history and the activation read prices the same members.
    let fields = RateCardFields::from_composed(Some(&by_sum), 0, Default::default());
    let lanes = fields.rates().lanes;
    let (_, view) = lanes
        .iter()
        .find(|(key, _)| *key == lane())
        .expect("the stored rate card names the lane");
    assert_eq!(view.get("widgets"), Some(Some(RATE)));
    assert_eq!(view.get("gadgets"), Some(Some(RATE)));
    assert_eq!(view.get("widget_points"), None);
}

/// 2. A lane pricing the sum and one of its members is refused naming both; the money view of
///    such an entry (a path validation did not judge) holds the member at a rate the rate card cannot
///    hold, so a hit refuses instead of charging either rate.
#[test]
fn a_lane_pricing_a_sum_and_one_of_its_members_is_refused_naming_both() {
    install();
    let entry = RateEntryCfg::of([("widget_points", 5), ("widgets", 7), ("gizmos", 1)]);
    let (errors, _) = judge(&rate_card(entry.clone()));
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "widgetry.rate_card['line'] prices class widgets more than once, through widget_points \
         and widgets: price a sum or its member classes, never both",
    )
    .to_string();
    assert_eq!(errors, vec![want]);

    let view = entry.class_rates_on(&lane());
    assert_eq!(view.get("widgets"), Some(None), "two rates: a hit refuses");
    assert_eq!(view.get("gadgets"), Some(Some(5)));
}

/// 3. A lane pricing every member and not the sum is unchanged: no refusal, no gap, and the money
///    view is exactly the entry as written.
#[test]
fn a_lane_pricing_every_member_and_not_the_sum_is_unchanged() {
    install();
    let entry = RateEntryCfg::of([("widgets", 5), ("gadgets", 7), ("gizmos", 0)]);
    assert_eq!(judge(&rate_card(entry.clone())), (Vec::new(), Vec::new()));
    let written: Vec<_> = entry.class_rates().into_iter().collect();
    let priced: Vec<_> = entry.class_rates_on(&lane()).into_iter().collect();
    assert_eq!(priced, written);
}

/// 4. A sum another plane declared is an unknown unit on this plane's lanes, refused listing this
///    plane's classes and its sums; it prices nothing here.
#[test]
fn a_sum_of_another_plane_is_refused_as_unknown_listing_this_planes_units() {
    install();
    let entry = RateEntryCfg::of([
        ("widgets", 1),
        ("gadgets", 1),
        ("gizmos", 1),
        ("gizmo_points", 9),
    ]);
    let (errors, _) = judge(&rate_card(entry.clone()));
    let want = crate::diagnostics::coded::config_rate_card_invalid(
        "widgetry.rate_card configures unit(s) gizmo_points not declared by this plane \
         (declared: widgets, gadgets, gizmos; sums: widget_points); remove them or fix the name",
    )
    .to_string();
    assert_eq!(errors, vec![want]);

    let view = entry.class_rates_on(&lane());
    assert_eq!(
        view.get("widgets"),
        Some(Some(1)),
        "not repriced through the other sum"
    );
}

/// 5. The configuration reads back as written: the sum's key, never its expansion, in the entry,
///    the stored rate card and its round trip.
#[test]
fn a_sum_priced_lane_reads_back_under_the_sum_key_as_written() {
    install();
    let entry: RateEntryCfg =
        busbar_contract::yaml::from_str("units: { widget_points: 2 }\n").expect("an entry parses");
    let text = busbar_contract::yaml::to_string(&entry).expect("an entry writes");
    assert!(text.contains("widget_points"), "{text}");
    assert!(
        !text.contains("widgets") && !text.contains("gadgets"),
        "{text}"
    );

    let fields =
        RateCardFields::from_composed(Some(&rate_card(entry.clone())), 0, Default::default());
    assert_eq!(fields.plane_rate_cards[PLANE]["line"], entry);
    let back = RateCardFields::from_bytes(&fields.to_bytes()).expect("the stored card reads back");
    assert_eq!(back, fields);
    assert_eq!(
        back.plane_rate_cards[PLANE]["line"]
            .units
            .keys()
            .collect::<Vec<_>>(),
        ["widget_points"]
    );
}

/// 6. Completeness: a sum price prices its members, so a lane pricing the sum and the class
///    outside it is complete; a class that is neither priced nor a member of a priced sum is still
///    unpriced on the lane: refused, as a price-required class (INTERFACE-MOVE row 10, RULING lane 1A
///    money 24 Nov 20:5x: a present card leaving a required class unpriced is refused, never an advisory).
#[test]
fn completeness_accepts_a_sum_price_for_its_members_and_names_a_class_outside_it() {
    install();
    let complete = RateEntryCfg::of([("widget_points", 3), ("gizmos", 0)]);
    assert_eq!(judge(&rate_card(complete)), (Vec::new(), Vec::new()));

    let partial = RateEntryCfg::of([("widget_points", 3)]);
    let (errors, gaps) = judge(&rate_card(partial));
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0]
            .contains("widgetry.rate_card['line'] leaves price-required class(es) gizmos unpriced"),
        "{errors:?}"
    );
    assert_eq!(gaps, Vec::<(String, String)>::new());
}
