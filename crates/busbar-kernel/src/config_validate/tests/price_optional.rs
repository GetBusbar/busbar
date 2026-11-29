// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! INTERFACE-MOVE row 10 (RULING, standing reviewer lane 1A money, 24 Nov 20:5x,
//! ROW10-PRICE-OPTIONAL-UNREAD): `judge_plane_rate_card` reads the plane's price-optional classes
//! (`describe.price_optional`, `LD_PRICE_OPTIONAL`) ONCE at config apply. A present card that names a
//! lane and leaves a price-REQUIRED class unpriced is refused by name and code (BUSBAR-3118), with
//! "0 explicitly makes it free" as its fix; an OPTIONAL class left unpriced is free (stated at an
//! explicit 0 when the card is applied) and raises no advisory; an absent card is billing off, as
//! before.

use std::collections::BTreeMap;

use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use super::judge_plane_rate_card;
use crate::config::rate_card::with_optional_zeros;
use crate::config::RateEntryCfg;
use crate::plane_driver::registry::{BillableClass, PlaneDeclaration};

/// This file's plane: `calls` and `pings` price-required, `bytes` price-optional.
const PLANE: &str = "row10-meters";

static METERS: PlaneDeclaration = PlaneDeclaration {
    key: PLANE,
    fallback: false,
    config_section: "meters",
    scope_kinds: &[],
    subject_noun: "meter",
    admin_noun: "meter",
    audit_kind: "meter",
    signing_domain: None,
    signing_kid_prefix: None,
    owned_config_sections: &[],
    price_optional: &["bytes"],
    billable_classes: &[
        BillableClass {
            class: "calls",
            family: "count",
        },
        BillableClass {
            class: "bytes",
            family: "byte",
        },
        BillableClass {
            class: "pings",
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

/// `lane` of [`PLANE`], qualified as the composed card keys it.
fn key(lane: &str) -> String {
    format!("{PLANE}{PLANE_LANE_SEP}{lane}")
}

/// A card of [`PLANE`]: each `(lane, entry)`, the entry as its block writes it.
fn card(lanes: &[(&str, &str)]) -> BTreeMap<String, RateEntryCfg> {
    lanes
        .iter()
        .map(|(lane, entry)| {
            (
                key(lane),
                busbar_contract::yaml::from_str(entry).expect("an entry parses"),
            )
        })
        .collect()
}

/// The judgement of [`METERS`] against `card` over the configured lanes `lanes`: the refusals and
/// the advisory lanes (`lane: classes`).
fn judged(card: &BTreeMap<String, RateEntryCfg>, lanes: &[&str]) -> (Vec<String>, Vec<String>) {
    let lanes: Vec<String> = lanes.iter().map(|lane| key(lane)).collect();
    let mut errors = Vec::new();
    let gaps = judge_plane_rate_card(&METERS, card, false, &lanes, &mut errors);
    let gaps = gaps
        .into_iter()
        .map(|gap| format!("{}: {}", gap.lane, gap.classes))
        .collect();
    (errors, gaps)
}

#[test]
fn a_present_card_naming_a_lane_that_leaves_a_required_class_unpriced_is_refused_by_name_and_code()
{
    let card = card(&[
        ("a", "units: { calls: 1 }"),
        ("b", "units: { calls: 2, pings: 3 }"),
    ]);
    let (errors, gaps) = judged(&card, &["a", "b"]);
    assert_eq!(
        errors.len(),
        1,
        "lane a leaves the required class pings unpriced: refused, never an advisory: {errors:?} \
         (advisories {gaps:?})"
    );
    let refusal = &errors[0];
    assert!(
        refusal.starts_with("BUSBAR-3118: "),
        "refused by code: {refusal}"
    );
    assert!(
        refusal.contains("meters.rate_card['a'] leaves price-required class(es) pings unpriced"),
        "refused by name, the lane and the class: {refusal}"
    );
    assert!(
        refusal.contains("Configure a rate for each class (0 explicitly makes it free)"),
        "the refusal's fix line is the old advisory's: {refusal}"
    );
    assert!(
        !refusal.contains("bytes"),
        "the optional class is no part of the refusal: {refusal}"
    );
    assert!(
        gaps.is_empty(),
        "a present card raises no advisory: {gaps:?}"
    );
}

#[test]
fn an_optional_class_a_present_card_leaves_unpriced_applies_raises_no_advisory_and_bills_zero() {
    let written = card(&[("a", "units: { calls: 1, pings: 3 }")]);
    let (errors, gaps) = judged(&written, &["a"]);
    assert!(errors.is_empty(), "the card applies: {errors:?}");
    assert!(
        gaps.is_empty(),
        "an unpriced optional class is free, with no advisory: {gaps:?}"
    );

    // Applied, the card states the optional class at an explicit 0 on the lane: the money layer
    // prices it at 0, never as an unpriced class (no request-path conditional).
    let applied = with_optional_zeros(Some(written), &[&METERS]).expect("a present card stays");
    let rates = applied[&key("a")].class_rates_on(&key("a"));
    assert_eq!(rates.get("bytes"), Some(Some(0)), "bills 0: {rates:?}");
    assert_eq!(rates.get("calls"), Some(Some(1_000)), "{rates:?}");
    assert_eq!(rates.get("pings"), Some(Some(3_000)), "{rates:?}");

    // A required class is never filled: the card that leaves it out is refused instead.
    let applied = with_optional_zeros(Some(card(&[("a", "units: { calls: 1 }")])), &[&METERS])
        .expect("a present card stays");
    let rates = applied[&key("a")].class_rates_on(&key("a"));
    assert_eq!(rates.get("pings"), None, "{rates:?}");
    assert_eq!(rates.get("bytes"), Some(Some(0)), "{rates:?}");

    // A class the lane priced keeps its price.
    let applied = with_optional_zeros(
        Some(card(&[("a", "units: { calls: 1, bytes: 2, pings: 3 }")])),
        &[&METERS],
    )
    .expect("a present card stays");
    let rates = applied[&key("a")].class_rates_on(&key("a"));
    assert_eq!(rates.get("bytes"), Some(Some(2_000)), "{rates:?}");
}

#[test]
fn an_absent_card_is_billing_off_as_before() {
    let (errors, gaps) = judged(&BTreeMap::new(), &["a"]);
    assert!(errors.is_empty(), "no card refuses nothing: {errors:?}");
    assert_eq!(
        gaps,
        vec!["a: calls, bytes, pings".to_owned()],
        "the billing-off advisory, unchanged"
    );
    assert!(with_optional_zeros(None, &[&METERS]).is_none());
}

/// Review 1A 21:51 r1, one judge per fact: a present card naming a lane that leaves ONE
/// price-required class unpriced is refused by exactly ONE BUSBAR-3118 line, judged as
/// `judge_pricing` judges a present card (the plane's row, then what its admitted image declared).
#[test]
fn one_unpriced_required_class_is_refused_by_exactly_one_3118_line() {
    let card = card(&[("a", "units: { calls: 1 }")]);
    let lanes = vec![key("a")];
    // What the plane's admitted image declared: the same classes, `bytes` price-optional.
    let admitted = super::PlaneUnits {
        instance: PLANE.to_owned(),
        section: "meters".to_owned(),
        classes: vec!["calls".to_owned(), "bytes".to_owned(), "pings".to_owned()],
        price_optional: vec!["bytes".to_owned()],
        legacy: false,
    };
    let mut errors = Vec::new();
    let mut advisories = super::Advisories::default();
    super::judge_completeness(
        &[&METERS],
        || Some(Ok(vec![admitted])),
        &card,
        &lanes,
        &mut errors,
        &mut advisories,
    );
    let coded: Vec<&String> = (errors.iter())
        .filter(|error| error.starts_with("BUSBAR-3118: "))
        .collect();
    assert_eq!(
        coded.len(),
        1,
        "one judge per fact: one BUSBAR-3118 line for the one unpriced required class: {errors:?}"
    );
    assert!(
        coded[0].contains("meters.rate_card['a'] leaves price-required class(es) pings unpriced"),
        "the line names the lane and the class: {errors:?}"
    );
}

/// Review 1A 22:12 r5 (r1 covers it, one judge per fact): a configured lane the present card
/// leaves out prints ONE BUSBAR-3118 line, and that line carries the paste-ready stub, judged as
/// `judge_pricing` judges a present card (the plane's row, then what its admitted image declared).
#[test]
fn a_lane_the_card_leaves_out_is_refused_by_one_3118_line_carrying_the_stub() {
    let card = card(&[("a", "units: { calls: 1, pings: 1 }")]);
    let lanes = vec![key("a"), key("b")];
    // What the plane's admitted image declared: the same classes, `bytes` price-optional.
    let admitted = super::PlaneUnits {
        instance: PLANE.to_owned(),
        section: "meters".to_owned(),
        classes: vec!["calls".to_owned(), "bytes".to_owned(), "pings".to_owned()],
        price_optional: vec!["bytes".to_owned()],
        legacy: false,
    };
    let mut errors = Vec::new();
    let mut advisories = super::Advisories::default();
    super::judge_completeness(
        &[&METERS],
        || Some(Ok(vec![admitted])),
        &card,
        &lanes,
        &mut errors,
        &mut advisories,
    );
    assert_eq!(
        errors.len(),
        1,
        "one judge per fact: one line for the one lane the card leaves out: {errors:?}"
    );
    let refusal = &errors[0];
    assert!(
        refusal.starts_with("BUSBAR-3118: "),
        "the line is coded: {refusal}"
    );
    assert!(
        refusal.contains("meters.rate_card is present but 1 meter has no rate entry")
            && refusal.contains("Paste these under meters.rate_card")
            && refusal.ends_with("\n    b: { units: { calls: 0, bytes: 0, pings: 0 } }\n"),
        "the coded line carries the paste-ready stub: {refusal}"
    );
}

/// A fee plane of this file: `calls` price-required, its fee unit `per_request` a ledger thing too.
/// SDK rc.2 (owner: an unpriced thing is recorded, never billed, and never refuses a configuration)
/// reads every ledger thing as price-optional, the fee unit included, as the plugin loader does.
const FEE_PLANE: &str = "row10-fees";

static FEES: PlaneDeclaration = PlaneDeclaration {
    key: FEE_PLANE,
    config_section: "fees_plane",
    price_optional: &["per_request"],
    billable_classes: &[
        BillableClass {
            class: "calls",
            family: "count",
        },
        BillableClass {
            class: "per_request",
            family: "count",
        },
    ],
    fee_units: &["per_request"],
    fallback: false,
    scope_kinds: &[],
    subject_noun: "fee meter",
    admin_noun: "fee meter",
    audit_kind: "fee meter",
    signing_domain: None,
    signing_kid_prefix: None,
    owned_config_sections: &[],
    class_parents: &[],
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

/// Pipeline 52716 macos-root (about 110 boot tests, BUSBAR-3118 "rate_card configures unit(s)
/// per_request not declared by this plane"): a fee unit is priced by the plane's `fees:`, never by a
/// rate card lane, so applying a present card states no fee unit at 0 on a lane, and the applied card
/// is not refused by the plane's own validator.
#[test]
fn applying_a_card_states_no_fee_unit_on_a_lane_and_the_applied_card_is_not_refused() {
    let lane = format!("{FEE_PLANE}{PLANE_LANE_SEP}a");
    let written: BTreeMap<String, RateEntryCfg> = [(
        lane.clone(),
        busbar_contract::yaml::from_str("units: { calls: 1 }").expect("an entry parses"),
    )]
    .into_iter()
    .collect();
    let applied = with_optional_zeros(Some(written), &[&FEES]).expect("a present card stays");
    let rates = applied[&lane].class_rates_on(&lane);
    assert_eq!(
        rates.get("per_request"),
        None,
        "a fee unit is the plane's `fees:`, never a rate card unit: {rates:?}"
    );
    let mut errors = Vec::new();
    let gaps = judge_plane_rate_card(&FEES, &applied, false, &[lane], &mut errors);
    assert!(
        errors.is_empty(),
        "the applied card is the plane's own, never refused: {errors:?}"
    );
    assert!(gaps.is_empty(), "a present card raises no advisory");
}
