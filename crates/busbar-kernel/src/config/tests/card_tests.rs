// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// `input` at `input` nano-units per unit, `output` at twice it, `cache_read` at 0, `cache_write` at
/// the input rate.
fn entry(input: u64) -> RateEntryCfg {
    RateEntryCfg::of([
        (busbar_contract::test_units::UNIT_INPUT, input),
        (busbar_contract::test_units::UNIT_OUTPUT, input * 2),
        (busbar_contract::test_units::UNIT_CACHE_READ, 0),
        (busbar_contract::test_units::UNIT_CACHE_WRITE, input),
    ])
}

fn card() -> RateCardFields {
    let mut planes = PlaneRateCards::new();
    planes.insert(
        "tools".to_string(),
        BTreeMap::from([("tool-a".to_string(), entry(3_000))]),
    );
    RateCardFields {
        rate_card: Some(BTreeMap::from([("m".to_string(), entry(1_000))])),
        plugin_rate_cards: Default::default(),
        sums: None,
        per_request_fee: 2,
        plane_rate_cards: planes,
        plane_fees: BTreeMap::from([(
            "tools".to_string(),
            busbar_kernel_ledger::cost::PlaneFees {
                per_request: 4,
                per_session: 5,
            },
        )]),
    }
}

#[test]
fn a_card_round_trips_through_its_stored_bytes() {
    let card = card();
    let back = RateCardFields::from_bytes(&card.to_bytes()).expect("stored card");
    assert_eq!(back, card);
    assert_eq!(back.digest(), card.digest());
    assert_eq!(
        RateCardFields::default(),
        RateCardFields::from_bytes(&RateCardFields::default().to_bytes()).unwrap()
    );
}

#[test]
fn the_fields_two_cards_differ_on_are_named() {
    let card = card();
    let mut next = card.clone();
    next.per_request_fee = 9;
    next.plane_fees.insert(
        "tools".to_string(),
        busbar_kernel_ledger::cost::PlaneFees {
            per_request: 1,
            per_session: 0,
        },
    );
    assert_eq!(
        next.differing_fields(&card),
        vec![
            "per_request_fee".to_string(),
            "planes.tools.fees".to_string()
        ]
    );
    assert!(card.differing_fields(&card).is_empty());
}

/// SUMSNAP: a card entering the rate history records the members each sum it prices expands to,
/// keeps the sum key as written, and its recorded rates price those members without the registry.
#[test]
fn a_card_records_its_sum_members_and_keeps_the_sum_as_written() {
    const PLANE: &str = "sumsnap_card_plane";
    crate::governance::units::install_unit_sums(vec![crate::governance::units::UnitSum {
        name: "sumsnap_kit".into(),
        plane: PLANE.into(),
        fallback: false,
        classes: ["sumsnap_left", "sumsnap_right"]
            .map(Box::<str>::from)
            .into(),
    }])
    .expect("the made-up plane's sum installs");
    let lane = format!("{PLANE}{}m", busbar_kernel_ledger::cost::PLANE_LANE_SEP);
    let card = RateCardFields {
        plane_rate_cards: BTreeMap::from([(
            PLANE.to_string(),
            BTreeMap::from([("m".to_string(), RateEntryCfg::of([("sumsnap_kit", 5)]))]),
        )]),
        ..RateCardFields::default()
    };
    let recorded = card.with_sums_recorded();
    assert_eq!(
        recorded.sums,
        Some(BTreeMap::from([(
            lane.clone(),
            BTreeMap::from([(
                "sumsnap_kit".to_string(),
                vec!["sumsnap_left".to_string(), "sumsnap_right".to_string()],
            )]),
        )]))
    );
    assert_eq!(
        recorded.plane_rate_cards, card.plane_rate_cards,
        "the entry keeps the sum key as written"
    );
    assert_eq!(recorded.composed(), card.composed());
    assert_eq!(
        recorded.with_sums_recorded(),
        recorded,
        "a recorded card keeps its record"
    );
    assert_eq!(recorded.differing_fields(&card), ["sums"]);
    assert_eq!(
        RateCardFields::from_bytes(&recorded.to_bytes()).unwrap(),
        recorded
    );

    let lanes = recorded.recorded_rates().lanes;
    let (_, rates) = lanes.iter().find(|(key, _)| *key == lane).unwrap();
    assert_eq!(rates.get("sumsnap_left"), Some(Some(5)));
    assert_eq!(rates.get("sumsnap_right"), Some(Some(5)));
    assert_eq!(rates.get("sumsnap_kit"), None, "the sum itself is no class");
    // Unrecorded, the history prices the card as written: never through the installed sums.
    let lanes = card.recorded_rates().lanes;
    let (_, rates) = lanes.iter().find(|(key, _)| *key == lane).unwrap();
    assert_eq!(rates.get("sumsnap_kit"), Some(Some(5)));
    assert_eq!(rates.get("sumsnap_left"), None);

    // A card that prices no sum records nothing: its stored bytes are unchanged.
    let plain = self::card();
    assert_eq!(plain.with_sums_recorded(), plain);
    assert_eq!(plain.with_sums_recorded().to_bytes(), plain.to_bytes());
}
