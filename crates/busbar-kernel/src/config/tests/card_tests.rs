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
