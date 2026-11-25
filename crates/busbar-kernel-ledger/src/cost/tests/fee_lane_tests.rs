// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE FEE-LANE RESOLUTION (#44, #47): the settlement lookup (`price_at_rate_card`) and the one

use crate::cost::{
    compose_plane_rate_cards, plane_fee_lane, price_at_rate_card, price_fail_closed, EntryKey,
    LaneClass, PlaneFees, Posting, Quantity, RateCard, Tally, NANOS_PER_CENT, PER_REQUEST,
    PER_SESSION, STANDARD_TIER_BP,
};

/// The lane plane `p` serves traffic on.
const LANE: &str = "lane-p";

/// A composed rate card: a flat rate card (fee 5), plane `p` with a PRESENT rate card (one lane, `calls` priced)
fn rate_card() -> RateCard {
    use std::collections::BTreeMap;
    let flat = BTreeMap::from([(
        "lane-flat".to_string(),
        super::units4(Some(1_000), Some(0), Some(0), Some(0)),
    )]);
    let planes = BTreeMap::from([(
        "p".to_string(),
        BTreeMap::from([(LANE.to_string(), super::zero4())]),
    )]);
    let map = compose_plane_rate_cards(Some(&flat), &planes).expect("a composed map");
    RateCard::from_config(
        Some(map.iter().map(|(lane, t)| (lane.as_str(), t.clone()))),
        5,
    )
    .with_unit_rates([(
        LaneClass::new(format!("p{}{LANE}", crate::cost::PLANE_LANE_SEP), "calls"),
        7_000,
    )])
    .with_plane_fees([
        (
            "p",
            PlaneFees {
                per_request: 3,
                per_session: 40,
            },
        ),
        (
            "s",
            PlaneFees {
                per_request: 2,
                per_session: 0,
            },
        ),
    ])
}

fn posting(lane: String, quantities: &[(&'static str, u64)], fee_count: u64) -> Posting {
    Posting {
        lane: busbar_contract::kept::Text::from(std::sync::Arc::<str>::from(lane)),
        quantities: quantities
            .iter()
            .map(|(class, amount)| Quantity::new(class, *amount))
            .collect(),
        fee_count,
        tier_bp: STANDARD_TIER_BP,
        arrived_ms: 0,
        arrived_mono: 0,
        estimated: false,
    }
}

/// What the accumulator alone makes of the same posting, in whole nano-units.
fn tallied(rate_card: &RateCard, p: &Posting) -> Result<u128, crate::cost::MoneyError> {
    let mut tally = Tally::at_rate_card(rate_card);
    tally.row(
        &p.lane,
        p.arrived_ms,
        p.tier_bp,
        p.quantities.iter().map(|q| (q.class, q.amount)),
        crate::cost::whole(p.fee_count),
    )?;
    crate::cost::nanos_of_exact(tally.exact()?)
}

/// A present plane rate card: four request units and one session on `p`'s fee lane are 4 × (3 + 40)
/// + 1 × 40: a fee lane's `per_request` count is an admission, priced at the admission fee (R11-FEE)
#[test]
fn a_fee_lane_on_a_present_plane_card_prices_the_same_on_settlement_and_on_every_read() {
    let rate_card = rate_card();
    let p = posting(
        plane_fee_lane("p"),
        &[(PER_REQUEST, 4), (PER_SESSION, 1)],
        0,
    );
    let expected = (4 * (3 + 40) + 40) * NANOS_PER_CENT;

    assert_eq!(
        tallied(&rate_card, &p),
        Ok(expected),
        "the accumulator's figure"
    );
    let priced = price_at_rate_card(EntryKey::new(0, [0; 8], 0), &rate_card, &p)
        .expect("the lookup answers");
    assert!(
        !priced.lane_unpriced,
        "a plane's fee lane is not a lane its rate card forgot"
    );
    assert_eq!(
        priced.priced_nanos, expected,
        "the settlement lookup's figure is the accumulator's"
    );
    let unit = |class: &str| {
        priced
            .lines
            .iter()
            .find(|l| l.class == class)
            .map(|l| (l.unit_price_nanos, l.unpriced))
    };
    assert_eq!(unit(PER_REQUEST), Some(((3 + 40) * NANOS_PER_CENT, false)));
    assert_eq!(unit(PER_SESSION), Some((40 * NANOS_PER_CENT, false)));

    let history = crate::cost::History::opening(rate_card, 0);
    assert_eq!(
        price_fail_closed(&history.current(), &p).map(|p| p.priced_nanos),
        Ok(expected),
        "settlement must not refuse a fee unit every read prices"
    );
}

/// An absent plane rate card: plane `s` bills its fee units at its own fee, and the lookup's line says
#[test]
fn a_fee_lane_on_an_absent_plane_card_shows_the_fee_it_bills() {
    let rate_card = rate_card();
    let p = posting(plane_fee_lane("s"), &[(PER_REQUEST, 5)], 0);
    let expected = 5 * 2 * NANOS_PER_CENT;
    assert_eq!(tallied(&rate_card, &p), Ok(expected));
    let priced = price_at_rate_card(EntryKey::new(0, [0; 8], 0), &rate_card, &p)
        .expect("the lookup answers");
    assert_eq!(priced.priced_nanos, expected);
    let line = priced
        .lines
        .iter()
        .find(|l| l.class == PER_REQUEST)
        .expect("the fee unit is a line");
    assert_eq!(line.unit_price_nanos, 2 * NANOS_PER_CENT);
    assert_eq!(line.amount_nanos, expected);
    assert!(!line.unpriced);
}

/// A class that is not a fee class on a present rate card's fee lane stays a refusal on both paths, and
#[test]
fn a_stray_class_on_a_fee_lane_still_refuses_and_an_ordinary_lane_is_untouched() {
    let rate_card = rate_card();
    let stray = posting(plane_fee_lane("p"), &[("calls", 1)], 0);
    assert!(matches!(
        tallied(&rate_card, &stray),
        Err(crate::cost::MoneyError::ClassUnpriced { .. })
    ));
    let priced = price_at_rate_card(EntryKey::new(0, [0; 8], 0), &rate_card, &stray)
        .expect("the read posture");
    assert!(priced
        .lines
        .iter()
        .any(|l| l.class == "calls" && l.unpriced));

    let served = posting(
        format!("p{}{LANE}", crate::cost::PLANE_LANE_SEP),
        &[("calls", 2)],
        2,
    );
    let expected = 2 * 7_000 + 2 * (3 + 40) * NANOS_PER_CENT;
    assert_eq!(tallied(&rate_card, &served), Ok(expected));
    let priced =
        price_at_rate_card(EntryKey::new(0, [0; 8], 0), &rate_card, &served).expect("priced");
    assert_eq!(priced.priced_nanos, expected);
    assert!(!priced.lane_unpriced);
}

/// Plane keys the fee-lane readings are held equal over: ordinary keys, the flat (empty) key, keys
/// that hold the separator, and keys shaped like a common measurement lane, well formed and not.
fn plane_keys() -> Vec<String> {
    let sep = crate::cost::PLANE_LANE_SEP;
    let measured = crate::cost::MEASUREMENT_LANE_PREFIX;
    vec![
        String::new(),
        "p".into(),
        "s".into(),
        "absent".into(),
        format!("{sep}"),
        format!("{sep}p"),
        format!("p{sep}"),
        format!("p{sep}{LANE}"),
        format!("absent{sep}x{sep}y"),
        // A measurement lane whose kind is the key's own tail, exactly and with a namespace after.
        format!("{measured}4:kind"),
        format!("{measured}4:kindspace"),
        format!("{measured}4:kindé"),
        format!("{measured}7:unknown"),
        // Ill formed: a zero length, a length past the end, a length inside a character, no number.
        format!("{measured}0:kind"),
        format!("{measured}5:kind"),
        format!("{measured}9:kind"),
        format!("{measured}1:é"),
        format!("{measured}x:kind"),
        format!("{measured}kind"),
        measured.to_string(),
    ]
}

/// `RateCard::plane_fee_rate_card` answers the very rate card `plane_lane` answers for the spelled fee lane:
/// the same rate card by address, for every key, so a fee read through it is the fee read before.
#[test]
fn the_fee_card_by_plane_key_is_the_card_of_the_spelled_fee_lane() {
    let mut rate_card = rate_card();
    rate_card.measurements.insert(
        "kind".to_string(),
        RateCard::from_config(
            None::<std::iter::Empty<(&str, Vec<(&str, Option<u64>)>)>>,
            9,
        ),
    );
    for plane in plane_keys() {
        let spelled = plane_fee_lane(&plane);
        let by_lane = rate_card.plane_lane(&spelled).0;
        let by_key = rate_card.plane_fee_rate_card(&plane);
        assert!(
            std::ptr::eq(by_lane, by_key),
            "plane key {plane:?}: the rate card by key is not the rate card of its fee lane"
        );
        assert_eq!(by_key.fee(), by_lane.fee(), "plane key {plane:?}");
    }
    // The readings differ rate card to rate card, so the address check above is not vacuous.
    assert_eq!(rate_card.plane_fee_rate_card("").fee(), 5);
    assert_eq!(rate_card.plane_fee_rate_card("p").fee(), 3);
    assert_eq!(rate_card.plane_fee_rate_card("s").fee(), 2);
    assert_eq!(rate_card.plane_fee_rate_card("absent").fee(), 0);
    let measured = format!("{}4:kind", crate::cost::MEASUREMENT_LANE_PREFIX);
    assert_eq!(rate_card.plane_fee_rate_card(&measured).fee(), 9);
}

/// `fee_lane_of` is the spelled fee lane of a qualified lane's plane, borrowed from the lane, and
/// nothing for a lane with no plane: what the callers of `plane_fee_lane` computed before.
#[test]
fn the_borrowed_fee_lane_is_the_spelled_fee_lane_of_the_lanes_plane() {
    for qualified in plane_keys() {
        let (plane, _) = crate::cost::split_plane_lane(&qualified);
        let spelled = (!plane.is_empty()).then(|| plane_fee_lane(plane));
        assert_eq!(
            crate::cost::fee_lane_of(&qualified),
            spelled.as_deref(),
            "qualified lane {qualified:?}"
        );
    }
    let lane = format!("p{}{LANE}", crate::cost::PLANE_LANE_SEP);
    assert_eq!(
        crate::cost::fee_lane_of(&lane),
        Some(plane_fee_lane("p").as_str())
    );
    assert_eq!(crate::cost::fee_lane_of(LANE), None);
}
