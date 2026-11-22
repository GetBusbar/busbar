// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLANES LEDGE WHAT THEY DID; CORE PRICES IT (ARCH-DECISIONS §2, D3). A plane declares its own
//! billable units and records `(unit, count)`; the core reads that plane's rate card for that unit and
//! multiplies. The rate card is built from whatever units the plane declared: no class is reserved, and
//! no unit is special to the core.

use serde::Deserialize as _;

use crate::cost::{whole, RateCard, Tally, UnitRate, PLANE_LANE_SEP, STANDARD_TIER_BP};

/// A configured rate read from its decimal TEXT, exactly, as the config intake reads it: no float.
fn rate(text: &str) -> Option<u64> {
    UnitRate::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(text))
        .ok()
        .map(UnitRate::nanos_per_unit)
}

/// Plane X's lane, qualified by its plane key: no lane is unqualified.
fn lane_x() -> String {
    format!("x{PLANE_LANE_SEP}moves")
}

/// Plane Y's lane, qualified by its plane key.
fn lane_y() -> String {
    format!("y{PLANE_LANE_SEP}moves")
}

/// The configured rate card: plane X prices `stuff` at 2.75 micro-units, plane Y prices `token` and
/// `cache` at its own rates. Each lane carries the units ITS plane declared, and nothing else.
fn rate_card() -> RateCard {
    let (x, y) = (lane_x(), lane_y());
    RateCard::from_config(
        Some([
            (x.as_str(), vec![("stuff", rate("2.75"))]),
            (
                y.as_str(),
                vec![("token", rate("1")), ("cache", rate("0.5"))],
            ),
        ]),
        0,
    )
}

/// What a tally at the rate card makes of one row, in whole nano-units.
fn priced(
    rate_card: &RateCard,
    lane: &str,
    counts: &[(&str, u64)],
) -> Result<u128, crate::cost::MoneyError> {
    let mut tally = Tally::at_rate_card(rate_card);
    tally.row(
        lane,
        0,
        STANDARD_TIER_BP,
        counts.iter().map(|(unit, count)| (*unit, whole(*count))),
        whole(0),
    )?;
    crate::cost::nanos_of_exact(tally.exact()?)
}

/// "planes ledge "stuff":27 ... core looks at rate card for that plane and for "stuff" and sees its
/// 2.75 per stuff. So billed at 2.75*27": exactly 74.25 micro-units held inside (74 250 nano-units),
/// and 74 whole micro-units reported (`spend_micros`, the one truncation toward zero). The rate is
/// read from its decimal text and every step after it is integer: no float in the path.
#[test]
fn plane_unit_price_stuff_27_at_2_75_is_exactly_74_25() {
    let rate_card = rate_card();
    let exact = priced(&rate_card, &lane_x(), &[("stuff", 27)]);
    assert_eq!(exact, Ok(74_250), "74.25 micro-units, exactly");
    assert_eq!(
        exact.and_then(super::micros_nanos),
        Ok(74),
        "spend_micros is the exact sum truncated once"
    );
    assert_eq!(
        rate_card
            .lane_rates(&lane_x())
            .filter(|r| r.class_priced("stuff"))
            .map(|r| r.nanos_per_unit("stuff")),
        Some(2_750),
        "the rate card holds the plane's own unit at its configured rate"
    );
}

/// Each plane's units price on its own rate card: plane Y's `token` is not plane X's, and a unit a plane
/// did not price refuses rather than reading zero.
#[test]
fn plane_unit_price_is_per_plane_and_an_unpriced_unit_refuses() {
    let rate_card = rate_card();
    assert_eq!(
        priced(&rate_card, &lane_y(), &[("token", 10), ("cache", 4)]),
        Ok(10 * 1_000 + 4 * 500)
    );
    assert!(
        matches!(
            priced(&rate_card, &lane_x(), &[("token", 1)]),
            Err(crate::cost::MoneyError::ClassUnpriced { ref class, .. }) if class == "token"
        ),
        "plane X declared no `token`: a hit refuses, it is never priced at nothing"
    );
}
