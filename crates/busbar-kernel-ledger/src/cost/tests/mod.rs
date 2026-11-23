// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The pricing law under test.

use busbar_contract::caps::step::MeterClassId;
use busbar_contract::caps::{QuantitySource, UsageLine};

use crate::cost::{LaneClass, RateCard};

/// A nano-unit total in whole MINOR units through the CHECKED projection: the one money
pub(crate) fn minor_nanos(nanos: u128) -> Result<i64, crate::cost::MoneyError> {
    crate::cost::Money::of_nanos(nanos).and_then(crate::cost::Money::minor_i64)
}

/// [`minor_nanos`] at the micro scale: the same checked projection, the finer narrowing.
pub(crate) fn micros_nanos(nanos: u128) -> Result<i64, crate::cost::MoneyError> {
    crate::cost::Money::of_nanos(nanos).and_then(crate::cost::Money::micros_i64)
}

mod derive_tests;
mod fee_lane_tests;
mod history_tests;
mod identity_tests;
mod measurement_tests;
mod plane_unit_price;
mod posting_tests;
mod rate_tests;
mod scale_tests;
mod view_tests;

/// The four classes the older release priced, under the names it used for them.
pub(crate) const INPUT: &str = "input";
pub(crate) const OUTPUT: &str = "output";
pub(crate) const CACHE_READ: &str = "cache_read";
pub(crate) const CACHE_WRITE: &str = "cache_write";

/// One lane's configured units for the four classes the older release priced, in nano-units per
/// unit: the lane form [`RateCard::from_config`] takes, with every one of the four named.
pub(crate) fn units4(
    input: Option<u64>,
    output: Option<u64>,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
) -> Vec<(&'static str, Option<u64>)> {
    vec![
        (INPUT, input),
        (OUTPUT, output),
        (CACHE_READ, cache_read),
        (CACHE_WRITE, cache_write),
    ]
}

/// [`units4`] with every class configured at zero.
pub(crate) fn zero4() -> Vec<(&'static str, Option<u64>)> {
    units4(Some(0), Some(0), Some(0), Some(0))
}

/// The plain line form the read-time derivation takes.
pub(crate) fn lines(entries: &[(&'static str, u64)]) -> Vec<UsageLine> {
    entries
        .iter()
        .map(|(class, quantity)| UsageLine {
            class: MeterClassId::new(class),
            quantity: (*quantity).into(),
            source: QuantitySource::Count,
            estimated: false,
        })
        .collect()
}

/// A rate card over one lane, priced in micro-units per token for the two reserved classes the older
pub(crate) fn rate_card(
    lane: &'static str,
    input_micro: f64,
    output_micro: f64,
    fee_cents: i64,
) -> RateCard {
    RateCard::from_micro_rates(
        [
            (LaneClass::new(lane, INPUT), input_micro),
            (LaneClass::new(lane, OUTPUT), output_micro),
        ],
        fee_cents,
    )
}

/// A rate card over one lane pricing all four of the older release's classes.
pub(crate) fn rate_card4(lane: &'static str, rates: [f64; 4], fee_cents: i64) -> RateCard {
    RateCard::from_micro_rates(
        [
            (LaneClass::new(lane, INPUT), rates[0]),
            (LaneClass::new(lane, OUTPUT), rates[1]),
            (LaneClass::new(lane, CACHE_READ), rates[2]),
            (LaneClass::new(lane, CACHE_WRITE), rates[3]),
        ],
        fee_cents,
    )
}
