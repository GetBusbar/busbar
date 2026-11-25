// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Building a rate card: from configuration once, at boot or on a reload, and a signed correction of
//! one on an operator's edit; never per request. The request path only prices with the rate card built
//! here.

use std::collections::BTreeMap;

use crate::cost::{
    flat_rate_card_present, representable_nano_rate, split_measurement_lane, split_plane_lane,
    CellPrices, LaneClass, PlaneFees, RateCard,
};

/// COMPOSE one rate card map from the flat rate card and each plane's own rate card: a plane's lanes are qualified
pub fn compose_plane_rate_cards<E: Clone + Default>(
    flat: Option<&BTreeMap<String, E>>,
    planes: &BTreeMap<String, BTreeMap<String, E>>,
) -> Option<BTreeMap<String, E>> {
    if planes.is_empty() {
        return flat.cloned();
    }
    let sep = crate::cost::PLANE_LANE_SEP;
    let mut out = flat.cloned().unwrap_or_default();
    if flat.is_some() {
        out.insert(sep.to_string(), E::default());
    }
    for (plane, rate_card) in planes {
        out.insert(format!("{plane}{sep}"), E::default());
        out.extend(
            rate_card
                .iter()
                .map(|(lane, e)| (format!("{plane}{sep}{lane}"), e.clone())),
        );
    }
    Some(out)
}

impl RateCard {
    /// Resolve a rate card from configured micro-unit rates. Each rate converts to nano-units once, by
    pub fn from_micro_rates(
        entries: impl IntoIterator<Item = (LaneClass, f64)>,
        per_request_fee: i64,
    ) -> Self {
        RateCard::from_cells(
            entries
                .into_iter()
                .map(|(cell, micro)| (cell, representable_nano_rate(micro))),
            per_request_fee,
        )
    }

    /// A present rate card from cells ALREADY converted at the intake: `Some` an integer nano-unit rate,
    fn from_cells(
        entries: impl IntoIterator<Item = (LaneClass, Option<u64>)>,
        per_request_fee: i64,
    ) -> Self {
        let mut rate_card = RateCard {
            present: true,
            prices: BTreeMap::new(),
            fee: 0,
            refused: Vec::new(),
            planes: BTreeMap::new(),
            measurements: BTreeMap::new(),
            session_fee: 0,
            admission_fees: [0; crate::cost::FeeUnits::SETS],
        };
        rate_card.set_fees(per_request_fee, 0);
        for (cell, nanos) in entries {
            rate_card.place_rate(cell, nanos);
        }
        rate_card
    }

    /// This rate card with every named lane on it, priced or not: a lane configured with no unit is
    /// named (every unit on it refuses as unpriced), never mistaken for a lane the rate card forgot.
    fn naming<'l>(mut self, lanes: impl IntoIterator<Item = &'l str>) -> Self {
        for lane in lanes {
            if !self.prices.contains_key(lane) {
                self.prices.insert(lane.to_string(), BTreeMap::new());
            }
        }
        self
    }

    /// Resolve a rate card from rates ALREADY in integer nano-units per unit — for a holder whose rates
    pub fn from_nano_rates(
        entries: impl IntoIterator<Item = (LaneClass, u64)>,
        per_request_fee: i64,
    ) -> Self {
        RateCard::from_cells(
            entries.into_iter().map(|(cell, nanos)| (cell, Some(nanos))),
            per_request_fee,
        )
    }

    /// **THE RATE CARD A DEPLOYMENT CONFIGURED**, built here and nowhere else (D3: planes declare their
    /// billable units; the rate card prices `(lane, unit)`).
    ///
    /// Each lane brings the units ITS plane declared, each with its rate in integer nano-units per
    /// unit, converted once at the config intake. No unit is reserved and none is special: the rate card
    /// holds whatever the plane declared. `None` is a configured rate the rate card cannot hold, placed as
    /// an UNPRICED cell so a hit refuses (#42), never a zero. A lane configured with no units is still
    /// a lane the rate card names: every unit on it refuses as unpriced.
    pub fn from_config<'a, U, C>(
        lanes: Option<impl IntoIterator<Item = (&'a str, U)>>,
        per_request_fee: i64,
    ) -> Self
    where
        U: IntoIterator<Item = (C, Option<u64>)>,
        C: Into<String>,
    {
        let Some(lanes) = lanes else {
            return RateCard::absent(per_request_fee);
        };
        type PlaneCells<'a> = (Vec<&'a str>, Vec<(LaneClass, Option<u64>)>);
        let mut by_plane: BTreeMap<&str, PlaneCells<'a>> = BTreeMap::new();
        let mut has_measurements = false;
        for (key, units) in lanes {
            if split_measurement_lane(key).is_some() {
                has_measurements = true;
                continue;
            }
            let (plane, lane) = split_plane_lane(key);
            let (named, cells) = by_plane.entry(plane).or_default();
            if !lane.is_empty() {
                named.push(lane);
                cells.extend(
                    units
                        .into_iter()
                        .map(|(unit, nanos)| (LaneClass::new(lane, unit), nanos)),
                );
            }
        }
        let flat_present = flat_rate_card_present(by_plane.keys().copied())
            && (!by_plane.is_empty() || !has_measurements);
        let (flat_named, flat) = by_plane.remove("").unwrap_or_default();
        let mut rate_card = if flat_present {
            RateCard::from_cells(flat, per_request_fee).naming(flat_named)
        } else {
            RateCard::absent(per_request_fee)
        };
        let planes = by_plane
            .into_iter()
            .map(|(plane, (named, cells))| {
                (
                    plane.to_string(),
                    RateCard::from_cells(cells, 0).naming(named),
                )
            })
            .collect();
        rate_card.planes = planes;
        rate_card
    }

    /// **THE OPEN CLASSES a deployment configured**: each `(lane, class)` cell set to an
    pub fn with_unit_rates(mut self, cells: impl IntoIterator<Item = (LaneClass, u64)>) -> Self {
        for (cell, nanos) in cells {
            if split_measurement_lane(&cell.lane).is_some() {
                self.place_rate(cell, Some(nanos));
                continue;
            }
            let (plane, lane) = split_plane_lane(&cell.lane);
            let rate_card = match plane {
                "" => &mut self,
                plane => match self.planes.get_mut(plane) {
                    Some(rate_card) => rate_card,
                    None => continue,
                },
            };
            if rate_card.present && !lane.is_empty() {
                rate_card
                    .prices
                    .entry(lane.to_string())
                    .or_default()
                    .entry(cell.class)
                    .or_default()
                    .set(nanos);
            }
        }
        self
    }

    /// **EACH PLANE'S OWN FEES** (#47), by plane key: set on that plane's rate card, or on an ABSENT rate card
    pub fn with_plane_fees<'p>(
        mut self,
        fees: impl IntoIterator<Item = (&'p str, PlaneFees)>,
    ) -> Self {
        for (plane, f) in fees {
            let rate_card = self
                .planes
                .entry(plane.to_string())
                .or_insert_with(|| RateCard::absent(0));
            rate_card.set_fees(f.per_request, f.per_session);
        }
        self
    }

    /// **A SIGNED CORRECTION OF THIS RATE CARD** (#79): this rate card with the named cells set to the
    pub fn corrected(
        &self,
        cells: impl IntoIterator<Item = (LaneClass, u64)>,
        fee: Option<i64>,
    ) -> Option<RateCard> {
        let mut rate_card = self.clone();
        if let Some(fee) = fee {
            let session_fee = rate_card.session_fee;
            rate_card.set_fees(fee, session_fee);
        }
        for (cell, nanos) in cells {
            if let Some((kind, namespace)) = split_measurement_lane(&cell.lane) {
                rate_card
                    .measurements
                    .entry(kind.to_string())
                    .or_insert_with(|| RateCard::from_cells([], 0))
                    .place_rate(LaneClass::new(namespace, &cell.class), Some(nanos));
                continue;
            }
            let (plane, lane) = split_plane_lane(&cell.lane);
            if lane.is_empty() {
                return None;
            }
            let target = match plane {
                "" => &mut rate_card,
                plane => rate_card.planes.get_mut(plane)?,
            };
            if !target.present {
                return None;
            }

            target
                .refused
                .retain(|r| !(r.lane == lane && r.class == cell.class));
            target
                .prices
                .entry(lane.to_string())
                .or_default()
                .entry(cell.class)
                .or_default()
                .set(nanos);
        }
        Some(rate_card)
    }

    /// **A SIGNED CORRECTION OF ONE PER-REQUEST FEE** (#79, ROOT-TERM-CUT): this rate card with the fee
    /// `target` names set to `fee` minor units (never negative), exactly; every price and every
    /// other fee, a plane's session fee included, kept. The flat fee is correctable on a rate card that
    /// has a flat rate card or a flat fee, or prices no plane at all (1.5.5 history); a plane's on a rate card
    /// that holds that plane's rate card or fees.
    ///
    /// # Errors
    /// [`FeeRefused`] when the rate card holds no such fee to correct.
    pub fn fee_corrected(
        &self,
        target: crate::cost::FeeTarget<'_>,
        fee: i64,
    ) -> Result<RateCard, crate::cost::FeeRefused> {
        let mut rate_card = self.clone();
        match target {
            crate::cost::FeeTarget::Flat => {
                if !(rate_card.present || rate_card.fee != 0 || rate_card.planes.is_empty()) {
                    return Err(crate::cost::FeeRefused::NoFlatFee);
                }
                let session_fee = rate_card.session_fee;
                rate_card.set_fees(fee, session_fee);
            }
            crate::cost::FeeTarget::Plane(plane) => {
                let plane = rate_card
                    .planes
                    .get_mut(plane)
                    .ok_or(crate::cost::FeeRefused::NoPlane)?;
                let session_fee = plane.session_fee;
                plane.set_fees(fee, session_fee);
            }
        }
        Ok(rate_card)
    }

    /// **THE RATE CARD'S DIGEST**: `sha256` over every figure the rate card prices with, in one fixed order.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut bytes = b"busbar/rate-card-digest/v1\0".to_vec();
        self.digest_into(&mut bytes);
        busbar_contract::digest::sha256(&bytes)
    }

    /// The bytes [`Self::digest`] hashes: length-prefixed, every map in its own (sorted) order.
    fn digest_into(&self, out: &mut Vec<u8>) {
        fn count(out: &mut Vec<u8>, n: usize) {
            out.extend_from_slice(&(n as u64).to_le_bytes());
        }
        fn text(out: &mut Vec<u8>, s: &str) {
            count(out, s.len());
            out.extend_from_slice(s.as_bytes());
        }
        out.push(u8::from(self.present));
        out.extend_from_slice(&self.fee.to_le_bytes());
        out.extend_from_slice(&self.session_fee.to_le_bytes());
        count(out, self.prices.len());
        for (lane, classes) in &self.prices {
            text(out, lane);
            count(out, classes.len());
            for (class, cell) in classes {
                text(out, class);
                match cell.nanos_per_unit() {
                    None => out.push(0),
                    Some(nanos) => {
                        out.push(1);
                        out.extend_from_slice(&nanos.to_le_bytes());
                    }
                }
            }
        }
        count(out, self.planes.len());
        for (plane, rate_card) in &self.planes {
            text(out, plane);
            rate_card.digest_into(out);
        }
        // Preserve every historical legacy digest when no common measurement rates exist.
        if !self.measurements.is_empty() {
            out.extend_from_slice(b"busbar/measurement-rates/v1\0");
            count(out, self.measurements.len());
            for (kind, rate_card) in &self.measurements {
                text(out, kind);
                rate_card.digest_into(out);
            }
        }
    }

    /// The one placement of a configured rate into a cell, used by the constructor alone. A rate card is
    fn place_rate(&mut self, cell: LaneClass, nanos_per_unit: Option<u64>) {
        if let Some((kind, namespace)) = split_measurement_lane(&cell.lane) {
            self.measurements
                .entry(kind.to_string())
                .or_insert_with(|| RateCard::from_cells([], 0))
                .place_rate(LaneClass::new(namespace, &cell.class), nanos_per_unit);
            return;
        }
        self.present = true;
        let slot = self
            .prices
            .entry(cell.lane.clone())
            .or_default()
            .entry(cell.class.clone())
            .or_default();
        match nanos_per_unit {
            Some(nanos) => {
                slot.set(nanos);
                self.refused.retain(|r| r != &cell);
            }
            None => {
                *slot = CellPrices::default();
                if !self.refused.contains(&cell) {
                    self.refused.push(cell);
                }
            }
        }
    }
}

/// Encode a host-bound plugin kind and configured namespace without delimiter collisions. Spelled
/// when a rate card or a measurement binding is configured, never per request.
pub fn measurement_lane(kind: &str, namespace: &str) -> String {
    format!(
        "{}{}:{kind}{namespace}",
        crate::cost::MEASUREMENT_LANE_PREFIX,
        kind.len()
    )
}

/// **A PLANE'S FEE LANE**, `"<plane>\u{1f}"`: the lane its fee units ([`PER_REQUEST`](crate::cost::PER_REQUEST),
pub fn plane_fee_lane(plane: &str) -> String {
    format!("{plane}{}", crate::cost::PLANE_LANE_SEP)
}
