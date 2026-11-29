// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{PlaneFeesMap, PlaneRateCards, RateEntryCfg, RootCfg};

/// The rate card, as its STORED form spells it: each plane's own `rate_card:` and `fees:` by plane key
/// (#47), and the flat `rate_card:` and `per_request_fee:` a stored 1.5.5 rate card (rate history, a
/// 1.5.5 journal entry) still reads with. A rate card of a current configuration has no flat rate card and
/// no flat fee (ROOT-TERM-CUT): its every lane and fee is a plane's.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct RateCardFields {
    /// The flat rate card (the member sets plane's), `None` when no `rate_card:` is configured.
    pub rate_card: Option<BTreeMap<String, RateEntryCfg>>,
    /// The flat per-request fee, in minor units.
    pub per_request_fee: i64,
    /// Each other plane's own rate card.
    pub plane_rate_cards: PlaneRateCards,
    /// Each other plane's own fees.
    pub plane_fees: PlaneFeesMap,
    /// Common plugin measurement rates, by kind, configured namespace and class. No configuration
    /// key sets them: only a signed rate-history amendment of a measurement lane does, and the
    /// stored rate card keeps what it set. Absent, measurement counts stay recorded and unpriced.
    pub plugin_rate_cards: super::PluginRateCards,
    /// The member classes each sum this rate card prices was expanded to when the rate card entered the rate
    /// history ([`RateCardFields::with_sums_recorded`]): a fact of that history entry, so past
    /// usage is re-priced by the members it was priced by, never by the sums a later plane image
    /// installs under the same name (correcting a price is an explicit dated amendment, never a
    /// side effect of an image change). `None`: nothing is recorded (a configuration's rate card as
    /// read, or a rate card that prices no sum): [`RateCardFields::rates`] expands it through the
    /// installed sums, and the history ([`RateCardFields::recorded_rates`]) prices it as
    /// written. The operator's readback of the configuration never shows this: the configured
    /// entries keep the sum key as written.
    pub sums: Option<SumMembers>,
}

/// Recorded sum members, by rate card key (`<plane><SEP><lane>`, or an unqualified lane), then
/// by the sum-named unit of that lane's entry: the member classes it priced, in declaration order.
pub type SumMembers = BTreeMap<String, BTreeMap<String, Vec<String>>>;

/// One plane's rate card and fees, as the stored form spells them.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlaneRateCardFields {
    /// The plane's rate card, replaced whole when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_card: Option<BTreeMap<String, RateEntryCfg>>,
    /// The plane's fees, replaced whole when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fees: Option<PlaneFeesForm>,
}

/// A plane's fees, in minor units, as the stored form spells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PlaneFeesForm {
    /// Charged once per billable request of the plane.
    pub per_request: i64,
    /// Charged once per session the plane opens.
    pub per_session: i64,
}

impl From<busbar_kernel_ledger::cost::PlaneFees> for PlaneFeesForm {
    fn from(f: busbar_kernel_ledger::cost::PlaneFees) -> Self {
        PlaneFeesForm {
            per_request: f.per_request,
            per_session: f.per_session,
        }
    }
}

impl From<PlaneFeesForm> for busbar_kernel_ledger::cost::PlaneFees {
    fn from(f: PlaneFeesForm) -> Self {
        busbar_kernel_ledger::cost::PlaneFees {
            per_request: f.per_request,
            per_session: f.per_session,
        }
    }
}

/// The stored spelling of a rate card's fields: JSON, every map ordered, so equal rate cards are equal bytes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRateCard {
    #[serde(default)]
    rate_card: Option<BTreeMap<String, RateEntryCfg>>,
    #[serde(default)]
    per_request_fee: i64,
    #[serde(default)]
    planes: BTreeMap<String, PlaneRateCardFields>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    plugin_rate_cards: super::PluginRateCards,
    /// [`RateCardFields::sums`]. Absent from a rate card that records none, so such a rate card's bytes (and
    /// its entry's digest) are what they were before sums were recorded. A stored entry written
    /// before this field existed needs no conversion: no released version wrote one (1.6.0, which
    /// introduced rate-card sums, is unreleased, and a pre-release store is unsupported).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sums: Option<SumMembers>,
}

impl RateCardFields {
    #[must_use]
    pub fn of_root(cfg: &RootCfg) -> Self {
        Self::from_composed(cfg.rate_card.as_ref(), 0, cfg.plane_fees.clone())
    }

    #[must_use]
    pub fn from_composed(
        composed: Option<&BTreeMap<String, RateEntryCfg>>,
        per_request_fee: i64,
        plane_fees: PlaneFeesMap,
    ) -> Self {
        let mut plugin_rate_cards = super::PluginRateCards::new();
        let legacy = composed.map(|map| {
            map.iter()
                .filter_map(|(lane, entry)| {
                    if let Some((kind, namespace)) =
                        busbar_kernel_ledger::cost::split_measurement_lane(lane)
                    {
                        plugin_rate_cards
                            .entry(kind.to_string())
                            .or_default()
                            .insert(namespace.to_string(), entry.units.clone());
                        None
                    } else {
                        Some((lane.clone(), entry.clone()))
                    }
                })
                .collect::<BTreeMap<_, _>>()
        });
        let composed = legacy
            .as_ref()
            .filter(|map| !map.is_empty() || plugin_rate_cards.is_empty());
        let sep = busbar_kernel_ledger::cost::PLANE_LANE_SEP;
        let mut flat: Option<BTreeMap<String, RateEntryCfg>> = None;
        let mut planes: PlaneRateCards = BTreeMap::new();
        match composed {
            None => {}
            Some(map) if map.keys().all(|k| !k.contains(sep)) => flat = Some(map.clone()),
            Some(map) => {
                for (key, entry) in map {
                    let (plane, lane) = busbar_kernel_ledger::cost::split_plane_lane(key);
                    match (plane.is_empty(), lane.is_empty()) {
                        (true, true) => {
                            flat.get_or_insert_with(BTreeMap::new);
                        }
                        (true, false) => {
                            flat.get_or_insert_with(BTreeMap::new)
                                .insert(lane.to_string(), entry.clone());
                        }

                        (false, true) => {
                            planes.entry(plane.to_string()).or_default();
                        }
                        (false, false) => {
                            planes
                                .entry(plane.to_string())
                                .or_default()
                                .insert(lane.to_string(), entry.clone());
                        }
                    }
                }
            }
        }
        RateCardFields {
            rate_card: flat,
            per_request_fee,
            plane_rate_cards: planes,
            plane_fees,
            plugin_rate_cards,
            sums: None,
        }
    }

    /// This rate card as it enters the rate history: every sum it prices recorded with the member
    /// classes the installed sums expand it to NOW
    /// ([`crate::config::RateEntryCfg::sum_members_on`]), so [`RateCardFields::recorded_rates`]
    /// prices the entry by those members forever after. A rate card that already records its sums
    /// (one read back from the history, which an amendment edits) keeps what it recorded. A rate card that prices no sum records nothing and is returned unchanged.
    #[must_use]
    pub fn with_sums_recorded(&self) -> Self {
        if self.sums.is_some() {
            return self.clone();
        }
        let recorded: SumMembers = busbar_kernel_ledger::cost::compose_plane_rate_cards(
            self.rate_card.as_ref(),
            &self.plane_rate_cards,
        )
        .iter()
        .flatten()
        .filter_map(|(lane, entry)| {
            let members = entry.sum_members_on(lane);
            (!members.is_empty()).then(|| (lane.clone(), members))
        })
        .collect();
        RateCardFields {
            sums: (!recorded.is_empty()).then_some(recorded),
            ..self.clone()
        }
    }

    #[must_use]
    pub fn composed(&self) -> Option<BTreeMap<String, RateEntryCfg>> {
        super::measurement_rates::compose(
            busbar_kernel_ledger::cost::compose_plane_rate_cards(
                self.rate_card.as_ref(),
                &self.plane_rate_cards,
            )
            .as_ref(),
            &self.plugin_rate_cards,
        )
    }

    #[must_use]
    pub fn differing_fields(&self, other: &RateCardFields) -> Vec<String> {
        let mut out = Vec::new();
        if self.plugin_rate_cards != other.plugin_rate_cards {
            out.push("plugin_rate_cards".to_string());
        }
        if self.sums != other.sums {
            out.push("sums".to_string());
        }
        if self.rate_card != other.rate_card {
            out.push("rate_card".to_string());
        }
        if self.per_request_fee != other.per_request_fee {
            out.push("per_request_fee".to_string());
        }
        let planes: std::collections::BTreeSet<&String> = self
            .plane_rate_cards
            .keys()
            .chain(other.plane_rate_cards.keys())
            .chain(self.plane_fees.keys())
            .chain(other.plane_fees.keys())
            .collect();
        for plane in planes {
            if self.plane_rate_cards.get(plane) != other.plane_rate_cards.get(plane) {
                out.push(format!("planes.{plane}.rate_card"));
            }
            if self.plane_fees.get(plane) != other.plane_fees.get(plane) {
                out.push(format!("planes.{plane}.fees"));
            }
        }
        out
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut planes: BTreeMap<String, PlaneRateCardFields> = BTreeMap::new();
        for (plane, rate_card) in &self.plane_rate_cards {
            planes.entry(plane.clone()).or_default().rate_card = Some(rate_card.clone());
        }
        for (plane, fees) in &self.plane_fees {
            planes.entry(plane.clone()).or_default().fees = Some((*fees).into());
        }
        let stored = StoredRateCard {
            rate_card: self.rate_card.clone(),
            per_request_fee: self.per_request_fee,
            planes,
            plugin_rate_cards: self.plugin_rate_cards.clone(),
            sums: self.sums.clone(),
        };
        busbar_contract::json::to_vec(&stored).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let stored: StoredRateCard = busbar_contract::json::parse_foreign(bytes)
            .map_err(|e| format!("not a stored rate card: {e}"))?;
        let mut rate_card = RateCardFields {
            rate_card: stored.rate_card,
            per_request_fee: stored.per_request_fee,
            plugin_rate_cards: stored.plugin_rate_cards,
            sums: stored.sums,
            ..RateCardFields::default()
        };
        for (plane, p) in stored.planes {
            if let Some(rc) = p.rate_card {
                rate_card.plane_rate_cards.insert(plane.clone(), rc);
            }
            if let Some(fees) = p.fees {
                rate_card.plane_fees.insert(plane, fees.into());
            }
        }
        super::measurement_rates::validate(&rate_card.plugin_rate_cards)?;
        Ok(rate_card)
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.to_bytes())
    }

    /// The rates of this rate card as a CONFIGURATION states them: a sum the rate card records
    /// ([`RateCardFields::sums`]) prices its recorded members; an unrecorded rate card expands each sum
    /// through the sums installed now ([`crate::config::RateEntryCfg::class_rates_on`]).
    #[must_use]
    pub fn rates(&self) -> RateCardRates {
        self.rates_with(true)
    }

    /// The rates of this rate card as a RATE HISTORY ENTRY priced them: each sum by the member classes
    /// the entry recorded when it was applied, every other unit as written. The installed sums
    /// are never read, so a plane image that later declares a sum (under a name the entry priced,
    /// with other members, or none) re-prices no past usage: changing a past price is an explicit
    /// dated amendment. Every rate card enters the history through
    /// [`RateCardFields::with_sums_recorded`].
    #[must_use]
    pub fn recorded_rates(&self) -> RateCardRates {
        self.rates_with(false)
    }

    fn rates_with(&self, installed: bool) -> RateCardRates {
        let composed = busbar_kernel_ledger::cost::compose_plane_rate_cards(
            self.rate_card.as_ref(),
            &self.plane_rate_cards,
        );
        let mut units = Vec::new();
        let lanes = composed
            .iter()
            .flatten()
            .map(|(lane, e)| {
                let rates = match &self.sums {
                    Some(recorded) => e.class_rates_through(recorded.get(lane)),
                    None if installed => e.class_rates_on(lane),
                    None => e.class_rates_through(None),
                };
                (lane.clone(), rates)
            })
            .collect();
        for (kind, instances) in &self.plugin_rate_cards {
            for (namespace, classes) in instances {
                let lane = busbar_kernel_ledger::cost::measurement_lane(kind, namespace);
                units.extend(
                    classes
                        .iter()
                        .map(|(class, rate)| (lane.clone(), class.clone(), rate.nanos_per_unit())),
                );
            }
        }
        RateCardRates {
            lanes,
            units,
            flat_minor: self.per_request_fee,
            present: composed.is_some(),
            plane_fees: self.plane_fees.clone(),
        }
    }
}

/// INTERFACE-MOVE row 10, read ONCE at config apply: the composed rate card `rate_card` with, on every
/// lane it names, each class the lane's plane (of `planes`) declared price-optional that the lane leaves
/// unpriced stated at an explicit 0. So the class costs nothing and the money layer never meets it
/// unpriced: no request-path conditional reads the flag. A price-required class is never filled
/// (validation refuses a rate card leaving one unpriced), nor is a fee unit (`fees:` prices it, never a
/// lane: SDK rc.2 reads every ledger thing price-optional, the fee things included, and validation
/// refuses a fee unit on a lane), a class the lane prices (itself or through a sum) keeps its rate,
/// and an absent rate card stays absent (usage pricing off).
#[must_use]
pub fn with_optional_zeros(
    rate_card: Option<BTreeMap<String, RateEntryCfg>>,
    planes: &[&crate::plane_driver::registry::PlaneDeclaration],
) -> Option<BTreeMap<String, RateEntryCfg>> {
    let mut rate_card = rate_card?;
    for (key, entry) in rate_card.iter_mut() {
        let (plane, lane) = busbar_kernel_ledger::cost::split_plane_lane(key);
        if lane.is_empty() {
            continue;
        }
        // The plane owning the lane: its key qualifies it; the fallback plane owns an unqualified one.
        let Some(owner) = planes
            .iter()
            .find(|d| d.key == plane || (d.fallback && plane.is_empty()))
        else {
            continue;
        };
        let priced = entry.priced_on(key);
        let free: Vec<&'static str> = (owner.price_optional.iter().copied())
            .filter(|c| !owner.fee_units.contains(c) && !priced.iter().any(|(p, _)| p == c))
            .collect();
        for class in free {
            entry.units.insert(
                class.to_owned(),
                busbar_kernel_ledger::cost::UnitRate::from_nanos(0),
            );
        }
    }
    Some(rate_card)
}

#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    busbar_contract::crypto::sha256(bytes)
}

/// A rate card's rates, owned: what [`crate::rate_apply::RawRates`] borrows.
#[derive(Debug, Clone)]
pub struct RateCardRates {
    /// `(lane, every unit the lane prices)`.
    pub lanes: Vec<(String, busbar_contract::billing::ClassRates)>,
    /// `(common measurement lane, unit, nano-units per unit)`.
    pub units: Vec<(String, String, u64)>,
    /// The flat per-request figure.
    pub flat_minor: i64,
    /// Whether a rate card is configured at all.
    pub present: bool,
    /// Each other plane's fees.
    pub plane_fees: PlaneFeesMap,
}

impl RateCardRates {
    #[must_use]
    pub fn raw(&self) -> crate::rate_apply::RawRates<'_> {
        crate::rate_apply::RawRates {
            lanes: &self.lanes,
            units: &self.units,
            flat_minor: self.flat_minor,
            present: self.present,
            plane_fees: &self.plane_fees,
        }
    }
}

pub(crate) mod origin {
    use std::cell::RefCell;

    thread_local! {
        static ORIGIN: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    pub(crate) fn current() -> String {
        ORIGIN
            .with(|o| o.borrow().clone())
            .unwrap_or_else(|| "a configuration change".to_string())
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/card_tests.rs"]
mod tests;
