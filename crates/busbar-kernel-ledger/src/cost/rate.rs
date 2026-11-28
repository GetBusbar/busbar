// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rate card: the one place a decimal from config becomes an integer rate, and the cell that

use std::collections::BTreeMap;

/// Convert one configured rate — micro-units per unit of quantity — into the integer nano-unit
pub fn nano_rate(micro_per_unit: f64) -> u64 {
    if !micro_per_unit.is_finite() || micro_per_unit <= 0.0 {
        return 0;
    }
    // The double's shortest decimal text, spelled on the stack. Past 32 bytes it has more than 20
    // whole digits or more than 3 decimals, which is no representable rate either way.
    let mut spelled = crate::cost::spelled::Spelled::<32>::new();
    if std::fmt::Write::write_fmt(&mut spelled, format_args!("{micro_per_unit}")).is_err() {
        return 0;
    }
    let text = spelled.as_str();
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if frac.len() > 3 {
        return 0;
    }
    let digit = |i: usize| frac.as_bytes().get(i).map_or(0, |d| u64::from(d - b'0'));
    whole
        .parse::<u64>()
        .ok()
        .and_then(|whole| whole.checked_mul(1000))
        .and_then(|nanos| nanos.checked_add(digit(0) * 100 + digit(1) * 10 + digit(2)))
        .unwrap_or(0)
}

/// **THE RATE CARD-BUILD QUESTION**: can the rate card hold this configured rate as what it says it is?
pub fn representable_nano_rate(micro_per_unit: f64) -> Option<u64> {
    if micro_per_unit == 0.0 {
        return Some(0);
    }
    match nano_rate(micro_per_unit) {
        0 => None,
        n => Some(n),
    }
}

/// A price is looked up by the pair (lane, meter class): the same class costs different amounts on
/// different lanes, and a lane prices several classes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaneClass {
    /// The lane the traffic was served on — the rate card's key for a destination.
    pub lane: String,
    /// The declared meter class the quantity belongs to.
    pub class: String,
}

impl LaneClass {
    /// Name one priced cell of the rate card.
    pub fn new(lane: impl Into<String>, class: impl Into<String>) -> Self {
        LaneClass {
            lane: lane.into(),
            class: class.into(),
        }
    }
}

/// One (lane, class) cell of a rate card: ONE configured integer rate, or a silence.
///
/// NO SECOND AXIS. A cell holds one price because a figure in this tree is a unitless abstract cost
/// (#66) — there is no denomination to price it a second time in, and therefore no cross-rate, no
/// exchange table, and no number that could change without somebody editing the rate card. That absence
/// is the point: an exchange rate is exactly the number the dated history exists to make impossible.
///
/// `None` is NOT zero and must never be read as zero: it is a cell that was never priced, and the
/// answer is a refusal (`class_priced` says so; see [`LaneRates::class_priced`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CellPrices(Option<u64>);

impl CellPrices {
    /// A priced cell.
    pub fn single(nanos_per_unit: u64) -> Self {
        CellPrices(Some(nanos_per_unit))
    }

    /// Set or replace this cell's rate.
    pub fn set(&mut self, nanos_per_unit: u64) {
        self.0 = Some(nanos_per_unit);
    }

    /// This cell's rate, if it has one. `None` is NOT zero — see the type's doc.
    pub fn nanos_per_unit(&self) -> Option<u64> {
        self.0
    }
}

/// The resolved rate card: integer nano-unit prices per (lane, class), plus the flat per-request
/// fee in minor units.
///
/// Pricing is all-or-nothing. With no rate card every class prices at zero and only the flat fee counts.
/// With a rate card, the rate card is authoritative: a lane it does not name prices at nothing AND is
/// reported as unpriced, so an unknown lane fails closed instead of quietly serving for free.
///
/// The prices are keyed lane-first, then class, rather than by a composite. That is a lookup shape,
/// not a storage preference: a composite key has to be BUILT before it can be looked up, and
/// building one out of two borrowed strings means two heap allocations per lookup, thrown away
/// immediately, on the hot path of every priced line. Nested, every step is asked with the borrowed
/// text the caller already holds, and none of them allocates. The nesting also removes the need to
/// carry the set of priced lanes alongside the prices: the lanes ARE the outer keys, so the two can
/// no longer disagree about which lanes the rate card names.
///
/// A rate card has no version field. Which rate card this is, is the number of the history entry that holds
/// it, and that number belongs to the history rather than to the rate card — a rate card carrying its own name
/// is a second identity that can disagree with the first.
///
/// **ONE RATE CARD PER PLANE** (#42 "scoped per plane", #47). The rate card an unqualified lane is priced by is
/// the FLAT rate card — the rate card of the plane that owns the unqualified lanes, which is where 1.5.5's
/// top-level `rate_card:` loads, byte-identically. Every other plane's rate card rides in `planes`, keyed by its plane key, and a lane
/// qualified `"<plane>\u{1f}<lane>"` ([`crate::cost::PLANE_LANE_SEP`]) is priced by THAT plane's rate card
/// alone ([`Self::plane_lane`]). A plane with no rate card of its own is billing OFF for that plane (#42:
/// reads 0), whatever any other plane's rate card says; each plane's presence is its own switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateCard {
    pub(crate) present: bool,
    pub(crate) prices: BTreeMap<String, BTreeMap<String, CellPrices>>,
    pub(crate) fee: i64,
    /// Every configured cell the rate card could not represent (see [`representable_nano_rate`]). Each
    /// is on the rate card as an UNPRICED cell of a named lane, so a hit on it refuses; the list is kept
    /// so rate card-build validation can refuse the whole configuration at boot (#77(5)).
    pub(crate) refused: Vec<LaneClass>,
    /// The other planes' rate cards, by plane key. Each carries ITS OWN fees (#47: `fees` is a reserved
    /// sub-key of every plane's section) and none of the node's: a plane that configured no fees
    /// bills a fee of nothing, whatever another plane charges.
    pub(crate) planes: BTreeMap<String, RateCard>,
    /// Common plugin measurements, keyed by kind; each child prices configured namespaces.
    pub(crate) measurements: BTreeMap<String, RateCard>,
    /// The flat fee per opened SESSION, in minor units (#44 `fees.per_session`). Zero on the flat
    /// rate card, whose one fee is 1.5.5's `per_request_fee:`.
    pub(crate) session_fee: i64,
    /// **THE ADMISSION FEES** (R11-FEE, designer 1A CHANGE (a)), in minor units, by the fee units a
    /// route charges ([`FeeUnits`]): the sum of [`Self::fee_of`] over those units, for every set of
    /// them. Resolved once, wherever the fees are set ([`Self::set_fees`]), never per request.
    pub(crate) admission_fees: [i64; FeeUnits::SETS],
}

/// The rate card a plane with no rate card of its own resolves to: ABSENT, so its every class reads 0 (#42),
static NO_RATE_CARD: RateCard = RateCard {
    present: false,
    prices: BTreeMap::new(),
    fee: 0,
    refused: Vec::new(),
    planes: BTreeMap::new(),
    measurements: BTreeMap::new(),
    session_fee: 0,
    admission_fees: [0; FeeUnits::SETS],
};

/// A missing common measurement rate is unpriced, independently of legacy billing switches.
static NO_MEASUREMENT_RATE_CARD: RateCard = RateCard {
    present: true,
    prices: BTreeMap::new(),
    fee: 0,
    refused: Vec::new(),
    planes: BTreeMap::new(),
    measurements: BTreeMap::new(),
    session_fee: 0,
    admission_fees: [0; FeeUnits::SETS],
};

/// Host-reserved lane prefix. Configured legacy identifiers must not contain control characters.
pub const MEASUREMENT_LANE_PREFIX: &str = "\u{1e}measurement:";

/// OWNER pricing scheme: the trailing wildcard of a pricing subject (`kind/*`, `plane/<term>/*`), the lane or
/// namespace an entry prices every instance or lane its exact entries leave out on.
pub const WILDCARD: &str = "*";

pub use crate::off_path::rate::measurement_lane;

/// Decode a common measurement lane without treating its owner as a plane or provider.
pub fn split_measurement_lane(lane: &str) -> Option<(&str, &str)> {
    let (length, rest) = lane
        .strip_prefix(MEASUREMENT_LANE_PREFIX)?
        .split_once(':')?;
    let length: usize = length.parse().ok()?;
    if length == 0 || length >= rest.len() || !rest.is_char_boundary(length) {
        return None;
    }
    Some(rest.split_at(length))
}

/// The reserved class a plane's REQUEST fee units are counted under, on its fee lane
pub const PER_REQUEST: &str = "per_request";
/// The reserved class a plane's SESSION fee units are counted under — one per opened session (#44
pub const PER_SESSION: &str = "per_session";

/// **THE FEE UNITS A ROUTE CHARGES** (designer 1A CHANGE (a)): which of core's fee units
/// ([`PER_REQUEST`], [`PER_SESSION`]) one admission on the route charges. A route whose record
/// states no charges charges every unit ([`Self::EVERY`], failing closed); a counted route charges
/// none. Its admission fee is [`RateCard::admission_fee`] of this set, and its admission counts
/// one of each unit in it on the plane's fee lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct FeeUnits(u8);

impl FeeUnits {
    /// No fee unit: a route that charges none.
    pub const NONE: Self = Self(0);
    /// [`PER_REQUEST`] alone.
    pub const REQUEST: Self = Self(1);
    /// [`PER_SESSION`] alone.
    pub const SESSION: Self = Self(2);
    /// Every fee unit.
    pub const EVERY: Self = Self(3);
    /// How many sets there are: every set's admission fee is resolved once, by its index.
    pub const SETS: usize = 4;
    /// The units, in their one order, each with its bit.
    const UNITS: [(&'static str, u8); 2] = [(PER_REQUEST, 1), (PER_SESSION, 2)];

    /// The fee units among `names` (a route's stated charges); every other name is no fee unit.
    pub fn of<'n>(names: impl IntoIterator<Item = &'n str>) -> Self {
        Self(names.into_iter().fold(0, |bits, name| {
            bits | Self::UNITS
                .iter()
                .find(|(unit, _)| *unit == name)
                .map_or(0, |(_, bit)| *bit)
        }))
    }

    /// The fee units in this set, in their one order.
    pub fn units(self) -> impl Iterator<Item = &'static str> {
        Self::UNITS
            .into_iter()
            .filter(move |(_, bit)| self.0 & bit != 0)
            .map(|(unit, _)| unit)
    }

    /// The units in both sets.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// The units of this set that are not in `other`.
    #[must_use]
    pub fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Whether this set charges `unit`.
    pub fn charges(self, unit: &str) -> bool {
        Self::of([unit]).0 & self.0 != 0
    }

    /// This set's index among [`Self::SETS`].
    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    /// The set at `index` (below [`Self::SETS`]).
    pub fn at(index: usize) -> Self {
        Self(u8::try_from(index).unwrap_or(0) & 3)
    }
}

pub use crate::off_path::rate::plane_fee_lane;

/// The fee lane of the plane a QUALIFIED lane belongs to, read off the lane itself: a lane
/// `"<plane>\u{1f}<lane>"` begins with its plane's fee lane `"<plane>\u{1f}"`, so this is that
/// leading slice, borrowed. Exactly `plane_fee_lane(split_plane_lane(qualified).0)`, with nothing
/// spelled. `None` for an unqualified lane (no plane, so no fee lane), as the callers of
/// [`plane_fee_lane`] decide before they call it.
pub fn fee_lane_of(qualified: &str) -> Option<&str> {
    let (plane, _) = split_plane_lane(qualified);
    if plane.is_empty() {
        return None;
    }
    qualified.get(..plane.len() + crate::cost::PLANE_LANE_SEP.len_utf8())
}

/// The measurement kind a plane key's fee lane would decode to, if it decodes as a common
/// measurement lane at all: [`split_measurement_lane`] of `"<plane>\u{1f}"`, read off the plane
/// key (the lane is the key plus its one-byte separator, so the kind lies within the key).
fn fee_lane_measurement_kind(plane: &str) -> Option<&str> {
    let (length, rest) = plane
        .strip_prefix(MEASUREMENT_LANE_PREFIX)?
        .split_once(':')?;
    let length: usize = length.parse().ok()?;
    // `split_measurement_lane` refuses `length >= rest.len()` over the lane's rest, which is this
    // rest and the separator after it.
    if length == 0
        || length >= rest.len() + crate::cost::PLANE_LANE_SEP.len_utf8()
        || !rest.is_char_boundary(length)
    {
        return None;
    }
    rest.get(..length)
}

/// Which per-request fee a signed correction names ([`RateCard::fee_corrected`]): the flat rate card's
/// (1.5.5's `per_request_fee:`), or one plane's own `fees.per_request`, by plane key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeTarget<'p> {
    /// The flat rate card's fee.
    Flat,
    /// The fee of the plane with this key.
    Plane(&'p str),
}

/// Why a signed fee correction names no fee the rate card holds: correcting it would change nothing
/// any request is charged, so it is refused rather than recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeRefused {
    /// The rate card has no flat rate card, no flat fee, and prices its planes alone (a current rate card): its
    /// per-request fees are its planes', so the correction must name the plane.
    NoFlatFee,
    /// The rate card holds neither a rate card nor fees for the plane named.
    NoPlane,
}

/// One plane's configured fees, in minor units (#44: `fees = { per_request | per_session }`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlaneFees {
    /// The fee per billable request.
    pub per_request: i64,
    /// The fee per opened session.
    pub per_session: i64,
}

/// Split a rate card key (or a ledger row's lane) into `(plane key, lane)`. An unqualified key is the
pub fn split_plane_lane(key: &str) -> (&str, &str) {
    key.split_once(crate::cost::PLANE_LANE_SEP)
        .unwrap_or(("", key))
}

/// Whether the flat rate card is present, given the PLANE KEY of every key in a composed rate card map (see
pub fn flat_rate_card_present<'k>(mut planes: impl Iterator<Item = &'k str>) -> bool {
    let mut none = true;
    planes.any(|plane| {
        none = false;
        plane.is_empty()
    }) || none
}

// Composed from configuration once, at boot or on a reload: off the request path.
pub use crate::off_path::rate::compose_plane_rate_cards;

impl RateCard {
    /// A rate card that is not there: every class prices at zero, the flat fee still posts.
    pub fn absent(per_request_fee: i64) -> Self {
        let mut rate_card = RateCard {
            present: false,
            prices: BTreeMap::new(),
            fee: 0,
            refused: Vec::new(),
            planes: BTreeMap::new(),
            measurements: BTreeMap::new(),
            session_fee: 0,
            admission_fees: [0; FeeUnits::SETS],
        };
        rate_card.set_fees(per_request_fee, 0);
        rate_card
    }

    /// Every configured cell this rate card could not represent, in the order it was configured. Empty
    pub fn refused_cells(&self) -> &[LaneClass] {
        &self.refused
    }

    /// The fee a reserved fee class ([`PER_REQUEST`], [`PER_SESSION`]) prices at on this rate card, in
    pub fn fee_of(&self, class: &str) -> Option<i64> {
        match class {
            PER_REQUEST => Some(self.fee),
            PER_SESSION => Some(self.session_fee),
            _ => None,
        }
    }

    /// Resolve a common measurement owner first, otherwise the legacy plane and its local lane.
    pub fn plane_lane<'l>(&self, lane: &'l str) -> (&RateCard, &'l str) {
        if let Some((kind, namespace)) = split_measurement_lane(lane) {
            return (
                self.measurements
                    .get(kind)
                    .unwrap_or(&NO_MEASUREMENT_RATE_CARD),
                namespace,
            );
        }
        match split_plane_lane(lane) {
            ("", _) => (self, lane),
            // OWNER pricing scheme: an exact plane entry, else the `plane/*` wildcard (trailing wildcards only).
            (plane, lane) => (
                self.planes
                    .get(plane)
                    .or_else(|| self.planes.get(WILDCARD))
                    .unwrap_or(&NO_RATE_CARD),
                lane,
            ),
        }
    }

    /// The rate card a plane's FEE LANE (`"<plane>\u{1f}"`, [`plane_fee_lane`]) is priced by, found by
    /// the plane key itself: exactly `self.plane_lane(&plane_fee_lane(plane)).0`, with no lane
    /// spelled. A request that reads its plane's fee asks this.
    pub fn plane_fee_rate_card(&self, plane: &str) -> &RateCard {
        if let Some(kind) = fee_lane_measurement_kind(plane) {
            return self
                .measurements
                .get(kind)
                .unwrap_or(&NO_MEASUREMENT_RATE_CARD);
        }
        // `split_plane_lane` of the fee lane splits at its first separator: the key's own first
        // one if it holds any, else the one the fee lane ends on.
        let head = plane
            .split_once(crate::cost::PLANE_LANE_SEP)
            .map_or(plane, |(head, _)| head);
        if head.is_empty() {
            self
        } else {
            self.planes.get(head).unwrap_or(&NO_RATE_CARD)
        }
    }

    /// Whether the legacy flat rate card is configured (independent of common measurement rates).
    pub fn pricing_enabled(&self) -> bool {
        self.present
    }

    /// **THE FLAT PER-REQUEST FEE**, in MINOR units, clamped at resolve so it is never negative.
    pub fn fee(&self) -> i64 {
        self.fee
    }

    /// **THE ADMISSION FEE OF A ROUTE**, in MINOR units: what one admission on this rate card's fee
    /// lane is charged by a route charging `units`, the sum of [`Self::fee_of`] over them (a unit a
    /// plane does not declare carries no fee, BUSBAR-3118). Admission judges a budget by it, its
    /// fee counts (one per unit charged) price at it, and a refund hands it back (designer 1A
    /// CHANGE (a): a request route pays `per_request` alone, a session route the session fee).
    pub fn admission_fee(&self, units: FeeUnits) -> i64 {
        self.admission_fees[units.index()]
    }

    /// Set this rate card's configured fees and resolve every route's admission fee from them:
    /// the one place an admission fee is decided, at resolve, on a config apply or on a signed
    /// correction.
    pub(crate) fn set_fees(&mut self, per_request: i64, per_session: i64) {
        self.fee = per_request.max(0);
        self.session_fee = per_session.max(0);
        let fees = std::array::from_fn(|at| {
            FeeUnits::at(at)
                .units()
                .filter_map(|unit| self.fee_of(unit))
                .fold(0i64, i64::saturating_add)
        });
        self.admission_fees = fees;
    }

    /// The flat fee as the unit price of its own usage line: minor units lifted to nano-units.
    pub fn fee_unit_price_nanos(&self) -> u128 {
        u128::try_from(self.fee)
            .unwrap_or(0)
            .saturating_mul(crate::cost::NANOS_PER_CENT)
    }

    /// Whether a request on this lane must be refused because a rate card is present and has no entry
    pub fn lane_unpriced(&self, lane: &str) -> bool {
        let (rate_card, lane) = self.plane_lane(lane);
        rate_card.present
            && !rate_card.prices.contains_key(lane)
            && !rate_card.prices.contains_key(WILDCARD)
    }

    /// The rates for one lane. Three outcomes, and they are the whole of the pricing posture:
    pub fn lane_rates(&self, lane: &str) -> Option<LaneRates<'_>> {
        let (rate_card, lane) = self.plane_lane(lane);
        rate_card.local_lane_rates(lane)
    }

    fn local_lane_rates(&self, lane: &str) -> Option<LaneRates<'_>> {
        if !self.present {
            return Some(LaneRates { classes: None });
        }
        // OWNER pricing scheme: the exact entry wins WHOLE; else the wildcard entry (`kind/*`, `plane/<term>/*`).
        self.prices
            .get(lane)
            .or_else(|| self.prices.get(WILDCARD))
            .map(|classes| LaneRates {
                classes: Some(classes),
            })
    }

    /// **HOW A LANE PRICES ON THIS RATE CARD — THE ONE RESOLUTION** (#42, #44, #47). Both the settlement
    pub fn lane_pricing(&self, lane: &str) -> LanePricing<'_> {
        let (rate_card, key) = self.plane_lane(lane);
        let rule = if key.is_empty() && lane.ends_with(crate::cost::PLANE_LANE_SEP) {
            LaneRule::Fees
        } else {
            match rate_card.local_lane_rates(key) {
                Some(rates) => LaneRule::Rates(rates),
                None => LaneRule::Unnamed,
            }
        };
        LanePricing { rate_card, rule }
    }
}

/// A lane as [`RateCard::lane_pricing`] resolved it: the rate card that prices it, and how.
#[derive(Debug, Clone, Copy)]
pub struct LanePricing<'c> {
    /// The rate card the lane is priced by — its plane's own (an absent rate card for a plane with none).
    pub rate_card: &'c RateCard,
    rule: LaneRule<'c>,
}

/// The three ways a lane prices.
#[derive(Debug, Clone, Copy)]
enum LaneRule<'c> {
    /// A plane's fee lane: its reserved fee classes at the plane's own fees.
    Fees,
    /// A lane priced by its rate card's rates (all zero on an absent rate card).
    Rates(LaneRates<'c>),
    /// A present rate card names no entry for the lane.
    Unnamed,
}

/// What one class on a resolved lane prices at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassPrice {
    /// A reserved fee class on a plane's fee lane: this many MINOR units per unit, never rounded and
    /// never divided (#44).
    FeeMinor(i64),
    /// A rate, in nano-units per unit. Zero on an absent rate card (billing off, #42).
    Nanos(u64),
    /// A present rate card names no price for the class on this lane: a refusal (#42), never a zero.
    Unpriced,
}

impl LanePricing<'_> {
    /// Whether the lane is priced at all: `false` exactly when a present rate card names no entry for it.
    pub fn lane_named(&self) -> bool {
        !matches!(self.rule, LaneRule::Unnamed)
    }

    /// What one class prices at on this lane. Every class on an unnamed lane is [`ClassPrice::Unpriced`].
    pub fn class_price(&self, class: &str) -> ClassPrice {
        match self.rule {
            LaneRule::Fees => match self.rate_card.fee_of(class) {
                Some(fee_minor) => ClassPrice::FeeMinor(fee_minor),
                None if self.rate_card.pricing_enabled() => ClassPrice::Unpriced,
                None => ClassPrice::Nanos(0),
            },
            LaneRule::Rates(rates) if rates.class_priced(class) => {
                ClassPrice::Nanos(rates.nanos_per_unit(class))
            }
            LaneRule::Rates(_) | LaneRule::Unnamed => ClassPrice::Unpriced,
        }
    }
}

/// One lane's view of the rate card. Built only by [`RateCard::lane_rates`], so the three outcomes above
/// are the only ways to reach a price.
///
/// The lane lookup has already happened by the time this exists: the view borrows that lane's class
/// table directly, so pricing a report is one map lookup per line and no allocation at all. `None`
/// is the no-rate card deployment, where every class prices at zero and none of them is unpriced.
#[derive(Debug, Clone, Copy)]
pub struct LaneRates<'a> {
    classes: Option<&'a BTreeMap<String, CellPrices>>,
}

impl LaneRates<'_> {
    /// The nano-unit rate for one meter class on this lane. Zero when there is no rate card at all, and
    pub fn nanos_per_unit(&self, class: &str) -> u64 {
        match self.classes {
            None => 0,
            Some(classes) => classes
                .get(class)
                .and_then(CellPrices::nanos_per_unit)
                .unwrap_or(0),
        }
    }

    /// Whether this class is priced by name. With no rate card nothing is unpriced — every class is
    pub fn class_priced(&self, class: &str) -> bool {
        match self.classes {
            None => true,
            Some(classes) => classes
                .get(class)
                .is_some_and(|cell| cell.nanos_per_unit().is_some()),
        }
    }
}
