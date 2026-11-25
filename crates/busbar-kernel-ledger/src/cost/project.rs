// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The read-time derivation the legacy usage endpoint still performs.

use busbar_contract::count::Count;
use std::collections::BTreeMap;

use crate::cost::rate::RateCard;
use crate::cost::{
    split_plane_lane, whole, EntryKey, HistoryView, Money, MoneyError, Tally, PLANE_LANE_SEP,
    STANDARD_TIER_BP,
};

/// ONE METERING ROW, AS ITS READER HOLDS IT: the lane it was metered on, its counts by class, its
pub struct MeteredRow<'r> {
    lane: &'r str,
    counts: BTreeMap<String, Count>,
    requests: u64,
    classes: BTreeMap<String, Count>,
}

/// One lane of a row as the one function prices it: its name, its counts by class, and the row's
/// fee count when the lane carries it.
type LaneVisit<'v> = dyn FnMut(&str, &mut dyn Iterator<Item = (&str, Count)>, Option<u64>) -> Result<(), MoneyError>
    + 'v;

impl<'r> MeteredRow<'r> {
    /// `lane` is the row's configured lane name after alias resolution, or a plane's
    #[cfg(test)]
    pub fn new(
        lane: &'r str,
        counts: BTreeMap<String, u64>,
        requests: u64,
        classes: &'r BTreeMap<String, u64>,
    ) -> MeteredRow<'r> {
        Self::exact(
            lane,
            counts.into_iter().map(|(k, v)| (k, whole(v))).collect(),
            requests,
            classes
                .iter()
                .map(|(k, v)| (k.clone(), whole(*v)))
                .collect(),
        )
    }

    /// Construct a read-time row without projecting fractional quantities to whole units.
    pub fn exact(
        lane: &'r str,
        counts: BTreeMap<String, Count>,
        requests: u64,
        classes: BTreeMap<String, Count>,
    ) -> Self {
        Self {
            lane,
            counts,
            requests,
            classes,
        }
    }

    /// Walk the row as the lanes the one function prices, with no arithmetic and nothing copied:
    /// each lane with its counts by class — the row's counts with its ledgered classes folded in
    /// additively (never overwriting a token tier), key by key — and the row's fee count on the one
    /// lane that carries it. A fold that overflows refuses before any lane is visited.
    fn each_lane(&self, visit: &mut LaneVisit<'_>) -> Result<(), MoneyError> {
        if crate::cost::split_measurement_lane(self.lane).is_some() {
            // Common measurement facts live exclusively in open classes. Legacy token fields
            // are placeholders, including when a declared common class is named `input`.
            return visit(self.lane, &mut counted(&self.classes), None);
        }
        let (plane, subject) = split_plane_lane(self.lane);
        if plane.is_empty() {
            folded(counted(&self.counts), Some(&self.classes)).try_for_each(|n| n.map(drop))?;
            return visit(
                self.lane,
                &mut folded(counted(&self.counts), Some(&self.classes)).map_while(Result::ok),
                Some(self.requests),
            );
        }
        // R12-FILED-REQ (reviewer 1 08:25): a plane row's request count is NOT priced. A metered
        // request is not a kept fee: the admission's last participant meters the fee units it
        // KEPT (its `per_request` among them) once, as classes of the plane's fee-lane row, so
        // the fee lane prices those classes alone.
        let (fee_classes, lane_classes) = if subject.is_empty() {
            (Some(&self.classes), None)
        } else {
            (None, Some(&self.classes))
        };
        folded(counted(&self.counts), lane_classes).try_for_each(|n| n.map(drop))?;
        // The plane's fee lane, `"<plane>\u{1f}"`, is this row's own lane up to its separator.
        let fee_lane = &self.lane[..plane.len() + PLANE_LANE_SEP.len_utf8()];
        visit(
            fee_lane,
            &mut folded(std::iter::empty(), fee_classes).map_while(Result::ok),
            None,
        )?;
        if folded(counted(&self.counts), lane_classes).next().is_some() {
            visit(
                self.lane,
                &mut folded(counted(&self.counts), lane_classes).map_while(Result::ok),
                None,
            )?;
        }
        Ok(())
    }

    /// What the row cost, in micro-units, against the rate card in force at `arrived_ms` (#79): the row
    pub fn spend_micros_in_view(
        &self,
        arrived_ms: u64,
        view: &HistoryView<'_>,
    ) -> Result<i64, MoneyError> {
        Money::of_exact(self.exact_in_view(arrived_ms, view)?).micros_i64()
    }

    /// [`MeteredRow::spend_micros_in_view`] with the final projection WITHHELD: the exact figure
    fn exact_in_view(&self, arrived_ms: u64, view: &HistoryView<'_>) -> Result<i128, MoneyError> {
        let mut t = Tally::in_view(*view);
        self.each_lane(&mut |lane, counts, fee| {
            t.row(
                lane,
                arrived_ms,
                STANDARD_TIER_BP,
                counts,
                fee.map_or(Count::from_micros(0), whole),
            )
        })?;
        t.exact()
    }

    /// What the row cost, in micro-units, at one `rate_card`: the reading when no dated history is
    pub fn spend_micros_at_rate_card(&self, rate_card: &RateCard) -> Result<i64, MoneyError> {
        Money::of_exact(self.exact_at_rate_card(rate_card)?).micros_i64()
    }

    /// Retain the exact scale-15 figure for aggregation across rows.
    pub fn exact_at_rate_card(&self, rate_card: &RateCard) -> Result<i128, MoneyError> {
        self.exact_with_tally(Tally::at_rate_card(rate_card))
    }

    /// Retain the exact figure at the resolved historical entry.
    pub fn exact_at_rate_card_seq(
        &self,
        seq: EntryKey,
        rate_card: &RateCard,
    ) -> Result<i128, MoneyError> {
        self.exact_with_tally(Tally::at_rate_card_seq(seq, rate_card))
    }

    fn exact_with_tally(&self, mut t: Tally<'_>) -> Result<i128, MoneyError> {
        self.each_lane(&mut |lane, counts, fee| {
            t.row(lane, 0, STANDARD_TIER_BP, counts, whole(0))?;
            match fee {
                Some(n) => t.fee(0, STANDARD_TIER_BP, whole(n)),
                None => Ok(()),
            }
        })?;
        t.exact()
    }
}

/// A class map's counts, borrowed, in key order.
fn counted(map: &BTreeMap<String, Count>) -> impl Iterator<Item = (&str, Count)> + Clone {
    map.iter().map(|(class, n)| (class.as_str(), *n))
}

/// `base` (in key order) with `extra`'s non-zero counts folded in additively, key by key, in key
/// order: the map a fold of `extra` into `base` would build, walked rather than built. A class in
/// both answers its CHECKED sum, so an overflow surfaces as an `Err` item.
fn folded<'m>(
    base: impl Iterator<Item = (&'m str, Count)>,
    extra: Option<&'m BTreeMap<String, Count>>,
) -> impl Iterator<Item = Result<(&'m str, Count), MoneyError>> {
    let mut base = base.peekable();
    let mut extra = extra
        .into_iter()
        .flatten()
        .filter(|(_, n)| !n.is_zero())
        .map(|(class, n)| (class.as_str(), *n))
        .peekable();
    std::iter::from_fn(move || {
        let pick = match (base.peek(), extra.peek()) {
            (None, None) => return None,
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some((b, _)), Some((e, _))) => b.cmp(e),
        };
        Some(match pick {
            std::cmp::Ordering::Less => Ok(base.next()?),
            std::cmp::Ordering::Greater => Ok(extra.next()?),
            std::cmp::Ordering::Equal => {
                let (class, have) = base.next()?;
                let (_, add) = extra.next()?;
                have.checked_add(add)
                    .map(|sum| (class, sum))
                    .map_err(|_| MoneyError::Overflow)
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::{History, LaneClass};

    #[test]
    fn exact_row_prices_fractional_token_and_open_class_with_the_same_tally() {
        let rate_card = RateCard::from_micro_rates(
            [
                (LaneClass::new("lane", "input"), 16.0),
                (LaneClass::new("lane", "seconds"), 4.0),
            ],
            0,
        );
        let counts = [("input".into(), Count::parse("27.5").unwrap())]
            .into_iter()
            .collect::<BTreeMap<String, _>>();
        let classes = [("seconds".into(), Count::parse("0.25").unwrap())]
            .into_iter()
            .collect::<BTreeMap<String, _>>();
        let row = MeteredRow::exact("lane", counts.clone(), 0, classes.clone());
        let mut tally = Tally::at_rate_card(&rate_card);
        tally
            .row(
                "lane",
                0,
                STANDARD_TIER_BP,
                counts
                    .iter()
                    .chain(classes.iter())
                    .map(|(k, v)| (k.as_str(), *v)),
                Count::ZERO,
            )
            .unwrap();
        let expected = tally.money().unwrap().micros_i64().unwrap();
        assert_eq!(expected, 441);
        assert_eq!(row.spend_micros_at_rate_card(&rate_card).unwrap(), expected);
        let history = History::opening(rate_card, 0);
        assert_eq!(
            row.spend_micros_in_view(0, &history.current()).unwrap(),
            expected
        );
    }

    /// R12-FILED-REQ (reviewer 1 08:25): a plane row's request count is never priced as
    /// `per_request`. A metered request is not a kept fee: the admission keeps its `per_request` (or
    /// none, on a route that charges none) once, however many of its ends meter a request, and that
    /// kept unit is the `per_request` class its fee-lane row carries. A plane's served-lane row with
    /// five requests prices at nothing; its fee-lane row prices its fee classes alone, once each.
    #[test]
    fn a_plane_rows_request_count_is_not_priced_as_per_request() {
        use crate::cost::{plane_fee_lane, PlaneFees, MICROS_PER_CENT, PER_REQUEST, PER_SESSION};
        let rate_card = RateCard::absent(5).with_plane_fees([(
            "p",
            PlaneFees {
                per_request: 3,
                per_session: 40,
            },
        )]);
        let none = BTreeMap::new();
        let served = format!("p{PLANE_LANE_SEP}lane");
        let requests = MeteredRow::new(&served, BTreeMap::new(), 5, &none);
        assert_eq!(
            requests.spend_micros_at_rate_card(&rate_card),
            Ok(0),
            "five metered requests on the plane's lane are no fee"
        );
        let fee_lane = plane_fee_lane("p");
        let kept = BTreeMap::from([(PER_REQUEST.to_string(), 1), (PER_SESSION.to_string(), 1)]);
        let fees = MeteredRow::new(&fee_lane, BTreeMap::new(), 2, &kept);
        assert_eq!(
            fees.spend_micros_at_rate_card(&rate_card),
            Ok((3 + 40) * MICROS_PER_CENT),
            "the fee lane prices the kept per_request and per_session once each, not its requests"
        );
    }

    #[test]
    fn whole_constructor_keeps_legacy_units_and_duplicate_classes_refuse_overflow() {
        let rate_card = RateCard::from_micro_rates([(LaneClass::new("lane", "input"), 16.0)], 0);
        let empty = BTreeMap::new();
        let legacy = MeteredRow::new(
            "lane",
            [("input".into(), 27)]
                .into_iter()
                .collect::<BTreeMap<String, _>>(),
            0,
            &empty,
        );
        assert_eq!(legacy.spend_micros_at_rate_card(&rate_card).unwrap(), 432);
        let overflow = MeteredRow::exact(
            "lane",
            [("input".into(), Count::from_micros(i128::MAX))]
                .into_iter()
                .collect::<BTreeMap<String, _>>(),
            0,
            [("input".into(), Count::EPSILON)]
                .into_iter()
                .collect::<BTreeMap<String, _>>(),
        );
        assert_eq!(
            overflow.spend_micros_at_rate_card(&rate_card),
            Err(MoneyError::Overflow)
        );
    }
}
