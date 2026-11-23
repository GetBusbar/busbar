// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The budget ledger segmented by rate-card effective dates.

use std::collections::BTreeMap;

use crate::cost::{
    nanos_of_exact, whole, EntryKey, History, HistoryView, Money, MoneyError, RateCard, RawRateEra,
    Tally, STANDARD_TIER_BP,
};

/// One bucket's billable-request count (the flat fee's base), SPLIT BY THE ERA each request was
/// admitted under.
///
/// Only known eras are recorded: an identity or a nonzero historical timestamp, one entry per era
/// in the order they were first seen. Whatever of the bucket's billable total these entries do not
/// account for is era zero — so a cell charged where no history is installed records nothing here
/// and costs nothing more than it did, and a cell hydrated from an undated durable row needs no
/// seeding.
///
/// Beside the eras rides their request total, kept up to date as they are charged and refunded, so
/// [`FeeEras::split`] never walks them, and each era's place in the list, so a charge or a refund
/// finds its era by one lookup rather than a walk of the eras.
#[derive(Clone)]
pub struct FeeEras<E = u64> {
    eras: Vec<(E, u64)>,
    total: u64,
    at: foldhash::HashMap<E, usize>,
}

impl<E> Default for FeeEras<E> {
    fn default() -> Self {
        FeeEras {
            eras: Vec::new(),
            total: 0,
            at: foldhash::HashMap::default(),
        }
    }
}

/// Equal when the dated eras are: the total and the places are derived from them.
impl<E: PartialEq> PartialEq for FeeEras<E> {
    fn eq(&self, other: &Self) -> bool {
        self.eras == other.eras
    }
}

impl<E: Eq> Eq for FeeEras<E> {}

/// Spelled as the dated eras alone: the total is derived from them.
impl<E: std::fmt::Debug> std::fmt::Debug for FeeEras<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("FeeEras").field(&self.eras).finish()
    }
}

impl<E: Copy + Eq + std::hash::Hash + Into<RawRateEra> + From<u64>> FeeEras<E> {
    /// One request admitted under `era`. Legacy zero is the implicit remainder; a known opening
    pub fn charge(&mut self, era: E) {
        self.add(era, 1);
    }

    /// `n` requests counted under `era`, merged into the era's entry when it is already recorded
    /// and appended after the others when it is not. Legacy zero and a zero count record nothing.
    pub(crate) fn add(&mut self, era: E, n: u64) {
        if n == 0 || era.into() == RawRateEra::legacy(0) {
            return;
        }
        match self.at.get(&era) {
            Some(&at) => self.eras[at].1 = self.eras[at].1.saturating_add(n),
            None => {
                self.at.insert(era, self.eras.len());
                self.eras.push((era, n));
            }
        }
        self.total = self.total.saturating_add(n);
    }

    /// One billable request refunded from the era it was ADMITTED under: `era` is the admission's
    pub fn refund(&mut self, era: E) {
        let Some(&at) = self.at.get(&era) else {
            return;
        };
        let n = &mut self.eras[at].1;
        if *n > 0 {
            *n -= 1;
            self.total = self.total.saturating_sub(1);
        }
    }

    /// The dated eras and their request counts, as recorded.
    pub fn dated(&self) -> &[(E, u64)] {
        &self.eras
    }

    /// The fee base per era, given the bucket's billable total: every dated era, then the undated
    pub fn split(&self, billable_total: u64) -> impl Iterator<Item = (E, u64)> + Clone + '_ {
        let dated = self.total;
        self.eras.iter().copied().chain(std::iter::once((
            E::from(0),
            billable_total.saturating_sub(dated),
        )))
    }
}

/// The dated history a budget read resolves each era through. Every segment is priced at the
/// entry its era resolves to, including a voided original; amendments retain their own rate card.
#[derive(Clone, Copy)]
pub struct DatedHistory<'h> {
    /// The pinned snapshot the whole read resolves through.
    pub view: HistoryView<'h>,
}

impl<'h> DatedHistory<'h> {
    /// The history's current snapshot.
    pub fn of(history: &'h History) -> Self {
        DatedHistory {
            view: history.current(),
        }
    }
}

/// Price exact fractional counts through the same dated lookup and final projection.
pub fn price_dated_counts_raw<'r>(
    rows: impl IntoIterator<
        Item = (
            &'r str,
            RawRateEra,
            &'r BTreeMap<String, crate::cost::Count>,
        ),
        IntoIter: Clone,
    >,
    fees: impl IntoIterator<Item = (RawRateEra, u64), IntoIter: Clone>,
    window_start_ms: u64,
    live: &RateCard,
    dated: Option<DatedHistory<'_>>,
) -> Result<Money, MoneyError> {
    price_dated_at(rows, fees, window_start_ms, live, dated)
}

fn price_dated_at<'r, C: Copy + Into<crate::cost::Count> + 'r>(
    rows: impl IntoIterator<Item = (&'r str, RawRateEra, &'r BTreeMap<String, C>), IntoIter: Clone>,
    fees: impl IntoIterator<Item = (RawRateEra, u64), IntoIter: Clone>,
    window_start_ms: u64,
    live: &RateCard,
    dated: Option<DatedHistory<'_>>,
) -> Result<Money, MoneyError> {
    let view = dated.map(|d| d.view);
    let resolve = |era: RawRateEra| -> Result<(Option<EntryKey>, &RateCard), MoneyError> {
        let Some(view) = view.as_ref() else {
            return Ok((None, live));
        };
        let at = window_start_ms.max(era.effective_from);
        let (seq, rate_card) = view
            .rate_card_for_raw_era(era, at)
            .ok_or(MoneyError::NoRateCardInForce { at })?;
        Ok((Some(seq), rate_card))
    };
    let (rows, fees) = (rows.into_iter(), fees.into_iter());
    // Every era resolves before anything prices, rows then fees, so a hole in the history refuses
    // ahead of any row's own refusal.
    for (_, era, _) in rows.clone() {
        resolve(era)?;
    }
    for (era, n) in fees.clone() {
        if n != 0 {
            resolve(era)?;
        }
    }
    // Each row and fee prices against its era's rate card at the standard tier, which is the identity,
    // so the per-era sums need no table of their own: one checked total of the per-row figures.
    let tally_at = |era: RawRateEra| -> Result<Tally<'_>, MoneyError> {
        Ok(match resolve(era)? {
            (Some(key), rate_card) => Tally::at_rate_card_seq(key, rate_card),
            (None, rate_card) => Tally::at_rate_card(rate_card),
        })
    };
    let mut exact = 0i128;
    for (lane, era, counts) in rows {
        let mut tally = tally_at(era)?;
        tally.row(
            lane,
            0,
            STANDARD_TIER_BP,
            counts
                .iter()
                .map(|(class, n)| (class.as_str(), (*n).into())),
            whole(0),
        )?;
        exact = exact
            .checked_add(tally.exact()?)
            .ok_or(MoneyError::Overflow)?;
    }
    for (era, n) in fees {
        if n != 0 {
            let mut tally = tally_at(era)?;
            tally.fee(0, STANDARD_TIER_BP, whole(n))?;
            exact = exact
                .checked_add(tally.exact()?)
                .ok_or(MoneyError::Overflow)?;
        }
    }

    Money::of_nanos(nanos_of_exact(exact)?)
}

// Folded for an operator usage view or a scrape, never per request: off the request path.
pub use crate::off_path::usage::by_lane;
