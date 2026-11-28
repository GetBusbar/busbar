// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BILLABLE-ITEM SHAPES a plane fills and the kernel prices (design ruling #83: contract = shapes). The shapes
//! a plane fills are the sdk's (`busbar_plugin_sdk::billing`, re-exported here); the rate-card view is core's.

pub use busbar_plugin_sdk::billing::*;

/// The four legacy integer fields of a [`TokenUsage`], each with the class it projects, in
/// [`crate::test_units::RESERVED_UNITS`] order (an absent cache field reads 0): the one place a
/// count kept in these fields is given its class name, for a row that carries counts only by
/// class.
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn legacy_class_counts(usage: &TokenUsage) -> [(&'static str, u64); 4] {
    let [input, output, cache_read, cache_write] = crate::test_units::RESERVED_UNITS;
    [
        (input, usage.input),
        (output, usage.output),
        (cache_read, usage.cache_read.unwrap_or(0)),
        (cache_write, usage.cache_creation.unwrap_or(0)),
    ]
}

/// THE GENERIC RATE-CARD PRICE VIEW: one entry's rates per declared unit class, as EXACT integer
/// NANO-units per unit (1e-9 abstract cost unit per unit), in declaration order. The class names
/// come from the declaration at run time; this type names none of them.
///
/// Each pair is `(class, rate)`:
/// - `Some(n)`: the class is priced at exactly `n` nano-units per unit (`Some(0)` is a real, free price);
/// - `None`: a rate WAS configured but the rate card cannot hold it (not a whole number of nano-units, or
///   past a `u64`; never rounded). It is recorded UNPRICED so a hit refuses; it is never read as zero;
/// - a class ABSENT from the list is unpriced: no rate was configured for it at all.
///
/// NO FLOAT CROSSES THE RATE SEAM: a configured rate is read exactly, once, at config intake
/// (`UnitRate`), and only these integers cross it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassRates(Vec<(Box<str>, Option<u64>)>);

impl ClassRates {
    /// Build the view from `(class, rate)` pairs, keeping first-seen order.
    ///
    /// A class given more than once keeps one entry. If every rate given for it agrees, that rate
    /// stands; if they disagree, the entry becomes `None` (a price the rate card cannot hold) so a hit
    /// refuses instead of silently charging one of the two.
    #[must_use]
    pub fn from_pairs<I, K>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, Option<u64>)>,
        K: Into<Box<str>>,
    {
        let mut rates = indexmap::IndexMap::<Box<str>, Option<u64>>::new();
        for (class, rate) in pairs {
            rates
                .entry(class.into())
                .and_modify(|current| {
                    if *current != rate {
                        *current = None;
                    }
                })
                .or_insert(rate);
        }
        ClassRates(rates.into_iter().collect())
    }

    /// The rate for `class`: `None` when the class is absent (unpriced), `Some(None)` when a rate was
    /// configured that the rate card cannot hold, `Some(Some(n))` for exactly `n` nano-units per unit.
    #[must_use]
    pub fn get(&self, class: &str) -> Option<Option<u64>> {
        self.0
            .iter()
            .find(|(name, _)| &**name == class)
            .map(|(_, rate)| *rate)
    }

    /// Every `(class, rate)` pair, in first-seen order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, Option<u64>)> + '_ {
        self.0.iter().map(|(name, rate)| (&**name, *rate))
    }

    /// The number of classes with an entry (priced or unrepresentable).
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when no class has an entry (everything is unpriced).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl IntoIterator for ClassRates {
    type Item = (Box<str>, Option<u64>);
    type IntoIter = std::vec::IntoIter<(Box<str>, Option<u64>)>;

    /// Every `(class, rate)` pair, owned, in first-seen order.
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

#[cfg(test)]
#[path = "tests/billing_class_rates_tests.rs"]
mod billing_class_rates_tests;
