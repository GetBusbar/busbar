// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A version-one marker (`Bool(true)`) followed by class/price/weight triples, all under

use super::{Signal, SignalBag, SignalValue};

#[cfg(test)]
#[path = "route_cost_tests.rs"]
mod tests;

/// A legacy integer price is encoded in thousandths of a routing micro-unit; [`append`] never
/// emits it, and [`decode`] divides by this to reach [`Term::price_per_unit`]'s unit.
const LEGACY_U64_PRICE_SCALE: f64 = 1_000.0;

/// One term of a plane's declared routing-cost recipe, priced for one candidate lane.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Term<'a> {
    /// The plane's opaque billable class name.
    pub class: &'a str,
    /// Routing micro-units per unit; absent means the rate card does not price this class and lane.
    pub price_per_unit: Option<f64>,
    /// The plane's default expected units, finite and nonnegative.
    pub expected_units: f64,
}

/// Append an authoritative recipe, including its marker even when it has no terms.
pub fn append<'a>(bag: &mut SignalBag, terms: impl IntoIterator<Item = Term<'a>>) {
    let signal = Signal::CandidateRouteCost;
    bag.push(signal, SignalValue::Bool(true));
    for term in terms {
        bag.push(signal, SignalValue::Str(term.class.to_owned().into()));
        bag.push(
            signal,
            term.price_per_unit
                .map_or(SignalValue::Bool(false), SignalValue::F64),
        );
        bag.push(signal, SignalValue::F64(term.expected_units));
    }
}

/// Decode the recipe without conflating a legacy producer with an empty or malformed recipe.
pub fn decode(bag: &SignalBag) -> Result<Option<Vec<Term<'_>>>, &'static str> {
    let mut terms = Vec::new();
    let present = visit(bag, |term| terms.push(term))?;
    Ok(present.then_some(terms))
}

/// Visit a recipe without allocation. `false` means a legacy producer; `true` includes an empty
pub fn visit<'a>(
    bag: &'a SignalBag,
    mut visitor: impl FnMut(Term<'a>),
) -> Result<bool, &'static str> {
    let mut values = bag
        .iter()
        .filter_map(|(signal, value)| (*signal == Signal::CandidateRouteCost).then_some(value));
    match values.next() {
        None => return Ok(false),
        Some(SignalValue::Bool(true)) => {}
        _ => return Err("invalid routing-cost marker"),
    }
    while let Some(value) = values.next() {
        let SignalValue::Str(class) = value else {
            return Err("invalid routing-cost class");
        };
        if class.is_empty() {
            return Err("empty routing-cost class");
        }
        let price_per_unit = match values.next() {
            Some(SignalValue::U64(price)) => Some(*price as f64 / LEGACY_U64_PRICE_SCALE),
            Some(SignalValue::F64(price)) if price.is_finite() && *price >= 0.0 => Some(*price),
            Some(SignalValue::Bool(false)) => None,
            _ => return Err("invalid routing-cost price"),
        };
        let expected_units = match values.next() {
            Some(SignalValue::F64(weight)) if weight.is_finite() && *weight >= 0.0 => *weight,
            _ => return Err("invalid routing-cost expected units"),
        };
        visitor(Term {
            class,
            price_per_unit,
            expected_units,
        });
    }
    Ok(true)
}
