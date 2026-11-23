// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE LIST OF UNITS. Whatever a plane ledgers can be priced, limited and budgeted, under the
//! same name on all three surfaces: the rate card, a limit and a budget accept exactly the names
//! this module answers for, and usage is reported by them.
//!
//! A unit is one of:
//! - a CLASS an admitted plane declared it ledgers (`D_USAGE_CLASS`);
//! - a SUM a plane declared over some of its own classes: a name for a derived count, ledgered
//!   implicitly through its members;
//! - one of core's own measures, which the callers of this module hold themselves (the count of
//!   admitted units, and the money core derives from the ledger and the rate card).
//!
//! There is no permission here: nothing marks a unit as limitable or budgetable, because every
//! ledgered unit is both. What a plane states about a unit is measurement only (its scale and
//! physical unit, its estimate before the call, its earlier names). Core holds no class name and
//! no sum name of its own: every question is answered from what the admitted planes stated, by
//! the name the caller was given.
//!
//! A sum is its plane's: it adds that plane's member classes on that plane's lanes. Two planes
//! may declare the same name (a class or a sum); a cap on the name then counts each of them.
//!
//! The readers here run per request and allocate nothing. The lists are installed off the request
//! path.

use std::sync::{PoisonError, RwLock};

use busbar_contract::count::{Count, CountError};
use busbar_kernel_ledger::cost::split_plane_lane;

pub use crate::off_path::governance::units::{
    install_legacy_names, install_unit_sums, intern_unit_name, legacy_class, legacy_word_of,
    LegacyName, SumFault,
};

/// The most sums one plane may declare.
pub const MAX_SUMS_PER_PLANE: usize = 16;

/// The most classes one sum may add.
pub const MAX_SUM_CLASSES: usize = 64;

/// One sum a plane declared: a name for the count of some of its classes together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSum {
    /// The name the plane declared: the word the rate card, a limit and a budget name it by.
    pub name: Box<str>,
    /// The declaring plane's instance name: the `<plane>` of a plane-qualified lane.
    pub plane: Box<str>,
    /// Whether the declaring plane also owns the unqualified lanes (the one plane that declares
    /// earlier names).
    pub fallback: bool,
    /// The declaring plane's classes the sum adds, none twice.
    pub classes: Box<[Box<str>]>,
}

impl UnitSum {
    /// Whether `lane` is one of the declaring plane's lanes.
    #[must_use]
    pub fn owns(&self, lane: &str) -> bool {
        let (plane, _) = split_plane_lane(lane);
        if plane.is_empty() {
            self.fallback
        } else {
            *self.plane == *plane
        }
    }

    /// Whether the sum adds `class`.
    #[must_use]
    pub fn adds(&self, class: &str) -> bool {
        self.classes.iter().any(|member| **member == *class)
    }
}

/// The installed sums. Replaced whole by an installation; each list is leaked, so a reader keeps
/// a `'static` view without holding the lock.
static SUMS: RwLock<&'static [UnitSum]> = RwLock::new(&[]);

/// Every sum the admitted planes declared, in installation order.
#[must_use]
pub fn declared_sums() -> &'static [UnitSum] {
    *SUMS.read().unwrap_or_else(PoisonError::into_inner)
}

/// Replace the installed sums. The caller is [`install_unit_sums`], which judged them.
pub(crate) fn publish(list: &'static [UnitSum]) {
    *SUMS.write().unwrap_or_else(PoisonError::into_inner) = list;
}

/// The name of the one sum core still derives itself, from the unit families and the reserved
/// class names it holds today ([`is_token_class`]), for images that state no sum. It
/// keeps every existing cap exact until the plane kind carries the declaration item; it is
/// removed in the same change that makes the item live, and nothing else in core may name it.
const BRIDGED: &str = "tokens";

/// Whether the bridged sum adds `class`.
fn bridged(unit: &str, class: &str) -> bool {
    unit == BRIDGED && is_token_class(class)
}

/// The bridged sum's classes: the four reserved names, and every class an admitted plane states in
/// the token unit family.
fn is_token_class(class: &str) -> bool {
    use crate::plane_driver::registry::plane_decls;
    busbar_contract::records::RESERVED_UNITS.contains(&class)
        || plane_decls()
            .iter()
            .any(|d| (d.billable_classes.iter()).any(|c| c.family == "token" && c.class == class))
}

/// The class named `key`, when an admitted plane declared it.
fn declared_class(key: &str) -> Option<&'static str> {
    crate::plane_driver::registry::plane_decls()
        .iter()
        .flat_map(|plane| plane.billable_classes.iter())
        .find(|class| class.class == key)
        .map(|class| class.class)
}

/// The unit `key` names: a declared sum, a declared class, or `None`. The rate card, a limit and
/// a budget admit a name that is none of core's own words exactly when this answers, so the three
/// surfaces accept the same names. The returned text is the declaration's own, so a caller keeps
/// it without copying.
#[must_use]
pub fn unit_name(key: &str) -> Option<&'static str> {
    declared_sums()
        .iter()
        .find(|sum| *sum.name == *key)
        .map(|sum| &*sum.name)
        .or_else(|| (key == BRIDGED).then_some(BRIDGED))
        .or_else(|| declared_class(key))
}

/// Call `each` with every unit's name, once per name: the bridged sum (first, as the 1.5.5
/// refusal text lists it), the declared sums, then the declared classes, each in declared order.
/// This is the list a refusal of an unknown name prints: it is read from the declarations, never
/// from a list in core.
pub fn each_unit_name(mut each: impl FnMut(&'static str)) {
    each(BRIDGED);
    let sums = declared_sums();
    for (at, sum) in sums.iter().enumerate() {
        if *sum.name != *BRIDGED && !sums[..at].iter().any(|earlier| earlier.name == sum.name) {
            each(&*sum.name);
        }
    }
    let planes = crate::plane_driver::registry::plane_decls();
    for (at, plane) in planes.iter().enumerate() {
        for (nth, class) in plane.billable_classes.iter().enumerate() {
            let name = class.class;
            let said = name == BRIDGED
                || sums.iter().any(|sum| *sum.name == *name)
                || plane.billable_classes[..nth]
                    .iter()
                    .any(|earlier| earlier.class == name)
                || planes[..at].iter().any(|earlier| {
                    earlier
                        .billable_classes
                        .iter()
                        .any(|theirs| theirs.class == name)
                });
            if !said {
                each(name);
            }
        }
    }
}

/// Whether `unit` is a sum (declared or bridged) and not a single class: its count is derived
/// from its members, and the rate card prices it through them unless it prices the sum itself.
#[must_use]
pub fn is_sum(unit: &str) -> bool {
    unit == BRIDGED || declared_sums().iter().any(|sum| *sum.name == *unit)
}

/// Whether a count of `class` ledgered on `lane` counts toward `unit`: the unit is that class,
/// or a sum of the lane's plane that adds it.
#[must_use]
pub fn counts_toward(unit: &str, lane: &str, class: &str) -> bool {
    declared_sums()
        .iter()
        .any(|sum| *sum.name == *unit && sum.owns(lane) && sum.adds(class))
        || bridged(unit, class)
        || (unit == class && !is_sum(unit))
}

/// `unit` over one lane's class counts: the sum of the counts that count toward it. The same
/// function answers for an actual count after the call and for an estimate before it. `Err`: the
/// sum leaves the count range.
pub fn total_of<'a>(
    unit: &str,
    lane: &str,
    counts: impl IntoIterator<Item = (&'a str, Count)>,
) -> Result<Count, CountError> {
    Count::total(
        counts
            .into_iter()
            .filter(|(class, _)| counts_toward(unit, lane, class))
            .map(|(_, count)| count),
    )
}

#[cfg(test)]
#[path = "units_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "units_witness_tests.rs"]
mod witness;
