// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The unit totals the admitted planes declare, as the limit, meter and report paths read them.
//!
//! A plane ledgers counts of the classes it declared (`D_USAGE_CLASS`); the rate card prices a
//! class. A TOTAL is a name a plane gives to the sum of some of its own classes, so an operator can
//! cap "that many per window" under the plane's word and a report can show it. Core holds no class
//! name and no total name of its own: every question here is answered from what the admitted
//! planes stated, by the name the caller was given.
//!
//! A total is the declaring plane's: it sums that plane's member classes on that plane's lanes. Two
//! planes may declare the same name; a cap on the name then counts each plane's members on its own
//! lanes.
//!
//! The readers here run per request and allocate nothing. The list is installed off the request
//! path ([`install_unit_totals`]).

use std::sync::{PoisonError, RwLock};

use busbar_contract::count::{Count, CountError};
use busbar_kernel_ledger::cost::split_plane_lane;

pub use crate::off_path::governance::units::{
    install_legacy_names, install_unit_totals, intern_total_name, legacy_class, legacy_word_of,
    LegacyName, TotalFault,
};

/// The most totals one plane may declare.
pub const MAX_TOTALS_PER_PLANE: usize = 16;

/// The most classes one total may sum.
pub const MAX_TOTAL_CLASSES: usize = 64;

/// One total a plane declared: a name for the sum of some of its classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitTotal {
    /// The name the plane declared: the word an operator caps it by and a report shows it under.
    pub name: Box<str>,
    /// The declaring plane's instance name: the `<plane>` of a plane-qualified lane.
    pub plane: Box<str>,
    /// Whether the declaring plane also owns the unqualified lanes (the one plane that declares
    /// legacy names).
    pub fallback: bool,
    /// The declaring plane's classes the total sums, none twice.
    pub classes: Box<[Box<str>]>,
    /// An operator may cap the total per window under its name.
    pub limit: bool,
    /// Core holds a unit's stated estimate of the total from its admission to its settlement
    /// ([`super::unit_window`]). Unset: the total is judged on settled counts alone.
    pub reserve: bool,
}

impl UnitTotal {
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

    /// Whether the total sums `class`.
    #[must_use]
    pub fn sums(&self, class: &str) -> bool {
        self.classes.iter().any(|member| **member == *class)
    }
}

/// The installed list. Replaced whole by an installation; each list is leaked, so a reader keeps a
/// `'static` view without holding the lock.
static TOTALS: RwLock<&'static [UnitTotal]> = RwLock::new(&[]);

/// Every total the admitted planes declared, in installation order.
#[must_use]
pub fn declared_totals() -> &'static [UnitTotal] {
    *TOTALS.read().unwrap_or_else(PoisonError::into_inner)
}

/// Replace the installed list. The caller is [`install_unit_totals`], which judged it.
pub(crate) fn publish(list: &'static [UnitTotal]) {
    *TOTALS.write().unwrap_or_else(PoisonError::into_inner) = list;
}

/// The name of the one total core still derives itself, from the unit families and the reserved
/// class names it holds today ([`super::is_token_class`]), for images that state no total. It
/// keeps every existing cap exact until the plane kind carries the declaration item; it is
/// removed in the same change that makes the item live, and nothing else in core may name it.
const BRIDGED: &str = "tokens";

/// Whether the bridged total counts `class`.
fn bridged(total: &str, class: &str) -> bool {
    total == BRIDGED && super::is_token_class(class)
}

/// The declared name `key` spells, when an operator may cap it: the limit grammar admits a key
/// that is none of core's own words exactly when this answers. The returned text is the
/// declaration's own, so a caller keeps it without copying.
#[must_use]
pub fn limit_name(key: &str) -> Option<&'static str> {
    declared_totals()
        .iter()
        .find(|total| total.limit && *total.name == *key)
        .map(|total| &*total.name)
        .or_else(|| (key == BRIDGED).then_some(BRIDGED))
}

/// Call `each` with every name an operator may cap, once per name, in declared order (the
/// bridged name first, as the 1.5.5 refusal text lists it).
pub fn each_limit_name(mut each: impl FnMut(&'static str)) {
    each(BRIDGED);
    let totals = declared_totals();
    for (at, total) in totals.iter().enumerate() {
        if total.limit
            && *total.name != *BRIDGED
            && !totals[..at]
                .iter()
                .any(|earlier| earlier.limit && earlier.name == total.name)
        {
            each(&*total.name);
        }
    }
}

/// Whether core holds estimates of `total` between admission and settlement: some plane declared
/// it reserving.
#[must_use]
pub fn reserves(total: &str) -> bool {
    declared_totals()
        .iter()
        .any(|declared| declared.reserve && *declared.name == *total)
}

/// Whether a count of `class` ledgered on `lane` counts toward `total`.
#[must_use]
pub fn counts_toward(total: &str, lane: &str, class: &str) -> bool {
    declared_totals()
        .iter()
        .any(|declared| *declared.name == *total && declared.owns(lane) && declared.sums(class))
        || bridged(total, class)
}

/// `total` over one lane's class counts: the sum of the counts that count toward it. `Err`: the
/// sum leaves the count range.
pub fn total_of<'a>(
    total: &str,
    lane: &str,
    counts: impl IntoIterator<Item = (&'a str, Count)>,
) -> Result<Count, CountError> {
    Count::total(
        counts
            .into_iter()
            .filter(|(class, _)| counts_toward(total, lane, class))
            .map(|(_, count)| count),
    )
}

#[cfg(test)]
#[path = "units_tests.rs"]
mod tests;
