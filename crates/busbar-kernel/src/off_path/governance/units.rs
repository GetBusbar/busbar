// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Installing the unit totals the admitted planes declared (`governance::units`). Run by the start
//! stage with every admitted plane image's declaration, and by a test that needs a declaration of
//! its own; never per request.

use crate::governance::units::{
    declared_totals, publish, UnitTotal, MAX_TOTALS_PER_PLANE, MAX_TOTAL_CLASSES,
};

/// The words of core's own limit grammar: a total may not take one, or a limit map could not say
/// which it meant. Core's three measures, the window key and the keys of a limit's other
/// settings.
const CORE_LIMIT_WORDS: [&str; 6] = [
    "requests",
    "budget",
    "concurrent",
    "per",
    "id",
    "enforcement",
];

/// Why a declared total was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotalFault {
    /// The name is not `[a-z][a-z0-9_]{0,31}`.
    Name,
    /// The name is one of core's own limit words.
    CoreWord,
    /// The total sums no class, or more than [`MAX_TOTAL_CLASSES`].
    Classes,
    /// A class is named twice in one total.
    RepeatedClass,
    /// The plane declares the name twice with different content.
    Repeated,
    /// The plane declares more than [`MAX_TOTALS_PER_PLANE`] totals.
    TooMany,
}

/// A total's name grammar: `[a-z][a-z0-9_]{0,31}`.
#[must_use]
pub fn total_name_ok(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Judge one declared total alone.
fn judge(total: &UnitTotal) -> Result<(), TotalFault> {
    if !total_name_ok(&total.name) {
        return Err(TotalFault::Name);
    }
    if CORE_LIMIT_WORDS.contains(&&*total.name) {
        return Err(TotalFault::CoreWord);
    }
    if total.classes.is_empty() || total.classes.len() > MAX_TOTAL_CLASSES {
        return Err(TotalFault::Classes);
    }
    for (at, class) in total.classes.iter().enumerate() {
        if total.classes[..at].contains(class) {
            return Err(TotalFault::RepeatedClass);
        }
    }
    Ok(())
}

/// Add `totals` to the installed list. Every total is judged first and nothing is installed
/// unless all pass. A total equal to one already installed changes nothing (a second start-stage
/// publication, two tests installing the same fixture); the same (plane, name) with different
/// content is refused, so a declaration never changes under a running limit.
pub fn install_unit_totals(totals: Vec<UnitTotal>) -> Result<(), TotalFault> {
    let mut list: Vec<UnitTotal> = declared_totals().to_vec();
    for total in totals {
        judge(&total)?;
        match list
            .iter()
            .find(|have| have.plane == total.plane && have.name == total.name)
        {
            Some(have) if *have == total => continue,
            Some(_) => return Err(TotalFault::Repeated),
            None => {}
        }
        if list.iter().filter(|have| have.plane == total.plane).count() >= MAX_TOTALS_PER_PLANE {
            return Err(TotalFault::TooMany);
        }
        list.push(total);
    }
    publish(list.leak());
    Ok(())
}
