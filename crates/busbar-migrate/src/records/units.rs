// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 usage and metering rows in the 1.6.0 row shape (ARCH-PLAN E09/E16, D3): one row is
//! `(lane, unit, count)` under its plane, with no token, priced-name or provider column. A 1.5.5 row's
//! lane was unqualified and its counts sat in fixed columns; here the lane is qualified with the
//! plane that owned it (`<term>` + the ledger's lane separator + the lane) and each column's count
//! becomes the count of the unit the plane declares for that column ([`LegacyColumns`], the
//! plane's legacy column map). Pure: the seam calls it per converted row, and nothing here prices.
//!
//! Money: every count is carried exactly. A column the plane's map (`D_LEGACY_CLASS`) names no
//! class for refuses UNKNOWN naming it, whatever its count (never dropped, never zeroed), and two
//! columns summed into one unit add with `checked_add` (BOUNDS on overflow, never a wrap). So the per-unit totals of the converted rows equal the
//! per-column totals of the 1.5.5 rows under the map, exactly ([`totals`]).

use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use super::{Metering, Refusal, Units, UsageCell};

/// A plane's map from the 1.5.5 count columns it owned to its declared units.
#[derive(Clone, Copy, Debug)]
pub struct LegacyColumns<'a> {
    /// The plane's root term: the lane's qualifier.
    pub term: &'a str,
    /// `(1.5.5 column, unit)`: the column names are the 1.5.5 row's ([`Units`] field names).
    pub columns: &'a [(&'a str, &'a str)],
}

/// One converted row: the qualified lane, the request counts (core's own, whole), and each unit's
/// count, in the map's order (a unit no column of the row counted is absent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitCounts {
    /// `<term>` + the lane separator + the 1.5.5 lane.
    pub lane: String,
    /// Requests (whole).
    pub requests: u64,
    /// Billable requests (whole).
    pub billable_requests: u64,
    /// `(unit, count)`, counts in the row's own scale.
    pub units: Vec<(String, u64)>,
}

/// The lane `lane` of the plane `term`, qualified; a lane already qualified is kept as it is.
#[must_use]
pub fn qualified(term: &str, lane: &str) -> String {
    if lane.contains(PLANE_LANE_SEP) {
        return lane.to_owned();
    }
    format!("{term}{PLANE_LANE_SEP}{lane}")
}

/// The 1.5.5 count columns of a row, by name, in the 1.5.5 column order: the names a plane's
/// `D_LEGACY_CLASS` map is keyed by.
#[must_use]
pub fn columns(units: &Units) -> [(&'static str, u64); 4] {
    [
        ("tokens_input", units.tokens_input),
        ("tokens_output", units.tokens_output),
        ("tokens_cache_read", units.tokens_cache_read),
        ("tokens_cache_write", units.tokens_cache_write),
    ]
}

/// One row's counts at `lane` (unqualified, 1.5.5's), as the plane's units.
///
/// # Errors
/// UNKNOWN naming a column the map gives no class; BOUNDS when two columns summed
/// into one unit exceed what 1.6.0 stores.
pub fn of_units(
    lane: &str,
    units: &Units,
    legacy: &LegacyColumns<'_>,
) -> Result<UnitCounts, Refusal> {
    let lane = qualified(legacy.term, lane);
    let mut out: Vec<(String, u64)> = Vec::new();
    for (column, count) in columns(units) {
        let Some((_, unit)) = legacy.columns.iter().find(|(name, _)| *name == column) else {
            return Err(Refusal::Unknown(format!(
                "the 1.5.5 column `{column}` (lane `{lane}`) has no usage class the plane `{}` \
                 declares (`D_LEGACY_CLASS`), so its counts cannot move and are never dropped or \
                 zeroed; nothing native was written",
                legacy.term
            )));
        };
        if count == 0 {
            continue;
        }
        match out.iter_mut().find(|(name, _)| name == unit) {
            Some((_, total)) => {
                *total = total.checked_add(count).ok_or_else(|| {
                    Refusal::Bounds(format!(
                        "the 1.5.5 counts of lane `{lane}` summed into unit `{unit}` exceed what \
                         1.6.0 stores; nothing native was written"
                    ))
                })?;
            }
            None => out.push(((*unit).to_owned(), count)),
        }
    }
    Ok(UnitCounts {
        lane,
        requests: units.requests,
        billable_requests: units.billable_requests,
        units: out,
    })
}

/// A 1.5.5 metering row as one 1.6.0 row: its lane is the row's 1.5.5 lane.
///
/// # Errors
/// As [`of_units`].
pub fn of_metering(row: &Metering, legacy: &LegacyColumns<'_>) -> Result<UnitCounts, Refusal> {
    of_units(&row.lane, &row.units, legacy)
}

/// A 1.5.5 usage cell as one 1.6.0 row per lane, in the cell's order.
///
/// # Errors
/// As [`of_units`].
pub fn of_usage(cell: &UsageCell, legacy: &LegacyColumns<'_>) -> Result<Vec<UnitCounts>, Refusal> {
    cell.lanes
        .iter()
        .map(|(lane, units)| of_units(lane, units, legacy))
        .collect()
}

/// The per-unit totals of `rows`, in first-seen order: what a round trip compares with the 1.5.5
/// per-column totals under the plane's map.
///
/// # Errors
/// BOUNDS when a total exceeds what 1.6.0 stores.
pub fn totals(rows: &[UnitCounts]) -> Result<Vec<(String, u64)>, Refusal> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for row in rows {
        for (unit, count) in &row.units {
            match out.iter_mut().find(|(name, _)| name == unit) {
                Some((_, total)) => {
                    *total = total.checked_add(*count).ok_or_else(|| {
                        Refusal::Bounds(format!(
                            "the total of unit `{unit}` exceeds what 1.6.0 stores"
                        ))
                    })?;
                }
                None => out.push((unit.clone(), *count)),
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "../tests/records_units_tests.rs"]
mod tests;
