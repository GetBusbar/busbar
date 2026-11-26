// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Two-phase holds on a capped unit total: reserve before the call, settle after.
//!
//! Some quantities are only known once a unit has run, yet the cap on them has to be judged before
//! it starts. For a hard cap (a budget) on a unit whose use the plane estimates, admission RESERVES
//! the unit's stated estimate in every capped window the unit charges, and the end of the unit
//! SETTLES: the actual count lands in the ledger as it always did and the hold is released. A unit
//! that fails before it used anything releases its hold and settles nothing. A unit that tries
//! again keeps its one hold, resized to the new estimate.
//!
//! One cell per (bucket, window, unit) carries the sum of the live holds. The settled count is
//! not kept here: it is the ledger's, and the caller states it with each reservation.
//!
//! THE LOCK RULE. The caller reads a cell's settled count, reserves, posts an actual count and
//! releases a hold only while it holds the lock that guards that settled count (the budget
//! shard's). Under that rule `settled + reserved` never falls below what was used and admitted,
//! so a cap is never passed by units racing each other, and a count is never in both parts at
//! once. This module's own lock is always taken inside the caller's, never around it.
//!
//! Holds are process memory. A restart forgets them all: every unit they belonged to is gone, and
//! the settled counts are read back from the ledger.

use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::count::Count;
use foldhash::{HashMap, HashMapExt};

/// One capped window of one unit: the bucket's stored name, the start of its window and the
/// unit's name (`governance::units`). The handles are shared with the cost book and the declaration, so a
/// hold copies no text.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CellKey {
    /// The bucket the cap belongs to.
    pub bucket: Arc<str>,
    /// The start of the bucket's current window.
    pub window: u64,
    /// The unit's name.
    pub unit: Arc<str>,
}

impl CellKey {
    /// Another handle on the same window: the shared texts are lent again, never copied.
    fn share(&self) -> Self {
        Self {
            bucket: Arc::clone(&self.bucket),
            window: self.window,
            unit: Arc::clone(&self.unit),
        }
    }
}

/// One window a unit asks to hold part of.
#[derive(Clone, Debug)]
pub struct Leg {
    /// The window.
    pub cell: CellKey,
    /// The cap on the unit in this window.
    pub cap: Count,
    /// What the ledger holds for the window now, read under the lock that guards it.
    pub settled: Count,
    /// The estimate of what the admitted unit of work will use of it.
    pub estimate: Count,
}

/// A reservation that would pass a cap: `leg` is the index of the first leg that refused.
/// Nothing was held, or (for a resize) the earlier hold stands unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldRefused {
    /// The index, in the legs given, of the first leg over its cap.
    pub leg: usize,
}

/// The live holds of every capped window. One per process, kept across configuration reloads.
#[derive(Default)]
pub struct UnitWindows {
    reserved: Mutex<HashMap<CellKey, Count>>,
}

/// The cells one unit holds, each with the amount held (four inline: a chain's capped windows of
/// one unit are few).
type Held = smallvec::SmallVec<[(CellKey, Count); 4]>;

/// One unit's hold. Dropping it releases every cell it holds, so a unit that ends on any path
/// (settled, refused later, failed, cancelled, panicked) gives its estimate back exactly once.
#[must_use = "dropping a hold releases it at once"]
pub struct UnitHold {
    owner: Arc<UnitWindows>,
    held: Held,
}

impl UnitWindows {
    /// The process's hold table.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            reserved: Mutex::new(HashMap::new()),
        })
    }

    /// The sum of the live holds on `cell`.
    #[must_use]
    pub fn reserved(&self, cell: &CellKey) -> Count {
        self.reserved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(cell)
            .copied()
            .unwrap_or(Count::ZERO)
    }

    /// How many cells carry a live hold.
    #[must_use]
    pub fn live_cells(&self) -> usize {
        self.reserved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Reserve every leg's estimate, all or nothing. A leg is refused when its estimate does not
    /// fit: `settled + reserved + estimate > cap`, or the sum leaves the count range. A leg whose
    /// estimate is zero or less holds nothing and is never refused here (the caller's own rule
    /// refuses a window that is already at its cap). The caller holds the lock guarding every
    /// leg's settled count (the module's lock rule).
    pub fn reserve(self: &Arc<Self>, legs: &[Leg]) -> Result<UnitHold, HoldRefused> {
        let mut table = self.reserved.lock().unwrap_or_else(PoisonError::into_inner);
        let none = Held::new();
        if let Some(leg) = first_refused(&table, legs, &none) {
            return Err(HoldRefused { leg });
        }
        let mut held = Held::new();
        for leg in legs {
            add(&mut table, &mut held, leg);
        }
        Ok(UnitHold {
            owner: Arc::clone(self),
            held,
        })
    }
}

/// Whether `estimate` is an amount a hold carries.
fn holds(estimate: Count) -> bool {
    estimate > Count::ZERO
}

/// What `held` holds of `cell` (a unit holds a cell at most once per leg given; legs naming one
/// cell twice add up).
fn own(held: &Held, cell: &CellKey) -> Count {
    let mut sum = Count::ZERO;
    for (have, amount) in held {
        if have == cell {
            sum = sum.checked_add(*amount).unwrap_or(Count::MAX);
        }
    }
    sum
}

/// The first leg that does not fit, judged as if `giving_back` (the unit's present hold, when it
/// is being resized) were already released. Legs naming one cell are judged together: each later
/// one sees the earlier ones' estimates.
fn first_refused(
    table: &HashMap<CellKey, Count>,
    legs: &[Leg],
    giving_back: &Held,
) -> Option<usize> {
    for (at, leg) in legs.iter().enumerate() {
        if !holds(leg.estimate) {
            continue;
        }
        let others = table
            .get(&leg.cell)
            .copied()
            .unwrap_or(Count::ZERO)
            .checked_sub(own(giving_back, &leg.cell));
        let mut asked = Ok(leg.estimate);
        for earlier in &legs[..at] {
            if earlier.cell == leg.cell && holds(earlier.estimate) {
                asked = asked.and_then(|sum| sum.checked_add(earlier.estimate));
            }
        }
        let after = others
            .and_then(|others| leg.settled.checked_add(others))
            .and_then(|used| asked.and_then(|asked| used.checked_add(asked)));
        match after {
            Ok(after) if after <= leg.cap => {}
            _ => return Some(at),
        }
    }
    None
}

/// Hold `leg`'s estimate: add it to its cell and to `held`.
fn add(table: &mut HashMap<CellKey, Count>, held: &mut Held, leg: &Leg) {
    if !holds(leg.estimate) {
        return;
    }
    let cell = table.entry(leg.cell.share()).or_insert(Count::ZERO);
    // `first_refused` proved the sum fits under a cap, so it is in range.
    *cell = cell.checked_add(leg.estimate).unwrap_or(Count::MAX);
    held.push((leg.cell.share(), leg.estimate));
}

/// Give back everything in `held`, leaving it empty. A cell with no hold left is dropped, so the
/// table holds only windows with a live unit.
fn give_back(table: &mut HashMap<CellKey, Count>, held: &mut Held) {
    for (cell, amount) in held.drain(..) {
        let Some(sum) = table.get_mut(&cell) else {
            continue;
        };
        let left = sum.checked_sub(amount).unwrap_or(Count::ZERO);
        if holds(left) {
            *sum = left;
        } else {
            table.remove(&cell);
        }
    }
}

impl UnitHold {
    /// A hold of nothing, for a request no hard cap with an estimate applies to. Releasing it does
    /// nothing.
    pub fn empty(owner: &Arc<UnitWindows>) -> Self {
        Self {
            owner: Arc::clone(owner),
            held: Held::new(),
        }
    }

    /// What this unit holds of `cell`.
    #[must_use]
    pub fn held(&self, cell: &CellKey) -> Count {
        own(&self.held, cell)
    }

    /// Whether the unit holds nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// The unit tries again with new estimates: its one hold becomes exactly `legs`, judged as if
    /// its present hold were already given back, all or nothing. Refused, the present hold stands
    /// unchanged. The unit therefore never holds its estimate twice, however often it retries.
    /// The caller holds the lock guarding every leg's settled count.
    pub fn resize(&mut self, legs: &[Leg]) -> Result<(), HoldRefused> {
        let owner = Arc::clone(&self.owner);
        let mut table = owner
            .reserved
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(leg) = first_refused(&table, legs, &self.held) {
            return Err(HoldRefused { leg });
        }
        give_back(&mut table, &mut self.held);
        for leg in legs {
            add(&mut table, &mut self.held, leg);
        }
        Ok(())
    }

    /// Release the hold: the unit settled (the caller posted its actual count first, under the
    /// same lock), or it ended having used nothing. Releasing twice is not possible: this takes
    /// the hold.
    pub fn release(mut self) {
        self.give_back();
    }

    fn give_back(&mut self) {
        if self.held.is_empty() {
            return;
        }
        let mut table = self
            .owner
            .reserved
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        give_back(&mut table, &mut self.held);
    }
}

impl Drop for UnitHold {
    fn drop(&mut self) {
        self.give_back();
    }
}

impl std::fmt::Debug for UnitHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnitHold")
            .field("cells", &self.held.len())
            .finish()
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "unit_window_tests.rs"]
mod tests;
