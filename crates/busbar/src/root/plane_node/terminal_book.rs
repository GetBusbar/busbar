// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Node's terminal custody records, backed by class-isolated process storage.
//! The pinned Rust 1.98 RawVec/Global cohort requests the exact array layout for
//! a `try_reserve_exact` to `len + additional` (a `VecDeque`'s buffer is the same RawVec).
//! Revalidate that contract when changing toolchains.
//!
//! Each class's table is a ring of rooms ordered by unit key. A unit taken out leaves its room
//! behind (its key kept, its custody gone) unless it was at either end, where the room is let go
//! at once: units arrive in key order and mostly end in it, so the table runs as a ring, its
//! arrivals pushed at the back and its endings popped at the front, and no removal moves another
//! unit's custody. Rooms left inside the table are taken again by a key that falls beside them,
//! closed up when they outnumber the units held (each closing paid for by the removals that left
//! them), and closed up rather than grown when the account cannot pay for a larger table: a unit
//! is never refused for lack of room the table already has.

use std::alloc::Layout;
use std::collections::VecDeque;

use busbar_contract::storage::{StorageCredit, StorageSource};
use busbar_contract::UnitKey;
use busbar_kernel::limits::process_admission::AdmissionClass;

use super::RetainedUnit;

#[cfg(test)]
#[path = "terminal_book_tests.rs"]
mod tests;

/// One room of the table: a unit's custody under its key, or (`unit: None`) the key of a unit
/// already taken out, kept so the table stays ordered without moving its neighbours.
struct Entry {
    key: UnitKey,
    unit: Option<RetainedUnit>,
}

struct Partition {
    // Storage must be destroyed before its credit, including ordinary Drop.
    entries: VecDeque<Entry>,
    /// Rooms inside the table whose unit was taken out. Both ends always hold a unit.
    removed: usize,
    credit: Option<StorageCredit>,
    source: StorageSource,
}

impl Partition {
    fn new(source: StorageSource) -> Self {
        Self {
            entries: VecDeque::new(),
            removed: 0,
            credit: None,
            source,
        }
    }

    fn position(&self, key: UnitKey) -> Result<usize, usize> {
        self.entries
            .binary_search_by_key(&key.get(), |entry| entry.key.get())
    }

    /// The units held (rooms left by removed units are not counted).
    fn held(&self) -> usize {
        self.entries.len() - self.removed
    }

    fn holds(&self, key: UnitKey) -> bool {
        self.position(key)
            .is_ok_and(|at| self.entries.get(at).is_some_and(|room| room.unit.is_some()))
    }

    /// Room for one more entry: the backing's spare room; else the removed units' rooms closed up
    /// once they are half the table; else a doubled backing the account pays for; else, the
    /// account refusing, whatever removed rooms there are, closed up.
    fn reserve_slot(&mut self) -> bool {
        if self.entries.len() < self.entries.capacity() {
            return true;
        }
        if self.removed > 0 && self.removed * 2 >= self.entries.len() {
            self.close_up();
            return true;
        }
        if self.grow() {
            return true;
        }
        if self.removed > 0 {
            self.close_up();
            return true;
        }
        false
    }

    /// A backing of twice the capacity (one, for the first), charged before it is made and while
    /// the old one is still held; removed rooms are closed up, then the units move into it in
    /// order.
    fn grow(&mut self) -> bool {
        let Some(capacity) = self
            .entries
            .capacity()
            .max(1)
            .checked_mul(if self.entries.capacity() == 0 { 1 } else { 2 })
        else {
            return false;
        };
        let Ok(layout) = Layout::array::<Entry>(capacity) else {
            return false;
        };
        let Ok(credit) = self.source.try_reserve(layout.size()) else {
            return false;
        };
        // The removed rooms are closed up in place first, so the move into the larger backing
        // carries units only and the table grows in place (no second table built beside it).
        if self.removed > 0 {
            self.close_up();
        }
        // Both charges are held while the backing moves: the old one goes back only once the old
        // allocation is gone (released inside the reserve).
        let Some(additional) = capacity.checked_sub(self.entries.len()) else {
            return false;
        };
        if self.entries.try_reserve_exact(additional).is_err() {
            // Refused: the closed-up rooms, if any, are the room there is.
            return self.entries.len() < self.entries.capacity();
        }
        // Storage before its credit: the new charge is the table's before anything can unwind.
        self.credit = Some(credit);
        assert_eq!(
            self.entries.capacity(),
            capacity,
            "pinned allocation cohort changed"
        );
        true
    }

    /// Close up the rooms removed units left, in place: the units keep their order, the backing
    /// and its charge are unchanged.
    fn close_up(&mut self) {
        let rooms = self.entries.make_contiguous();
        let mut kept = 0;
        let mut at = 0;
        while at < rooms.len() {
            if rooms[at].unit.is_some() {
                rooms.swap(kept, at);
                kept += 1;
            }
            at += 1;
        }
        self.entries.truncate(kept);
        self.removed = 0;
    }

    /// Take `unit` under `key` (not held here; the caller checked both classes). The unit is handed
    /// back when no room can be made for it.
    fn take_in(&mut self, key: UnitKey, unit: RetainedUnit) -> Option<RetainedUnit> {
        let len = self.entries.len();
        // A room this key or a neighbour's removed unit left: taken again, nothing moves.
        let vacant = match self.position(key) {
            Ok(at) => Some(at),
            Err(at) if at > 0 && at < len => [at - 1, at].into_iter().find(|&beside| {
                self.entries
                    .get(beside)
                    .is_some_and(|room| room.unit.is_none())
            }),
            Err(_) => None,
        };
        if let Some(at) = vacant {
            let Some(room) = self.entries.get_mut(at) else {
                return Some(unit);
            };
            if room.unit.is_some() {
                return Some(unit);
            }
            *room = Entry {
                key,
                unit: Some(unit),
            };
            self.removed -= 1;
            return None;
        }
        if !self.reserve_slot() {
            return Some(unit);
        }
        // Closing up may have moved the rooms: the place is read again.
        let Err(at) = self.position(key) else {
            return Some(unit);
        };
        let entry = Entry {
            key,
            unit: Some(unit),
        };
        if at == self.entries.len() {
            // Keys are minted in order: an arrival is the newest, at the back.
            self.entries.push_back(entry);
        } else if at == 0 {
            self.entries.push_front(entry);
        } else {
            // Out of order: the shorter side moves.
            self.entries.insert(at, entry);
        }
        None
    }

    fn remove(&mut self, key: UnitKey) -> Option<RetainedUnit> {
        let at = self.position(key).ok()?;
        let unit = self.entries.get_mut(at)?.unit.take()?;
        if self.held() == 1 {
            // The last unit out: the backing and its whole charge go back.
            drop(std::mem::take(&mut self.entries));
            self.removed = 0;
            drop(self.credit.take());
            return Some(unit);
        }
        if at == 0 {
            // The oldest: its room and the removed rooms behind it are let go; each room is let
            // go once, so the walk is paid for by the removals that left them.
            self.entries.pop_front();
            while self.entries.front().is_some_and(|room| room.unit.is_none()) {
                self.entries.pop_front();
                self.removed -= 1;
            }
        } else if at + 1 == self.entries.len() {
            self.entries.pop_back();
            while self.entries.back().is_some_and(|room| room.unit.is_none()) {
                self.entries.pop_back();
                self.removed -= 1;
            }
        } else {
            self.removed += 1;
            // Removed rooms never outnumber the units: a page walk steps over at most as many.
            if self.removed > self.held() {
                self.close_up();
            }
        }
        Some(unit)
    }

    fn next(&self, after: Option<u64>, upper: u64) -> Option<UnitKey> {
        let mut at = after.map_or(0, |last| {
            self.entries
                .partition_point(|entry| entry.key.get() <= last)
        });
        while let Some(entry) = self.entries.get(at) {
            if entry.key.get() > upper {
                return None;
            }
            if entry.unit.is_some() {
                return Some(entry.key);
            }
            at += 1;
        }
        None
    }

    fn get(&self, key: UnitKey) -> Option<&RetainedUnit> {
        self.entries.get(self.position(key).ok()?)?.unit.as_ref()
    }

    fn get_mut(&mut self, key: UnitKey) -> Option<&mut RetainedUnit> {
        let at = self.position(key).ok()?;
        self.entries.get_mut(at)?.unit.as_mut()
    }

    /// The newest key held (the back always holds a unit).
    fn max_key(&self) -> u64 {
        self.entries.back().map_or(0, |entry| entry.key.get())
    }
}

pub(super) struct TerminalBook {
    data: Partition,
    operator: Partition,
    /// The native units held across both classes, kept on insert and remove so the drain and the
    /// records pulse read it without walking the table.
    native: usize,
    /// THE RECEIPT FLOOR (PERF-1): every unit held at or below this key holds its original page
    /// receipt, or holds no original at all. The notary's funding and delivery slices start
    /// after it instead of at the lowest key, so a page costs the units it has not receipted, not
    /// the whole table. Raised only past a contiguous run of such units; lowered by an insert at or
    /// below it (an arrival installed after a newer key passed it).
    receipt_floor: u64,
    /// Test-only (PERF-1 A, T-A1): retained entries the notary's funding and delivery slices
    /// examined.
    #[cfg(test)]
    pub(super) examined: u64,
}

impl TerminalBook {
    pub(super) fn new(data: StorageSource, operator: StorageSource) -> Self {
        Self {
            data: Partition::new(data),
            operator: Partition::new(operator),
            native: 0,
            receipt_floor: 0,
            #[cfg(test)]
            examined: 0,
        }
    }

    /// The Data class's account (a reference count, no copy).
    pub(super) fn data_source(&self) -> StorageSource {
        self.data.source.clone()
    }

    fn partition(&self, class: AdmissionClass) -> &Partition {
        match class {
            AdmissionClass::Data => &self.data,
            AdmissionClass::Operator => &self.operator,
        }
    }

    fn partition_mut(&mut self, class: AdmissionClass) -> &mut Partition {
        match class {
            AdmissionClass::Data => &mut self.data,
            AdmissionClass::Operator => &mut self.operator,
        }
    }

    /// Install before effects. Every refusal returns the original custody intact.
    #[expect(
        clippy::result_large_err,
        reason = "refusal must return inline custody without allocating an uncharged error box"
    )]
    pub(super) fn insert(
        &mut self,
        class: AdmissionClass,
        key: UnitKey,
        unit: RetainedUnit,
    ) -> Result<(), RetainedUnit> {
        if self.data.holds(key) || self.operator.holds(key) {
            return Err(unit);
        }
        let native = unit.is_native();
        match self.partition_mut(class).take_in(key, unit) {
            None => {
                self.native += usize::from(native);
                if key.get() <= self.receipt_floor {
                    self.receipt_floor = key.get().saturating_sub(1);
                }
                Ok(())
            }
            Some(refused) => Err(refused),
        }
    }

    pub(super) fn get(&self, class: AdmissionClass, key: UnitKey) -> Option<&RetainedUnit> {
        self.partition(class).get(key)
    }

    pub(super) fn get_mut(
        &mut self,
        class: AdmissionClass,
        key: UnitKey,
    ) -> Option<&mut RetainedUnit> {
        self.partition_mut(class).get_mut(key)
    }

    /// The caller verifies the original call/slot/binding before taking custody.
    pub(super) fn remove(&mut self, class: AdmissionClass, key: UnitKey) -> Option<RetainedUnit> {
        let unit = self.partition_mut(class).remove(key)?;
        self.native -= usize::from(unit.is_native());
        Some(unit)
    }

    /// The native units held, kept up to date on insert and remove (no walk of the table).
    pub(super) fn native_len(&self) -> usize {
        self.native
    }

    pub(super) fn len(&self) -> usize {
        self.data.held() + self.operator.held()
    }

    pub(super) fn max_key(&self) -> u64 {
        self.data.max_key().max(self.operator.max_key())
    }

    /// The receipt floor: every unit held at or below it holds its original receipt or no original.
    pub(super) fn receipt_floor(&self) -> u64 {
        self.receipt_floor
    }

    /// Raise the receipt floor to `key`. The caller examined, in key order and under this book's
    /// lock, every unit held after the floor up to `key`, and each holds its original receipt or no
    /// original. Never lowers it.
    pub(super) fn raise_receipt_floor(&mut self, key: u64) {
        self.receipt_floor = self.receipt_floor.max(key);
    }

    pub(super) fn next(&self, last: Option<u64>, upper: u64) -> Option<(AdmissionClass, UnitKey)> {
        match (self.data.next(last, upper), self.operator.next(last, upper)) {
            (Some(data), Some(operator)) if operator.get() < data.get() => {
                Some((AdmissionClass::Operator, operator))
            }
            (Some(data), _) => Some((AdmissionClass::Data, data)),
            (None, Some(operator)) => Some((AdmissionClass::Operator, operator)),
            (None, None) => None,
        }
    }
}
