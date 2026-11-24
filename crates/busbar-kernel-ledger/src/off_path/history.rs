// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rate card history's off-path pieces: a rate card entry's metering identity, spelled into the owned
//! `pricing_version` field a unit checkpoint's count rows carry (once per checkpoint), and the
//! upkeep of the index of which live entries price an instant (once per history write: a
//! configuration write, an amendment, a void or a fleet read). Never per request.

use std::ops::Bound;

use crate::cost::{Author, Cover, EntryId, EntryKey, PriceEntry};

impl EntryId {
    /// The exact entry identity as a metering row's existing `pricing_version` field.
    pub fn metering_version(&self) -> String {
        format!("{}{self}", Self::METERING_VERSION_PREFIX)
    }
}

impl Cover {
    /// `key`, live, prices every instant of `[from, until)` (`until` `None` is open-ended). An
    /// empty interval prices nothing and is not recorded.
    pub(crate) fn add(&mut self, key: EntryKey, from: u64, until: Option<u64>) {
        if until.is_some_and(|until| until <= from) {
            return;
        }
        // At a saturated commit time, a local append can reuse a peer-inserted key. Keep
        // those intervals together in the piece index so void subtracts only its interval
        // from the union of all intervals registered for that key.
        if until.is_none()
            && key.t_ms() != u64::MAX
            && self
                .open
                .last()
                .is_none_or(|&(last, start)| last < key && start <= from)
        {
            self.open.push((key, from));
            return;
        }
        self.cut(from);
        if let Some(until) = until {
            self.cut(until);
        }
        for keys in self.pieces(from, until) {
            if let Err(at) = keys.binary_search(&key) {
                keys.insert(at, key);
            }
        }
    }

    /// `key`, recorded over `[from, until)`, prices nothing any more.
    pub(crate) fn remove(&mut self, key: EntryKey, from: u64, until: Option<u64>) {
        if until.is_some_and(|until| until <= from) {
            return;
        }
        if until.is_none() {
            if let Ok(at) = self.open.binary_search_by_key(&key, |&(key, _)| key) {
                self.open.remove(at);
                return;
            }
        }
        for keys in self.pieces(from, until) {
            if let Ok(at) = keys.binary_search(&key) {
                keys.remove(at);
            }
        }
    }

    /// Restore the legacy piece boundaries needed when a config and an amendment share a key.
    pub(crate) fn restore_amendment_cuts(&mut self, entry: &PriceEntry, entries: &[PriceEntry]) {
        // A config sharing an amendment's key can be voided at bounds the amendment index
        // never cut. Historically this removed the key from all pieces starting inside the
        // config window. Restore the next original cut at each edge, including voided starts.
        for edge in Some(entry.effective_from())
            .into_iter()
            .chain(entry.effective_until())
        {
            if let Some(start) = entries
                .iter()
                .filter(|e| {
                    matches!(e.author(), Author::Amend { .. }) && e.effective_until().is_none()
                })
                .map(PriceEntry::effective_from)
                .filter(|start| *start >= edge)
                .min()
            {
                self.cut(start);
            }
        }
    }

    /// Start a piece at `at`, priced by what priced the piece it cuts.
    fn cut(&mut self, at: u64) {
        if self.pieces.contains_key(&at) {
            return;
        }
        let priced_by = self
            .pieces
            .range(..at)
            .next_back()
            .map_or_else(Vec::new, |(_, keys)| keys.to_vec());
        self.pieces.insert(at, priced_by);
    }

    /// The pieces that make up `[from, until)`, once both bounds are cut.
    fn pieces(
        &mut self,
        from: u64,
        until: Option<u64>,
    ) -> impl Iterator<Item = &mut Vec<EntryKey>> {
        let end = until.map_or(Bound::Unbounded, Bound::Excluded);
        self.pieces
            .range_mut((Bound::Included(from), end))
            .map(|(_, keys)| keys)
    }
}
