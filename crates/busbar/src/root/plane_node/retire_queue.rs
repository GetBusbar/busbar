// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RETIREMENT PIPELINE (PERF-1 A): the held units of the terminal book that a join is due
//! for, in the order the join comes to them, so neither the control runtime's upkeep nor the
//! original notary ever scans the book to find its work.
//!
//! A unit is in at most one of four FIFO deques, its book entry naming which ([`Queued`]):
//! - `ended`: its terminal is elected and its line not yet staged; the pulse stages it.
//! - `staged`: its line is staged, in chain order (`chain_seq`, strictly rising: native lines
//!   stage under the book's lock). Two prefixes of it are decided: the journal's (the pulse
//!   confirmed the line) and the notary's (every page that could cover the line was delivered).
//!   A unit decided on both leaves the front for `joinable`.
//! - `joinable`: journal confirmed and receipted; the pulse resolves its fees once and joins it.
//! - `awaiting`: joined once and refused by money (or its carrier); re-examined on the upkeep's
//!   tick, never on a journal pulse.
//!
//! Room for one item of every held unit in every deque is reserved, charged to the unit's class
//! account, before the unit is installed (`TerminalBook::insert`): a later push never allocates
//! and so never fails. An item names its unit by class, key and original call; every reader
//! re-joins the book entry through them, as the sweep did.

// PERF-1 A red (T-A3): the pipeline's shape only; built by the fix.
#![allow(unused_variables, dead_code)]

use std::alloc::Layout;
use std::collections::VecDeque;

use busbar_contract::caps::CallId;
use busbar_contract::storage::{StorageCredit, StorageSource};
use busbar_contract::UnitKey;
use busbar_kernel::limits::process_admission::AdmissionClass;

#[cfg(test)]
#[path = "retire_queue_tests.rs"]
mod tests;

/// The deques a held unit's room is reserved in.
const DEQUES: usize = 4;

/// One held unit, as the pipeline names it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Item {
    pub(super) class: AdmissionClass,
    pub(super) key: UnitKey,
    pub(super) call: CallId,
    /// The staged line's `chain_seq`; 0 before the line is staged.
    pub(super) seq: u64,
}

/// Which deque holds a unit's item, kept on its book entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Queued {
    /// In none: live, popped by the pass now handling it, or past every join it can reach.
    #[default]
    Out,
    Ended,
    Staged,
    Joinable,
    Awaiting,
}

/// One class's reserved room: the units it is reserved for and the charge that pays for it.
struct Room {
    units: usize,
    room: usize,
    credit: Option<StorageCredit>,
    source: StorageSource,
}

impl Room {
    fn new(source: StorageSource) -> Self {
        Self {
            units: 0,
            room: 0,
            credit: None,
            source,
        }
    }
}

pub(super) struct RetireQueue {
    // Storage must be destroyed before its credits: the deques are declared first.
    ended: VecDeque<Item>,
    staged: VecDeque<Item>,
    /// The front items of `staged` every page that could cover them was delivered for.
    receipt_done: usize,
    /// The front items of `staged` whose journal run the pulse found confirmed.
    journal_done: usize,
    joinable: VecDeque<Item>,
    awaiting: VecDeque<Item>,
    data: Room,
    operator: Room,
}

/// Take `class`/`key`'s item out of `deque`, searched from its back (the newest).
fn take_out(deque: &mut VecDeque<Item>, class: AdmissionClass, key: UnitKey) -> Option<usize> {
    let at = deque
        .iter()
        .rposition(|item| item.class == class && item.key == key)?;
    deque.remove(at);
    Some(at)
}

impl RetireQueue {
    pub(super) fn new(data: StorageSource, operator: StorageSource) -> Self {
        Self {
            ended: VecDeque::new(),
            staged: VecDeque::new(),
            receipt_done: 0,
            journal_done: 0,
            joinable: VecDeque::new(),
            awaiting: VecDeque::new(),
            data: Room::new(data),
            operator: Room::new(operator),
        }
    }

    fn room_mut(&mut self, class: AdmissionClass) -> &mut Room {
        match class {
            AdmissionClass::Data => &mut self.data,
            AdmissionClass::Operator => &mut self.operator,
        }
    }

    /// Room for one more unit of `class`, made before the unit is installed: the class's room
    /// doubled, charged to its own account before the deques grow (the old charge goes back only
    /// once the old backing is gone). `false` when the account refuses; nothing is then changed.
    pub(super) fn reserve(&mut self, class: AdmissionClass) -> bool {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// A unit of `class` that [`Self::reserve`] made room for was installed.
    pub(super) fn hold(&mut self, class: AdmissionClass) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// A unit of `class` the room was held for left the book, its item already taken out
    /// ([`Self::purge`]). The last one out returns every backing and its whole charge.
    pub(super) fn release(&mut self, class: AdmissionClass) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// Whether no deque holds an item.
    pub(super) fn is_empty(&self) -> bool {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The unit's terminal was elected and its line is not staged: the pulse stages it.
    pub(super) fn end(&mut self, at: &mut Queued, item: Item) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The next unit the pulse stages.
    pub(super) fn pop_ended(&mut self) -> Option<Item> {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    pub(super) fn ended_len(&self) -> usize {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The unit's line was staged at `item.seq`: it joins the chain order. A unit its worker
    /// sealed leaves `ended` first. Out of order (never on the native path, where lines stage
    /// under the book's lock) it is inserted in place, and a decided prefix it lands in is cut
    /// back to it, so nothing after it is passed undecided.
    pub(super) fn stage(&mut self, at: &mut Queued, item: Item) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The `at`th staged item, in chain order.
    pub(super) fn staged_at(&self, at: usize) -> Option<Item> {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// Where a notary slice starts: after the decided prefix and after `last`, the chain seq its
    /// page's previous slice examined last.
    pub(super) fn receipt_from(&self, last: Option<u64>) -> usize {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The notary decided the staged item at `at`: no page after the current one can cover it.
    /// Only the item just after the decided prefix extends it.
    pub(super) fn receipt_decided(&mut self, at: usize) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The first staged item whose journal confirmation the pulse has not seen.
    pub(super) fn journal_next(&self) -> Option<Item> {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The pulse found [`Self::journal_next`]'s line confirmed.
    pub(super) fn journal_confirmed(&mut self) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The front staged item, once decided on both joins, moved to `joinable`. The caller marks
    /// its entry [`Queued::Joinable`].
    pub(super) fn promote(&mut self) -> Option<Item> {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The next unit the pulse joins.
    pub(super) fn pop_joinable(&mut self) -> Option<Item> {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    pub(super) fn joinable_len(&self) -> usize {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// A joined unit money (or its carrier) still holds: re-examined on the next tick.
    pub(super) fn await_money(&mut self, at: &mut Queued, item: Item) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The next unit a tick re-examines.
    pub(super) fn pop_awaiting(&mut self) -> Option<Item> {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    pub(super) fn awaiting_len(&self) -> usize {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }

    /// The unit `class`/`key` (its line at `seq`, 0 when none) leaves the book: its item, where
    /// `at` says it is, is taken out, and a decided prefix it was in shrinks by it.
    pub(super) fn purge(&mut self, at: Queued, class: AdmissionClass, key: UnitKey, seq: u64) {
        unimplemented!("PERF-1 A: the retirement pipeline is not built yet")
    }
}
