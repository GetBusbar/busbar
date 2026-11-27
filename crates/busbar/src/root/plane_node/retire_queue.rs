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
//!   tick and on a money commit (LOADSMOKE-2), never on a journal pulse.
//!
//! Room for one item of every held unit in every deque is reserved, charged to the unit's class
//! account, before the unit is installed (`TerminalBook::insert`): a later push never allocates
//! and so never fails. An item names its unit by class, key and original call; every reader
//! re-joins the book entry through them, as the sweep did.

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
    #[cfg_attr(
        all(not(test), busbar_request_lints),
        expect(
            clippy::disallowed_methods,
            reason = "stable removal preserves FIFO; reserve charges DEQUES * size_of::<Item>() per slot before TerminalBook::insert, bounded by process_admission::BODY_BYTES (256 MiB) across both class accounts"
        )
    )]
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
        let (units, room) = {
            let held = self.room_mut(class);
            (held.units, held.room)
        };
        if units < room {
            return true;
        }
        let other = match class {
            AdmissionClass::Data => self.operator.room,
            AdmissionClass::Operator => self.data.room,
        };
        let Some(grown) = room.checked_mul(2).map(|grown| grown.max(4)) else {
            return false;
        };
        let Some(total) = grown.checked_add(other) else {
            return false;
        };
        let Some(bytes) = Layout::array::<Item>(grown)
            .ok()
            .and_then(|layout| layout.size().checked_mul(DEQUES))
        else {
            return false;
        };
        let Ok(credit) = self.room_mut(class).source.try_reserve(bytes) else {
            return false;
        };
        let mut grew = true;
        for deque in [
            &mut self.ended,
            &mut self.staged,
            &mut self.joinable,
            &mut self.awaiting,
        ] {
            if deque.capacity() >= total {
                continue;
            }
            grew = total
                .checked_sub(deque.len())
                .is_some_and(|additional| deque.try_reserve_exact(additional).is_ok());
            if !grew {
                break;
            }
            assert_eq!(deque.capacity(), total, "pinned allocation cohort changed");
        }
        let held = self.room_mut(class);
        // A refusal part way may have grown part of the backing: the larger charge, which covers
        // it, is kept either way.
        held.credit = Some(credit);
        if grew {
            held.room = grown;
        }
        grew
    }

    /// A unit of `class` that [`Self::reserve`] made room for was installed.
    pub(super) fn hold(&mut self, class: AdmissionClass) {
        self.room_mut(class).units += 1;
    }

    /// A unit of `class` the room was held for left the book, its item already taken out
    /// ([`Self::purge`]). The last one out returns every backing and its whole charge.
    pub(super) fn release(&mut self, class: AdmissionClass) {
        let held = self.room_mut(class);
        held.units = held.units.saturating_sub(1);
        if self.data.units != 0 || self.operator.units != 0 {
            return;
        }
        drop(std::mem::take(&mut self.ended));
        drop(std::mem::take(&mut self.staged));
        drop(std::mem::take(&mut self.joinable));
        drop(std::mem::take(&mut self.awaiting));
        self.receipt_done = 0;
        self.journal_done = 0;
        for held in [&mut self.data, &mut self.operator] {
            held.room = 0;
            drop(held.credit.take());
        }
    }

    /// Whether no deque holds an item.
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.ended.is_empty()
            && self.staged.is_empty()
            && self.joinable.is_empty()
            && self.awaiting.is_empty()
    }

    /// The unit's terminal was elected and its line is not staged: the pulse stages it.
    pub(super) fn end(&mut self, at: &mut Queued, item: Item) {
        if *at == Queued::Out {
            self.ended.push_back(item);
            *at = Queued::Ended;
        }
    }

    /// The next unit the pulse stages.
    pub(super) fn pop_ended(&mut self) -> Option<Item> {
        self.ended.pop_front()
    }

    pub(super) fn ended_len(&self) -> usize {
        self.ended.len()
    }

    /// The unit's line was staged at `item.seq`: it joins the chain order. A unit its worker
    /// sealed leaves `ended` first. Out of order (never on the native path, where lines stage
    /// under the book's lock) it is inserted in place, and a decided prefix it lands in is cut
    /// back to it, so nothing after it is passed undecided.
    pub(super) fn stage(&mut self, at: &mut Queued, item: Item) {
        match *at {
            Queued::Out => {}
            Queued::Ended => {
                take_out(&mut self.ended, item.class, item.key);
            }
            Queued::Staged | Queued::Joinable | Queued::Awaiting => return,
        }
        if self.staged.back().is_none_or(|last| last.seq < item.seq) {
            self.staged.push_back(item);
        } else {
            let place = self.staged.partition_point(|held| held.seq < item.seq);
            self.staged.insert(place, item);
            self.receipt_done = self.receipt_done.min(place);
            self.journal_done = self.journal_done.min(place);
        }
        *at = Queued::Staged;
    }

    /// The `at`th staged item, in chain order.
    pub(super) fn staged_at(&self, at: usize) -> Option<Item> {
        self.staged.get(at).copied()
    }

    /// Where a notary slice starts: after the decided prefix and after `last`, the chain seq its
    /// page's previous slice examined last.
    pub(super) fn receipt_from(&self, last: Option<u64>) -> usize {
        let after = last.map_or(0, |last| {
            self.staged.partition_point(|item| item.seq <= last)
        });
        self.receipt_done.max(after)
    }

    /// The notary decided the staged item at `at`: no page after the current one can cover it.
    /// Only the item just after the decided prefix extends it.
    pub(super) fn receipt_decided(&mut self, at: usize) {
        if at == self.receipt_done && at < self.staged.len() {
            self.receipt_done += 1;
        }
    }

    /// The first staged item whose journal confirmation the pulse has not seen.
    pub(super) fn journal_next(&self) -> Option<Item> {
        self.staged.get(self.journal_done).copied()
    }

    /// The pulse found [`Self::journal_next`]'s line confirmed.
    pub(super) fn journal_confirmed(&mut self) {
        if self.journal_done < self.staged.len() {
            self.journal_done += 1;
        }
    }

    /// The front staged item, once decided on both joins, moved to `joinable`. The caller marks
    /// its entry [`Queued::Joinable`].
    pub(super) fn promote(&mut self) -> Option<Item> {
        if self.receipt_done == 0 || self.journal_done == 0 {
            return None;
        }
        let item = self.staged.pop_front()?;
        self.receipt_done -= 1;
        self.journal_done -= 1;
        self.joinable.push_back(item);
        Some(item)
    }

    /// The next unit the pulse joins.
    pub(super) fn pop_joinable(&mut self) -> Option<Item> {
        self.joinable.pop_front()
    }

    #[cfg(test)]
    pub(super) fn joinable_len(&self) -> usize {
        self.joinable.len()
    }

    /// A joined unit money (or its carrier) still holds: re-examined on the next tick or commit.
    pub(super) fn await_money(&mut self, at: &mut Queued, item: Item) {
        if *at == Queued::Out {
            self.awaiting.push_back(item);
            *at = Queued::Awaiting;
        }
    }

    /// The next unit a tick re-examines.
    pub(super) fn pop_awaiting(&mut self) -> Option<Item> {
        self.awaiting.pop_front()
    }

    pub(super) fn awaiting_len(&self) -> usize {
        self.awaiting.len()
    }

    /// The unit `class`/`key` (its line at `seq`, 0 when none) leaves the book: its item, where
    /// `at` says it is, is taken out, and a decided prefix it was in shrinks by it.
    pub(super) fn purge(&mut self, at: Queued, class: AdmissionClass, key: UnitKey, seq: u64) {
        match at {
            Queued::Out => {}
            Queued::Ended => {
                take_out(&mut self.ended, class, key);
            }
            Queued::Staged => {
                let place = self.staged.partition_point(|item| item.seq < seq);
                let found = self
                    .staged
                    .get(place)
                    .is_some_and(|item| item.class == class && item.key == key);
                let place = if found {
                    #[cfg_attr(
                        all(not(test), busbar_request_lints),
                        expect(
                            clippy::disallowed_methods,
                            reason = "stable staged removal preserves chain order and journal/receipt prefix ranks; reserve charges DEQUES * size_of::<Item>() per slot before TerminalBook::insert, bounded by process_admission::BODY_BYTES (256 MiB) across both class accounts"
                        )
                    )]
                    self.staged.remove(place);
                    Some(place)
                } else {
                    take_out(&mut self.staged, class, key)
                };
                if let Some(place) = place {
                    if place < self.receipt_done {
                        self.receipt_done -= 1;
                    }
                    if place < self.journal_done {
                        self.journal_done -= 1;
                    }
                }
            }
            Queued::Joinable => {
                take_out(&mut self.joinable, class, key);
            }
            Queued::Awaiting => {
                take_out(&mut self.awaiting, class, key);
            }
        }
    }
}
