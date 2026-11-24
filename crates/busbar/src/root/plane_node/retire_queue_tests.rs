// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-1 A (T-A3): the retirement pipeline under every interleaving of a unit's end, its stage,
//! the journal's confirmations, the notary's pages, money and the upkeep's passes. A seeded,
//! deterministic random walk (the crate has no property-test dependency): every unit retires
//! exactly once, after both its journal and notary joins and its money; units enter the join in
//! chain order; a unit is always in exactly the deque its entry names; the deques hold nothing
//! once the book is empty, and the last unit out returns the whole charge.

use super::*;

use std::sync::Arc;

use busbar_kernel::limits::process_admission::ProcessAdmission;

/// A small deterministic generator (xorshift64*): the walk is the same for a seed on every run.
struct Walk(u64);

impl Walk {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound.max(1)).unwrap()).unwrap()
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// One held unit as the book holds it, and what the model knows of its joins.
struct Unit {
    item: Item,
    at: Queued,
    ended: bool,
    seq: Option<u64>,
    receipted: bool,
    /// Whether a page that could cover its line was delivered (receipted or not).
    decided: bool,
    money: bool,
    /// How often it entered the join from `joinable`.
    joined: u32,
}

struct Model {
    queue: RetireQueue,
    units: Vec<Option<Unit>>,
    /// The next chain seq a line stages at; other chain lines take seqs between units'.
    chain: u64,
    /// The journal's confirmed watermark (chain seq).
    confirmed: u64,
    /// The last chain seq a delivered page covered.
    paged: u64,
    retired: Vec<u64>,
    /// Chain seqs in the order units entered `joinable`.
    joined: Vec<u64>,
}

impl Model {
    fn new(units: usize, budget: &Arc<ProcessAdmission>) -> Self {
        let kernel = crate::root::kernel::new_kernel();
        let mut queue = RetireQueue::new(
            budget.connection_storage(AdmissionClass::Data),
            budget.connection_storage(AdmissionClass::Operator),
        );
        let units = (1..=units)
            .map(|key| {
                let class = if key % 7 == 0 {
                    AdmissionClass::Operator
                } else {
                    AdmissionClass::Data
                };
                assert!(queue.reserve(class), "room for unit {key}");
                queue.hold(class);
                Some(Unit {
                    item: Item {
                        class,
                        key: UnitKey::new(u64::try_from(key).unwrap()),
                        call: kernel.next_call(),
                        seq: 0,
                    },
                    at: Queued::Out,
                    ended: false,
                    seq: None,
                    receipted: false,
                    decided: false,
                    money: false,
                    joined: 0,
                })
            })
            .collect();
        Self {
            queue,
            units,
            chain: 1,
            confirmed: 0,
            paged: 0,
            retired: Vec::new(),
            joined: Vec::new(),
        }
    }

    fn unit(&mut self, item: Item) -> Option<&mut Unit> {
        self.units
            .iter_mut()
            .flatten()
            .find(|unit| unit.item.class == item.class && unit.item.key == item.key)
    }

    /// Stage `index`'s line now (under the book's lock, so at the chain's next seq).
    fn stage(&mut self, index: usize, walk: &mut Walk) {
        let seq = self.chain;
        self.chain += 1 + u64::try_from(walk.below(3)).unwrap();
        let Some(unit) = self.units[index].as_mut() else {
            return;
        };
        unit.seq = Some(seq);
        unit.item.seq = seq;
        let item = unit.item;
        let mut at = unit.at;
        self.queue.stage(&mut at, item);
        self.units[index].as_mut().unwrap().at = at;
    }

    /// The pulse's ended pass: stage (or, refused, keep at the back) at most 64.
    fn pulse_ended(&mut self, walk: &mut Walk, percent: u64) {
        for _ in 0..self.queue.ended_len().min(64) {
            let Some(item) = self.queue.pop_ended() else {
                break;
            };
            let index = self.index(item);
            let unit = self.units[index].as_mut().unwrap();
            assert_eq!(unit.at, Queued::Ended);
            assert!(unit.seq.is_none(), "a staged unit was still in ended");
            unit.at = Queued::Out;
            if walk.chance(percent) {
                self.stage(index, walk);
            } else {
                let unit = self.units[index].as_mut().unwrap();
                let mut at = unit.at;
                self.queue.end(&mut at, unit.item);
                unit.at = at;
            }
        }
    }

    fn index(&self, item: Item) -> usize {
        self.units
            .iter()
            .position(|unit| {
                unit.as_ref()
                    .is_some_and(|unit| unit.item.class == item.class && unit.item.key == item.key)
            })
            .expect("an item names a held unit")
    }

    /// The pulse's journal pass: mark the confirmed prefix.
    fn pulse_journal(&mut self) {
        while let Some(item) = self.queue.journal_next() {
            if item.seq > self.confirmed {
                break;
            }
            self.queue.journal_confirmed();
        }
    }

    /// One notary page over the chain through its head, delivered as `deliver_original_page`
    /// walks it: from the decided prefix, deciding each line it passes up to its last seq.
    fn page(&mut self) {
        let from = self.paged + 1;
        let to = self.chain - 1;
        if to < from {
            return;
        }
        let mut at = self.queue.receipt_from(None);
        while let Some(item) = self.queue.staged_at(at) {
            if item.seq > to {
                break;
            }
            let covered = item.seq >= from;
            let unit = self.unit(item).unwrap();
            if covered {
                assert!(!unit.receipted, "a line was receipted twice");
                unit.receipted = true;
            }
            unit.decided = true;
            self.queue.receipt_decided(at);
            at += 1;
        }
        self.paged = to;
    }

    fn promote(&mut self) {
        let confirmed = self.confirmed;
        while let Some(item) = self.queue.promote() {
            let unit = self.unit(item).unwrap();
            assert_eq!(unit.at, Queued::Staged);
            assert!(unit.decided && unit.seq.is_some_and(|seq| seq <= confirmed));
            unit.at = Queued::Joinable;
            self.joined.push(item.seq);
        }
    }

    /// The join of one popped unit: retired, or held for money.
    fn join(&mut self, item: Item, from_joinable: bool) {
        let index = self.index(item);
        let unit = self.units[index].as_mut().unwrap();
        unit.at = Queued::Out;
        assert!(
            unit.receipted,
            "a unit reached the join without its receipt"
        );
        if from_joinable {
            unit.joined += 1;
        }
        if unit.money {
            assert_eq!(
                unit.joined, 1,
                "a unit entered the join {} times",
                unit.joined
            );
            self.retire(index);
        } else {
            let mut at = unit.at;
            self.queue.await_money(&mut at, unit.item);
            unit.at = at;
        }
    }

    fn pulse_joinable(&mut self) {
        for _ in 0..self.queue.joinable_len().min(64) {
            let item = self.queue.pop_joinable().unwrap();
            self.join(item, true);
        }
    }

    fn tick_awaiting(&mut self) {
        for _ in 0..self.queue.awaiting_len() {
            let item = self.queue.pop_awaiting().unwrap();
            self.join(item, false);
        }
    }

    fn retire(&mut self, index: usize) {
        let unit = self.units[index].take().unwrap();
        self.queue.purge(
            unit.at,
            unit.item.class,
            unit.item.key,
            unit.seq.unwrap_or(0),
        );
        self.queue.release(unit.item.class);
        self.retired.push(unit.item.key.get());
    }

    /// The deques hold exactly the units their entries name, in chain order where it matters.
    fn check(&self) {
        let deques = [
            (Queued::Ended, &self.queue.ended),
            (Queued::Staged, &self.queue.staged),
            (Queued::Joinable, &self.queue.joinable),
            (Queued::Awaiting, &self.queue.awaiting),
        ];
        for unit in self.units.iter().flatten() {
            for (named, deque) in deques {
                let held = deque
                    .iter()
                    .filter(|item| item.class == unit.item.class && item.key == unit.item.key)
                    .count();
                let expected = usize::from(unit.at == named);
                assert_eq!(
                    held,
                    expected,
                    "unit {} named {:?} is {held} times in {named:?}",
                    unit.item.key.get(),
                    unit.at
                );
            }
        }
        let held: usize = deques.iter().map(|(_, deque)| deque.len()).sum();
        let named = self
            .units
            .iter()
            .flatten()
            .filter(|unit| unit.at != Queued::Out)
            .count();
        assert_eq!(held, named, "an item outlived its unit");
        let staged = &self.queue.staged;
        assert!(staged
            .iter()
            .zip(staged.iter().skip(1))
            .all(|(a, b)| a.seq < b.seq));
        assert!(self.queue.receipt_done <= staged.len() && self.queue.journal_done <= staged.len());
        for item in staged.iter().take(self.queue.receipt_done) {
            let unit = self.units[self.index(*item)].as_ref().unwrap();
            assert!(unit.decided, "the decided prefix passed an undecided line");
        }
        for item in staged.iter().take(self.queue.journal_done) {
            assert!(
                item.seq <= self.confirmed,
                "the journal prefix passed an unconfirmed line"
            );
        }
    }
}

#[test]
fn every_unit_retires_once_in_chain_order_under_any_interleaving() {
    const SEEDS: u64 = 300;
    const UNITS: usize = 48;
    const STEPS: usize = 4_000;
    for seed in 1..=SEEDS {
        let budget = ProcessAdmission::new(0);
        let mut walk = Walk(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut model = Model::new(UNITS, &budget);
        for _ in 0..STEPS {
            let index = walk.below(UNITS);
            match walk.below(11) {
                // The unit's terminal is elected.
                0 | 1 => {
                    if let Some(unit) = model.units[index].as_mut() {
                        if !unit.ended {
                            unit.ended = true;
                            let mut at = unit.at;
                            model.queue.end(&mut at, unit.item);
                            unit.at = at;
                        }
                    }
                }
                // Its worker seals it itself.
                2 => {
                    if model.units[index]
                        .as_ref()
                        .is_some_and(|unit| unit.ended && unit.seq.is_none())
                        && walk.chance(70)
                    {
                        model.stage(index, &mut walk);
                    }
                }
                3 => model.pulse_ended(&mut walk, 80),
                // The journal commits a group.
                4 => {
                    let behind = u64::try_from(walk.below(3)).unwrap();
                    let head = (model.chain - 1).saturating_sub(behind);
                    model.confirmed = model.confirmed.max(head);
                }
                5 => model.pulse_journal(),
                6 => model.page(),
                7 => model.promote(),
                8 => model.pulse_joinable(),
                // Money completes for a unit, and a tick re-examines those it holds.
                9 => {
                    if let Some(unit) = model.units[index].as_mut() {
                        unit.money = true;
                    }
                }
                _ => model.tick_awaiting(),
            }
            model.check();
        }
        // Then everything is allowed to finish.
        for index in 0..UNITS {
            if let Some(unit) = model.units[index].as_mut() {
                unit.money = true;
                if !unit.ended {
                    unit.ended = true;
                    let mut at = unit.at;
                    model.queue.end(&mut at, unit.item);
                    unit.at = at;
                }
            }
        }
        for _ in 0..UNITS + 2 {
            model.pulse_ended(&mut walk, 100);
            model.confirmed = model.chain - 1;
            model.pulse_journal();
            model.page();
            model.promote();
            model.pulse_joinable();
            model.tick_awaiting();
            model.check();
        }
        let mut retired = model.retired.clone();
        retired.sort_unstable();
        assert_eq!(
            retired,
            (1..=u64::try_from(UNITS).unwrap()).collect::<Vec<_>>(),
            "seed {seed}: every unit retires exactly once"
        );
        assert!(
            model
                .joined
                .iter()
                .zip(model.joined.iter().skip(1))
                .all(|(a, b)| a < b),
            "seed {seed}: units entered the join out of chain order"
        );
        assert!(
            model.queue.is_empty(),
            "seed {seed}: the deques hold items of an empty book"
        );
        assert!(
            model.queue.data.credit.is_none() && model.queue.operator.credit.is_none(),
            "seed {seed}: the empty book's pipeline keeps its charge"
        );
    }
}

/// Room is reserved before a unit enters, charged to its class, and a push never allocates.
#[test]
fn room_is_charged_to_the_unit_class_before_it_enters() {
    let item_bytes = Layout::new::<Item>().size();
    // Data is what the operator share leaves: room for 4 units in each class.
    let budget = ProcessAdmission::with_limits(
        0,
        u32::try_from(2 * 4 * DEQUES * item_bytes).unwrap(),
        u32::try_from(4 * DEQUES * item_bytes).unwrap(),
    );
    let mut queue = RetireQueue::new(
        budget.connection_storage(AdmissionClass::Data),
        budget.connection_storage(AdmissionClass::Operator),
    );
    for _ in 0..4 {
        assert!(queue.reserve(AdmissionClass::Data));
        queue.hold(AdmissionClass::Data);
    }
    assert_eq!(
        queue.data.credit.as_ref().unwrap().len(),
        4 * DEQUES * item_bytes
    );
    assert!(
        !queue.reserve(AdmissionClass::Data),
        "the Data account is full"
    );
    assert!(
        queue.reserve(AdmissionClass::Operator),
        "Operator room is its own"
    );
    assert!(queue.ended.capacity() >= 8 && queue.awaiting.capacity() >= 8);
    for _ in 0..4 {
        queue.release(AdmissionClass::Data);
    }
    assert!(queue.data.credit.is_none() && queue.ended.capacity() == 0);
}
