// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DARK SEAM (M10 B2): where a finished unit's [`MoneyTail`] is built, by value, from exactly
//! what today's in-memory appliers apply.
//!
//! Every applier that moves a budget cell or a pending metering row (admission, settlement, a fee
//! refund, a released request, a metering accrual) reports what it APPLIED, after it published,
//! through [`add`]. What it reports lands in the tail of the unit end open on this thread
//! ([`unit_end`]: the plane driver's settle paths), which rides beside that unit's audit line; with
//! no unit end open it is a tail of its own ([`TailEvent::Alone`]), a TAIL-ONLY outbox item.
//!
//! DARK: [`building`] is false in every build but the kernel's own tests until the switch (SW), so
//! today the appliers report nothing, build nothing and touch no thread state: the pipeline is
//! unchanged. A kernel test turns building on for its own thread (`capture`) and reads the tails
//! the seam built; the switch replaces the capture with the core's outbox.

use std::cell::RefCell;

use super::tail::{MoneyTail, TailError};

// B2c's event tests, declared here: the batch `mod.rs` belongs to another step.
#[cfg(test)]
#[path = "tests/cover_tests.rs"]
mod cover_tests;

/// Which unit event a tail is the money of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailEvent {
    /// A unit's end (the plane driver's settle, cancel, abandon, session end or native terminal
    /// transfer): its tail rides BESIDE the unit's own audit line.
    UnitEnd { unit: u64 },
    /// Money applied with no unit end open on this thread: an admission's charge, a fee refunded
    /// by an admission's last participant after its owner ended, an admission rolled back before
    /// its unit opened, or an accrual outside the plane driver. A TAIL-ONLY outbox item.
    Alone,
}

/// One tail the seam built: the event, and the tail or the reason it could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub event: TailEvent,
    pub tail: Result<MoneyTail, TailError>,
}

struct Open {
    event: TailEvent,
    tail: Result<MoneyTail, TailError>,
}

thread_local! {
    /// The unit ends open on this thread, innermost last.
    static OPEN: RefCell<Vec<Open>> = const { RefCell::new(Vec::new()) };
    /// The tails built on this thread while building is on; `None`: off.
    static BUILT: RefCell<Option<Vec<Built>>> = const { RefCell::new(None) };
}

/// Whether this thread builds tails. False outside the kernel's tests until the switch: the
/// appliers then skip every report, and nothing here runs.
#[inline]
pub fn building() -> bool {
    #[cfg(not(test))]
    {
        false
    }
    #[cfg(test)]
    {
        BUILT.with(|built| built.borrow().is_some())
    }
}

fn finish(built: Built) {
    let empty = built.tail.as_ref().is_ok_and(MoneyTail::is_empty);
    if empty {
        return;
    }
    BUILT.with(|held| {
        if let Some(held) = held.borrow_mut().as_mut() {
            held.push(built);
        }
    });
}

/// AN APPLIER'S REPORT: `apply` adds what was applied to the tail of the unit end open on this
/// thread, or to a tail of its own. A refused add marks that tail refused (its unit's money can
/// then not ride the cold path; the switch decides what that refuses). Nothing when not building.
pub fn add(apply: impl FnOnce(&mut MoneyTail) -> Result<(), TailError>) {
    if !building() {
        return;
    }
    let alone = OPEN.with(|open| {
        let mut open = open.borrow_mut();
        match open.last_mut() {
            Some(top) => {
                let refused = match &mut top.tail {
                    Ok(tail) => apply(tail).err(),
                    Err(_) => None,
                };
                if let Some(error) = refused {
                    top.tail = Err(error);
                }
                None
            }
            None => {
                let mut tail = MoneyTail::new();
                Some(apply(&mut tail).map(|()| tail))
            }
        }
    });
    if let Some(tail) = alone {
        finish(Built {
            event: TailEvent::Alone,
            tail,
        });
    }
}

/// A unit end open on this thread: what the appliers report until it is dropped is that unit's
/// tail. Dropping it closes the tail.
#[must_use = "the unit's tail closes when this is dropped"]
pub struct UnitEnd {
    open: bool,
}

/// Open unit `unit`'s end on this thread (a no-op when not building).
pub fn unit_end(unit: u64) -> UnitEnd {
    let open = building();
    if open {
        OPEN.with(|held| {
            held.borrow_mut().push(Open {
                event: TailEvent::UnitEnd { unit },
                tail: Ok(MoneyTail::new()),
            });
        });
    }
    UnitEnd { open }
}

/// Unit `unit`'s money, applied where its end may already be open on this thread (a host
/// measurement's hand-off): JOINS that end's tail when the
/// innermost open end is this unit's, else opens one (a no-op when not building).
pub fn within_unit(unit: u64) -> UnitEnd {
    if !building() {
        return UnitEnd { open: false };
    }
    let event = TailEvent::UnitEnd { unit };
    let joined = OPEN.with(|held| held.borrow().last().is_some_and(|top| top.event == event));
    if joined {
        // The open end collects it; this guard closes nothing.
        return UnitEnd { open: false };
    }
    open(event)
}

fn open(event: TailEvent) -> UnitEnd {
    OPEN.with(|held| {
        held.borrow_mut().push(Open {
            event,
            tail: Ok(MoneyTail::new()),
        });
    });
    UnitEnd { open: true }
}

/// Money applied with no unit end of its own (a rolled-back admission, system work): everything reported until the guard drops is ONE tail-only item, however many
/// appliers report (a no-op when not building).
pub fn tail_only() -> UnitEnd {
    if building() {
        open(TailEvent::Alone)
    } else {
        UnitEnd { open: false }
    }
}

/// ONE applier call that reports several times (a refund or release over each charged cell, an
/// accrual and its metering): the reports join the tail open on this thread, or, with none open,
/// form ONE tail-only item together instead of one per report (a no-op when not building).
pub fn grouped() -> UnitEnd {
    if !building() {
        return UnitEnd { open: false };
    }
    if OPEN.with(|held| !held.borrow().is_empty()) {
        return UnitEnd { open: false };
    }
    open(TailEvent::Alone)
}

impl Drop for UnitEnd {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        let closed = OPEN.with(|held| held.borrow_mut().pop());
        if let Some(closed) = closed {
            finish(Built {
                event: closed.event,
                tail: closed.tail,
            });
        }
    }
}

/// A KERNEL TEST'S CAPTURE: building is on for this thread while it lives.
#[cfg(test)]
pub(crate) struct Capture(());

/// Turn building on for this thread (kernel tests only).
#[cfg(test)]
pub(crate) fn capture() -> Capture {
    BUILT.with(|built| *built.borrow_mut() = Some(Vec::new()));
    Capture(())
}

#[cfg(test)]
impl Capture {
    /// The tails built since the capture started or since the last take, in the order built.
    pub(crate) fn take(&self) -> Vec<Built> {
        BUILT
            .with(|built| built.borrow_mut().as_mut().map(std::mem::take))
            .unwrap_or_default()
    }
}

#[cfg(test)]
impl Drop for Capture {
    fn drop(&mut self) {
        BUILT.with(|built| *built.borrow_mut() = None);
        OPEN.with(|open| open.borrow_mut().clear());
    }
}
