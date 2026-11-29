// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SEAM (M10 B2): where a finished unit's [`MoneyTail`] is built, by value, from exactly
//! what today's in-memory appliers apply.
//!
//! Every applier that moves a budget cell or a pending metering row (admission, settlement, a fee
//! refund, a released request, a metering accrual) reports what it APPLIED, after it published,
//! through [`add`]. What it reports lands in the tail of the unit end open on this thread
//! ([`unit_end`]: the plane driver's settle paths), which rides beside that unit's audit line; with
//! no unit end open it is a tail of its own ([`TailEvent::Alone`]), a TAIL-ONLY outbox item.
//!
//! THE SWITCH IS ONE-WAY: every applier reports and every finished tail goes to the node's sink
//! ([`install_sink`], installed at boot before any admission); there is no old path to fall back
//! to. A tail finished with no sink installed is refused, coded and counted ([`finish`]), never
//! silently dropped; so is a tail an add REFUSED (it is still handed on as `Err`, and the sink
//! carries no money of it). A kernel test reads the tails built on its own thread through a
//! `capture`.
//!
//! HELD SESSIONS (M10 B2b, ported onto the switch): every accepted running report of a held
//! session publishes its delta since the session's last published total (cells, metering, and a
//! [`TailEvent::Running`] tail-only item, opened by [`running`]), so a crash loses at most what was
//! reported since the last committed tick; the session's end then publishes only the SIGNED
//! remainder beside its line.

use std::cell::RefCell;

use super::tail::{MoneyTail, TailError};

/// Which unit event a tail is the money of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailEvent {
    /// A unit's end (the plane driver's settle, cancel, abandon, session end or native terminal
    /// transfer): its tail rides BESIDE the unit's own audit line.
    UnitEnd { unit: u64 },
    /// Money applied with no unit end open on this thread: an admission's charge, a fee refunded
    /// by an admission's last participant after its owner ended, an admission rolled back before
    /// its unit opened, or an accrual outside the plane driver. A TAIL-ONLY outbox item. One
    /// admission's charge and its give-backs are ONE such tail ([`grouped`]), never several.
    Alone,
    /// A HELD SESSION's accepted running report (M10 B2b): the delta of its cumulative usage
    /// since the session's last published total, published to the cells at once. The session has
    /// no audit line per report, so this is a TAIL-ONLY outbox item; the session's end tail then
    /// carries only the remainder beside its line.
    Running { unit: u64 },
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
    /// What runs once this tail is handed on ([`after_handed`]), in the order deferred.
    after: Vec<Box<dyn FnOnce()>>,
}

/// R10-LEASE (designer 1A FLEET-FIRST-LEASE (iii)): run `then` once the tail open on this thread
/// (the unit end, or the admission's [`grouped`] scope) has closed and been handed on; at once
/// when none is open. The plane driver's last fee participant defers its admission's
/// `AdmitGrant::settled` here, so the admission keeps its governed place (the drain's Settle
/// wait) until the unit's tail is handed: the final pass never starts ahead of the last tail.
/// A tail held back rather than handed ([`UnitEnd::hold`]) passes what it deferred to the tail
/// open beneath it (run when THAT one is handed), or runs it at once when there is none.
pub fn after_handed(then: impl FnOnce() + 'static) {
    defer(vec![Box::new(then)]);
}

/// `after` joins the tail open on this thread, or runs now when none is open.
fn defer(after: Vec<Box<dyn FnOnce()>>) {
    if after.is_empty() {
        return;
    }
    let now = OPEN.with(|open| match open.borrow_mut().last_mut() {
        Some(top) => {
            top.after.extend(after);
            None
        }
        None => Some(after),
    });
    run(now.unwrap_or_default());
}

/// Run what a handed tail deferred, outside every borrow of this thread's open tails.
fn run(after: Vec<Box<dyn FnOnce()>>) {
    for then in after {
        then();
    }
}

thread_local! {
    /// The unit ends open on this thread, innermost last.
    static OPEN: RefCell<Vec<Open>> = const { RefCell::new(Vec::new()) };
    /// The tails a kernel test's capture keeps on this thread; `None`: no capture.
    static BUILT: RefCell<Option<Vec<Built>>> = const { RefCell::new(None) };
    /// TEST ONLY: what a kernel test runs on this thread as each tail is finished ([`on_finish`]).
    #[cfg(test)]
    static ON_FINISH: RefCell<Option<FinishHook>> = const { RefCell::new(None) };
}

/// TEST ONLY: the hook [`on_finish`] installs.
#[cfg(test)]
type FinishHook = Box<dyn FnMut(&Built)>;

/// Where a finished tail goes: the node's tail book (root `durability::money_tails::TailBook::hand`),
/// whose money writer commits it on the next tick.
pub type TailSink = std::sync::Arc<dyn Fn(Built) + Send + Sync>;

static SINK: std::sync::OnceLock<TailSink> = std::sync::OnceLock::new();

/// Install the process's one tail sink. Installed once; a second install is refused (a tail must
/// never be split between two books).
pub fn install_sink(sink: TailSink) -> Result<(), &'static str> {
    SINK.set(sink)
        .map_err(|_| "the money tail sink is already installed")
}

/// THE MONEY GENERATION: advanced by the node's money flusher at the start of every tick, before
/// it takes the tails handed so far. A cell change reads it (one relaxed load, no clock) and a
/// change is committed once the committed generation passed its reading.
static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// Every change that read a generation below this is committed (0: none yet).
static COMMITTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The current money generation (a cell change's stamp).
#[inline]
#[must_use]
pub fn generation() -> u64 {
    GENERATION.load(std::sync::atomic::Ordering::Acquire)
}

/// The money flusher: a new tick begins; answers the generation it closes.
pub fn advance_generation() -> u64 {
    GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel)
}

/// The money flusher: every change stamped below `generation` is committed.
pub fn mark_committed(generation: u64) {
    COMMITTED.fetch_max(generation, std::sync::atomic::Ordering::AcqRel);
}

/// The watermark [`mark_committed`] last raised: a cell whose last change read a generation below
/// it holds nothing uncommitted (the release pass and every removal judge by it; RT F3).
#[must_use]
pub fn committed_before() -> u64 {
    COMMITTED.load(std::sync::atomic::Ordering::Acquire)
}

/// Hand one finished tail on. `kept`: an end that hands its tail on even when it nets to nothing
/// ([`UnitEnd::kept`]); any other empty tail is dropped here (nothing applied, nothing to carry).
fn finish(built: Built, kept: bool) {
    #[cfg(test)]
    {
        let hook = ON_FINISH.with(|hook| hook.borrow_mut().take());
        if let Some(mut hook) = hook {
            hook(&built);
            ON_FINISH.with(|held| *held.borrow_mut() = Some(hook));
        }
    }
    if let Err(error) = &built.tail {
        refused(*error);
    }
    let empty = built.tail.as_ref().is_ok_and(MoneyTail::is_empty);
    if empty && !kept {
        return;
    }
    if let Some(sink) = SINK.get() {
        sink(built);
        return;
    }
    #[cfg(not(test))]
    {
        // No sink (a process that never booted a node): the tail has nowhere to go. Coded and
        // counted, never silent (BUSBAR-8034, money/SWA-A4's code and counter).
        metrics::counter!(crate::snapshot::MONEY_RESULTS_REFUSED_TOTAL, "site" => "tail_without_sink")
            .increment(1);
        crate::diag_error!(
            crate::diagnostics::MONEY_RESULT_REFUSED,
            site = "tail_without_sink",
            "a finished unit's money tail found no sink: its money was not carried"
        );
    }
    BUILT.with(|held| {
        if let Some(held) = held.borrow_mut().as_mut() {
            held.push(built);
        }
    });
}

/// A tail an add REFUSED (past a bound, an overflow, a malformed row): its unit's money cannot
/// ride the cold path. Still handed on as `Err` (the sink counts it and carries nothing of it),
/// and coded and counted HERE, once per refused tail, never silent (BUSBAR-8034, site
/// `tail_refused`, `busbar_money_results_refused_total{site}`).
#[cold]
fn refused(error: TailError) {
    metrics::counter!(crate::snapshot::MONEY_RESULTS_REFUSED_TOTAL, "site" => "tail_refused")
        .increment(1);
    crate::diag_error!(
        crate::diagnostics::MONEY_RESULT_REFUSED,
        site = "tail_refused",
        %error,
        "a finished unit's money tail was refused: its money was not carried"
    );
}

/// AN APPLIER'S REPORT: `apply` adds what was applied to the tail of the unit end open on this
/// thread, or to a tail of its own. A refused add marks that tail refused (its unit's money can
/// then not ride the cold path).
///
/// WHICH TAIL (designer 1A-SWITCH SW-NET CHANGE 3): the report rides WHICHEVER unit end (or
/// [`grouped`] scope) is innermost on this thread, whatever unit the money is of. So an
/// admission's charge reported by the drop of its last grant reference while ANOTHER unit's end
/// is open (`AdmitGrant::end_charge_in_tail` from `AdmitGrant::drop`) sits in that other unit's
/// tail: the bill is right (each cell and window is the charge's own, carried by value, and the
/// charge latches once), only the tail that carries it is not its unit's. Nothing reads a tail's
/// unit to price or place its money; the unit names the audit line it rides beside.
pub fn add(apply: impl FnOnce(&mut MoneyTail) -> Result<(), TailError>) {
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
        finish(
            Built {
                event: TailEvent::Alone,
                tail,
            },
            false,
        );
    }
}

/// A unit end (or a held session's running report, [`running`]) open on this thread: what the
/// appliers report until it is dropped is that event's tail. Dropping it closes the tail.
#[must_use = "the unit's tail closes when this is dropped"]
pub struct UnitEnd {
    /// Still open: dropping it closes (and hands on) its tail. `false` once [`Self::hold`] took it.
    open: bool,
    /// Hand the tail on even when it nets to nothing ([`Self::kept`]).
    kept: bool,
}

impl UnitEnd {
    /// R40490 (M10 SW-A1, restored on the switch): this end hands its tail on when it closes EVEN
    /// IF what was applied in it nets to nothing (a request released and its fee refunded inside
    /// the end that also reports the admission's charge): every unit end emits its ONE tail. The
    /// node's book commits no row for an empty tail and its unit's retirement does not wait on it
    /// (root `durability::money_tails::TailBook::hand`).
    #[must_use = "the unit's tail closes when this is dropped"]
    pub fn kept(mut self) -> Self {
        self.kept = true;
        self
    }

    /// Close this end WITHOUT handing its tail on, and give the tail back by value: an ORDINARY
    /// unit billed before it finishes (a cancel) keeps it until its settlement, which carries it
    /// in that unit's ONE tail ([`add_held`]; designer ruling on M10 net at end). `None`: nothing
    /// was applied.
    pub fn hold(mut self) -> Option<Result<MoneyTail, TailError>> {
        if !self.open {
            return None;
        }
        self.open = false;
        let Open { tail, after, .. } = OPEN.with(|held| held.borrow_mut().pop())?;
        // Not handed: what it deferred waits for the tail beneath it (or runs now, none open).
        defer(after);
        match tail {
            Ok(tail) if tail.is_empty() => None,
            other => Some(other),
        }
    }
}

/// A tail an end held back ([`UnitEnd::hold`]) joins the tail open on this thread (the unit's
/// settlement), or forms one of its own when none is open. A refused one marks that tail refused.
pub fn add_held(held: Result<MoneyTail, TailError>) {
    add(|tail| match held {
        Ok(held) => tail.absorb(&held),
        Err(error) => Err(error),
    });
}

/// Open unit `unit`'s end on this thread.
pub fn unit_end(unit: u64) -> UnitEnd {
    open(TailEvent::UnitEnd { unit })
}

/// Open held session `unit`'s running report on this thread: what the appliers report until the
/// guard drops is that report's TAIL-ONLY tail ([`TailEvent::Running`]). Nothing applied, nothing
/// handed (no empty item).
pub fn running(unit: u64) -> UnitEnd {
    open(TailEvent::Running { unit })
}

fn open(event: TailEvent) -> UnitEnd {
    OPEN.with(|held| {
        held.borrow_mut().push(Open {
            event,
            tail: Ok(MoneyTail::new()),
            after: Vec::new(),
        });
    });
    UnitEnd {
        open: true,
        kept: false,
    }
}

impl Drop for UnitEnd {
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        let closed = OPEN.with(|held| held.borrow_mut().pop());
        if let Some(closed) = closed {
            let Open { event, tail, after } = closed;
            finish(Built { event, tail }, self.kept);
            run(after);
        }
    }
}

/// ONE ADMISSION, ONE TAIL (designer 1A-SWITCH SW-NET BLOCKER): an admission's charge and every
/// give-back of it (the fee refund, the released request) must leave in ONE tail, always: tails
/// handed apart may be committed apart, and a crash between them keeps a charge whose give-back
/// never committed (an over-bill). A drop that reports them opens this scope around them. With a
/// unit end (or another scope) open on this thread it opens nothing: the reports ride that tail.
/// With none open, what is reported until it is dropped is ONE [`TailEvent::Alone`] tail, handed
/// when it is dropped; a charge netted by its give-backs leaves it empty, and nothing is handed.
#[must_use = "the admission's one tail closes when this is dropped"]
pub struct Grouped {
    opened: bool,
}

/// Open one admission's tail scope on this thread ([`Grouped`]).
pub fn grouped() -> Grouped {
    let opened = OPEN.with(|held| {
        let mut held = held.borrow_mut();
        if held.is_empty() {
            held.push(Open {
                event: TailEvent::Alone,
                tail: Ok(MoneyTail::new()),
                after: Vec::new(),
            });
            true
        } else {
            false
        }
    });
    Grouped { opened }
}

impl Drop for Grouped {
    fn drop(&mut self) {
        if !self.opened {
            return;
        }
        let closed = OPEN.with(|held| held.borrow_mut().pop());
        if let Some(closed) = closed {
            let Open { event, tail, after } = closed;
            finish(Built { event, tail }, false);
            run(after);
        }
    }
}

/// A KERNEL TEST'S CAPTURE: the tails finished on this thread while it lives are kept for the test
/// to take (a kernel test boots no node, so no sink is installed).
#[cfg(test)]
pub(crate) struct Capture(());

/// TEST ONLY: run `hook` on this thread at each tail's finish, as it is handed on (before the
/// sink or the capture takes it), until the thread's next `on_finish`.
#[cfg(test)]
pub(crate) fn on_finish(hook: impl FnMut(&Built) + 'static) {
    ON_FINISH.with(|held| *held.borrow_mut() = Some(Box::new(hook)));
}

/// Start keeping this thread's finished tails (kernel tests only).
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
