// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-instance circuit breaker backed by `busbar_kernel_breaker::BreakerCell`.
//!
//! State is mirrored into the slot's atomic state word for lock-free hot-path checks
//! (`LIVE`, `OPEN`, `PROBE`, `STOPPED`). All cell mutations happen on the cold side under
//! the slot table's mutex; healthy calls record nothing, so the breaker trips on consecutive faults.

use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::Instant;

use busbar_kernel_breaker::cell::{
    BreakerCell, BreakerState, BreakerVerdict, FailureEffect, ProbeAdmit,
};
use busbar_kernel_breaker::cfg::BreakerCfg;
use busbar_kernel_breaker::DEFAULT_MAX_HONORED_RETRY_AFTER_SECS as WAIT_CAP;
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::host_side::watch;
use busbar_plugin_sdk::types::KindCode;

use super::{report_health, HealthCause, HealthState, SlotCell, SlotRecord, SlotTable};

/// Resolves `(kind, instance_name)` to its [`BreakerCfg`].
pub type BreakerCfgs = Arc<dyn Fn(KindCode, &str) -> BreakerCfg + Send + Sync>;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Seconds on the monotonic clock, counted from the Unix time of the process's first reading. Every breaker
/// deadline is armed and compared on it, so a wall-clock step never stretches or ends a cooldown.
pub(crate) fn steady_now() -> u64 {
    static START: OnceLock<(Instant, u64)> = OnceLock::new();
    let (at, unix) = START.get_or_init(|| (Instant::now(), unix_now()));
    unix.saturating_add(at.elapsed().as_secs())
}

/// `at` (read on [`steady_now`], which reads `steady` while the wall clock reads `unix`) as the Unix seconds an
/// operator is shown; 0 (none) stays 0.
fn shown(at: u64, steady: u64, unix: u64) -> u64 {
    if at == 0 || steady.abs_diff(unix) <= 1 {
        return at;
    }
    at.saturating_add(unix).saturating_sub(steady)
}

pub(crate) struct PluginBreaker {
    pub(crate) cell: BreakerCell,
    /// Read and written under the cold mutex only; updated in place on generation apply.
    pub(crate) cfg: arc_swap::ArcSwap<BreakerCfg>,
    since: AtomicU64,
    last: AtomicU8,
    trips: AtomicU64,
    /// Monotonic count of `Open` transitions; prevents a stale hang return from closing a later reopen.
    opened: AtomicU64,
    /// Unripe cold-path answers not yet seen by a watchdog tick (incremented lock-free, drained under cold mutex).
    answered: AtomicU32,
    /// Answers seen by one watchdog tick without a judge refusal (cold mutex only).
    ripe: AtomicU32,
}

impl PluginBreaker {
    pub(crate) fn new(cfg: BreakerCfg) -> Self {
        PluginBreaker {
            cell: BreakerCell::escalating_on_reopen(),
            cfg: arc_swap::ArcSwap::from_pointee(cfg),
            since: AtomicU64::new(0),
            last: AtomicU8::new(0),
            trips: AtomicU64::new(0),
            opened: AtomicU64::new(0),
            answered: AtomicU32::new(0),
            ripe: AtomicU32::new(0),
        }
    }

    /// Force the cell open; if a recovery probe was in flight, escalate one rung.
    pub(crate) fn force_open(&self, now: u64) {
        if self.cell.state(now) == BreakerState::HalfOpen {
            self.cell
                .record_failure(now, &self.cfg.load(), None, WAIT_CAP);
        } else {
            self.cell.open(now, &self.cfg.load(), None, WAIT_CAP);
        }
    }
}

pub(crate) struct Tended {
    slot: u32,
    epoch: u32,
    stuck: Vec<(u32, u64)>,
    /// `breaker.opened` right after the hang that opened this slot; `None` if not opened by a hang.
    closes: Option<u64>,
}

/// Operator-facing snapshot of one instance's circuit breaker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakerView {
    pub kind: &'static str,
    pub instance: Arc<str>,
    /// `closed`, `open`, `probing`, `stopped`, or `closing`.
    pub state: &'static str,
    pub since: u64,
    pub cooldown_until: u64,
    pub ok: u64,
    pub err: u64,
    pub trips: u64,
    pub last_reason: &'static str,
}

impl BreakerView {
    /// Numeric gauge value: 0 closed, 1 probing, 2 open, 3 stopped, 4 closing (defaults to open).
    #[must_use]
    pub fn gauge(&self) -> u8 {
        let state = BreakerViewState::ALL
            .into_iter()
            .find(|s| s.word_gauge().0 == self.state);
        state.unwrap_or(BreakerViewState::Open).word_gauge().1
    }
}

/// Operator-facing breaker state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerViewState {
    Closed,
    Probing,
    Open,
    Stopped,
    Closing,
}

impl BreakerViewState {
    const ALL: [Self; 5] = [
        Self::Closed,
        Self::Probing,
        Self::Open,
        Self::Stopped,
        Self::Closing,
    ];

    /// Returns `(label, gauge_value)` for this state.
    #[must_use]
    pub fn word_gauge(self) -> (&'static str, u8) {
        match self {
            Self::Closed => ("closed", 0),
            Self::Probing => ("probing", 1),
            Self::Open => ("open", 2),
            Self::Stopped => ("stopped", 3),
            Self::Closing => ("closing", 4),
        }
    }
}

/// Returns `true` for integrity faults that latch the instance `STOPPED` (out-of-bounds answer
/// or forged/foreign token). All other faults are transient.
pub(crate) fn integrity(reason: FaultReason) -> bool {
    matches!(
        reason,
        FaultReason::BadToken
            | FaultReason::BadInstance
            | FaultReason::UnknownTag(busbar_plugin_sdk::records::tag::TOKEN)
    )
}

/// Result of [`SlotTable::reopen`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reopen {
    Reopened,
    NotOpen,
    /// Integrity-stopped instances cannot be reopened in place; requires a new lease.
    Stopped,
    Unknown,
}

impl SlotTable {
    /// Install the breaker configuration resolver for future and currently leased instances.
    pub fn set_breaker_cfgs(&self, cfgs: BreakerCfgs) {
        let cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let next = cold.1;
        for slot in 0..next {
            let Some(e) = self.entry(slot) else { continue };
            let (Some(rec), Some(breaker)) = (e.record.load_full(), e.breaker.load_full()) else {
                continue;
            };
            breaker.cfg.store(Arc::new(cfgs(rec.kind, &rec.name)));
        }
        *self
            .breaker_cfgs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(cfgs);
        drop(cold);
    }

    /// Effective breaker config for `(kind, name)`, falling back to the kind default.
    pub fn breaker_cfg(&self, kind: KindCode, name: &str) -> BreakerCfg {
        let installed = self
            .breaker_cfgs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match installed {
            Some(cfgs) => cfgs(kind, name),
            None => busbar_kernel_breaker::cfg::plugin_cell_cfg(crate::boot::abi_kind_of(kind)),
        }
    }

    pub(crate) fn new_breaker(
        &self,
        kind: KindCode,
        name: &str,
        own: Option<&BreakerCfgs>,
    ) -> PluginBreaker {
        PluginBreaker::new(match own {
            Some(cfgs) => cfgs(kind, name),
            None => self.breaker_cfg(kind, name),
        })
    }

    /// Cold-mutex hang handler. When `word` is `None`, the slot is still image-owned
    /// (describe/check/open), so only the state word flips to `OPEN` with no breaker/health update.
    pub(crate) fn hang_locked(
        &self,
        slot: u32,
        epoch: u32,
        word: Option<u32>,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
    ) {
        let now = steady_now();
        let mut moved = false;
        let mut tripped = false;
        loop {
            match cell.state(epoch) {
                Some(st @ (SlotCell::LIVE | SlotCell::FAULTED | SlotCell::PROBE)) => {
                    if !cell.shift(epoch, st, SlotCell::OPEN) {
                        continue;
                    }
                    if word.is_none() {
                        // Image-owned slot: no instance exists yet, so skip breaker and health emission.
                        return;
                    }
                    tripped = st != SlotCell::PROBE;
                    breaker.force_open(now);
                    moved = true;
                }
                Some(SlotCell::OPEN) => {
                    // Escalate if an in-flight probe hung; ignore other stuck calls on an already-open slot.
                    if word.is_some() && breaker.cell.state(now) == BreakerState::HalfOpen {
                        breaker.force_open(now);
                        moved = true;
                    }
                }
                _ => return,
            }
            break;
        }
        if moved {
            self.moved(
                rec,
                breaker,
                HealthState::Open,
                HealthCause::Hung,
                tripped,
                now,
            );
        }
        if let Some(word) = word {
            let value = watch::word(word);
            // Only a hang that itself opened a serving slot may close it on return. A slot already open
            // for faults, or a hung recovery probe, recovers through its cooldown.
            let closes = tripped.then(|| breaker.opened.load(Ordering::Relaxed));
            self.tend_locked(slot, epoch, (value != 0).then_some((word, value)), closes);
        }
    }

    pub(crate) fn tend_locked(
        &self,
        slot: u32,
        epoch: u32,
        stuck: Option<(u32, u64)>,
        closes: Option<u64>,
    ) {
        let mut tended = self.tended.lock().unwrap_or_else(PoisonError::into_inner);
        let at = tended
            .iter()
            .position(|t| t.slot == slot && t.epoch == epoch);
        let one = match at {
            Some(at) => &mut tended[at],
            None => {
                tended.push(Tended {
                    slot,
                    epoch,
                    stuck: Vec::new(),
                    closes: None,
                });
                let last = tended.len() - 1;
                &mut tended[last]
            }
        };
        one.stuck.extend(stuck);
        if closes.is_some() {
            one.closes = closes;
        }
    }

    /// Watchdog tick over tended slots: ripen pending answers, close hang-opened slots once stuck
    /// calls return, and arm organic recovery probes after cooldown.
    pub(crate) fn tend(&self, now: u64) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let mut tended = self.tended.lock().unwrap_or_else(PoisonError::into_inner);
        tended.retain_mut(|one| self.tend_one(one, now));
    }

    fn tend_one(&self, one: &mut Tended, now: u64) -> bool {
        let Some(e) = self.entry(one.slot) else {
            return false;
        };
        let (Some(cell), Some(rec), Some(breaker)) = (
            e.cell.load_full(),
            e.record.load_full(),
            e.breaker.load_full(),
        ) else {
            return false;
        };
        self.ripen_locked(one.epoch, &cell, &rec, &breaker, now);
        match cell.state(one.epoch) {
            Some(SlotCell::FAULTED) => return true,
            Some(SlotCell::OPEN | SlotCell::PROBE) => {}
            _ => return false,
        }
        one.stuck
            .retain(|&(word, value)| watch::word(word) == value);
        // Cancel hang-return auto-close if a subsequent open/reopen occurred.
        if one
            .closes
            .is_some_and(|at| at != breaker.opened.load(Ordering::Relaxed))
        {
            one.closes = None;
        }
        if one.closes.is_some() && one.stuck.is_empty() {
            breaker.cell.close();
            if cell.shift(one.epoch, SlotCell::OPEN, SlotCell::LIVE)
                || cell.shift(one.epoch, SlotCell::PROBE, SlotCell::LIVE)
            {
                self.moved(
                    &rec,
                    &breaker,
                    HealthState::Closed,
                    HealthCause::Returned,
                    false,
                    now,
                );
            }
            return false;
        }
        // Stores are probed via the background flusher's clock call, never by a request.
        if rec.kind != KindCode::Store
            && cell.state(one.epoch) == Some(SlotCell::OPEN)
            && breaker.cell.verdict(now) == BreakerVerdict::ProbeWinnable
        {
            if let ProbeAdmit::ProbeWon(probe) = breaker.cell.acquire(now) {
                if cell.shift(one.epoch, SlotCell::OPEN, SlotCell::PROBE) {
                    self.moved(
                        &rec,
                        &breaker,
                        HealthState::Probing,
                        HealthCause::Cooldown,
                        false,
                        now,
                    );
                } else {
                    breaker.cell.release_probe_owned(probe);
                }
            }
        }
        true
    }

    pub(crate) fn moved(
        &self,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
        state: HealthState,
        cause: HealthCause,
        tripped: bool,
        now: u64,
    ) {
        breaker.since.store(now, Ordering::Relaxed);
        if matches!(state, HealthState::Open | HealthState::Stopped) {
            breaker.last.store(cause.code(), Ordering::Relaxed);
        }
        if tripped {
            breaker.trips.fetch_add(1, Ordering::Relaxed);
        }
        if state == HealthState::Open {
            breaker.opened.fetch_add(1, Ordering::Relaxed);
            // Answers seen before this opening say nothing about the recovery probe that follows it.
            breaker.answered.store(0, Ordering::Relaxed);
            breaker.ripe.store(0, Ordering::Relaxed);
        }
        let cooldown_until = shown(breaker.cell.cooldown_until(), now, unix_now());
        match state {
            HealthState::Stopped => tracing::error!(
                kind = rec.kind.word(),
                instance = &*rec.name,
                state = state.word(),
                cause = cause.word(),
                "plugin_breaker: a plugin instance is stopped on integrity evidence; it stays refused until \
                 a restart or a reload opens it again from a verified image"
            ),
            HealthState::Open => tracing::warn!(
                kind = rec.kind.word(),
                instance = &*rec.name,
                state = state.word(),
                cause = cause.word(),
                cooldown_until,
                "plugin_breaker: a plugin instance is open; its calls are refused until it recovers"
            ),
            _ => tracing::info!(
                kind = rec.kind.word(),
                instance = &*rec.name,
                state = state.word(),
                cause = cause.word(),
                "plugin_breaker: a plugin instance changed breaker state"
            ),
        }
        report_health(rec.kind, &rec.name, state, cause);
        self.note_open_until_locked(rec.kind);
    }

    /// Recompute per-kind open cooldown watermark (>= 1 while open/probing, 0 when closed) and
    /// stopped count under the cold mutex.
    pub(crate) fn note_open_until_locked(&self, kind: KindCode) {
        let Some(at) = KindCode::ALL.iter().position(|code| *code == kind) else {
            return;
        };
        let mut until = 0;
        let mut stopped = 0u32;
        let mut slot = 0;
        while let Some(e) = self.entry(slot) {
            slot += 1;
            let (Some(cell), Some(rec), Some(breaker)) = (
                e.cell.load_full(),
                e.record.load_full(),
                e.breaker.load_full(),
            ) else {
                continue;
            };
            let open = matches!(
                cell.state(cell.epoch()),
                Some(SlotCell::OPEN | SlotCell::PROBE)
            );
            if rec.kind == kind && open {
                until = until.max(breaker.cell.cooldown_until().max(1));
            }
            if rec.kind == kind && cell.state(cell.epoch()) == Some(SlotCell::STOPPED) {
                stopped = stopped.saturating_add(1);
            }
        }
        self.open_until[at].store(until, Ordering::Release);
        self.stopped[at].store(stopped, Ordering::Release);
    }

    /// Snapshot of the breaker for `slot`.
    pub fn breaker(&self, slot: u32) -> Option<BreakerView> {
        let e = self.entry(slot)?;
        // A lease stores its cell last and clears it first, so an unchanged cell around the other two
        // loads proves that all three belong to one lease.
        let (cell, rec, breaker) = loop {
            let cell = e.cell.load_full()?;
            let (rec, breaker) = (e.record.load_full(), e.breaker.load_full());
            if Arc::ptr_eq(&cell, &e.cell.load_full()?) {
                break (cell, rec?, breaker?);
            }
        };
        let st = cell.state(cell.epoch())?;
        let state = match st {
            SlotCell::LIVE | SlotCell::FAULTED => "closed",
            SlotCell::PROBE => "probing",
            SlotCell::STOPPED => "stopped",
            SlotCell::CLOSING => "closing",
            _ if breaker.cell.probe_in_flight() => "probing",
            _ => "open",
        };
        let last = breaker.last.load(Ordering::Relaxed);
        let (steady, unix) = (steady_now(), unix_now());
        Some(BreakerView {
            kind: rec.kind.word(),
            instance: Arc::clone(&rec.name),
            state,
            since: shown(breaker.since.load(Ordering::Relaxed), steady, unix),
            cooldown_until: shown(breaker.cell.cooldown_until(), steady, unix),
            ok: breaker.cell.ok_count(),
            err: breaker.cell.err_count(),
            trips: breaker.trips.load(Ordering::Relaxed),
            last_reason: HealthCause::of_code(last).map_or("", HealthCause::word),
        })
    }

    /// Lock-free snapshot of all leased slot breakers in slot order.
    pub fn breakers(&self) -> Vec<BreakerView> {
        (0..)
            .map_while(|slot| self.entry(slot).map(|_| slot))
            .filter_map(|slot| self.breaker(slot))
            .collect()
    }
}

impl SlotTable {
    /// Cold-mutex fault handler: latches `STOPPED` on integrity evidence, otherwise records a
    /// transient failure and opens or marks `FAULTED` as appropriate.
    pub(crate) fn fault_locked(
        &self,
        slot: u32,
        epoch: u32,
        reason: FaultReason,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
    ) {
        let now = steady_now();
        if integrity(reason) {
            if cell.stop(epoch) {
                self.moved(
                    rec,
                    breaker,
                    HealthState::Stopped,
                    HealthCause::Integrity,
                    false,
                    now,
                );
            }
            return;
        }
        if !matches!(
            cell.state(epoch),
            Some(SlotCell::LIVE | SlotCell::FAULTED | SlotCell::OPEN | SlotCell::PROBE)
        ) {
            return;
        }
        match breaker
            .cell
            .record_failure(now, &breaker.cfg.load(), None, WAIT_CAP)
        {
            FailureEffect::Tripped | FailureEffect::Reopened => {
                let tripped = cell.shift(epoch, SlotCell::LIVE, SlotCell::OPEN)
                    || cell.shift(epoch, SlotCell::FAULTED, SlotCell::OPEN);
                if !tripped {
                    cell.shift(epoch, SlotCell::PROBE, SlotCell::OPEN);
                }
                if cell.state(epoch) != Some(SlotCell::OPEN) {
                    return;
                }
                self.tend_locked(slot, epoch, None, None);
                self.moved(
                    rec,
                    breaker,
                    HealthState::Open,
                    HealthCause::Fault,
                    tripped,
                    now,
                );
            }
            // Below trip threshold: enter FAULTED so the next accepted answer clears the consecutive streak.
            FailureEffect::Benched | FailureEffect::Nothing => {
                if cell.shift(epoch, SlotCell::LIVE, SlotCell::FAULTED) {
                    self.tend_locked(slot, epoch, None, None);
                }
            }
        }
    }

    /// Operator-initiated reopen of an open instance; refuses integrity-stopped instances.
    pub fn reopen(&self, kind: KindCode, name: &str) -> Reopen {
        let cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let next = cold.1;
        let mut found = Reopen::Unknown;
        for slot in 0..next {
            let Some(e) = self.entry(slot) else { continue };
            let (Some(cell), Some(rec), Some(breaker)) = (
                e.cell.load_full(),
                e.record.load_full(),
                e.breaker.load_full(),
            ) else {
                continue;
            };
            if rec.kind != kind || &*rec.name != name {
                continue;
            }
            // Skip image-owned slots (not yet adopted as a live instance).
            if e.image.load(Ordering::Relaxed) {
                continue;
            }
            let epoch = cell.epoch();
            match cell.state(epoch) {
                Some(SlotCell::STOPPED) => {
                    found = Reopen::Stopped;
                    continue;
                }
                Some(SlotCell::OPEN | SlotCell::PROBE) => {}
                _ => {
                    found = Reopen::NotOpen;
                    continue;
                }
            }
            breaker.cell.close();
            if !(cell.shift(epoch, SlotCell::OPEN, SlotCell::LIVE)
                || cell.shift(epoch, SlotCell::PROBE, SlotCell::LIVE))
            {
                found = Reopen::NotOpen;
                continue;
            }
            self.moved(
                &rec,
                &breaker,
                HealthState::Reopened,
                HealthCause::Operator,
                false,
                steady_now(),
            );
            return Reopen::Reopened;
        }
        drop(cold);
        found
    }
}

/// Outcome of a recovery probe call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probed {
    /// Real request probe answered without judge refusal; counts as a served success.
    Served,
    /// Background store clock probe answered; closes breaker without counting as served.
    Answered,
    /// Probe faulted; releases the probe if no reported fault already reopened the cell.
    Faulted,
    /// Background probe timed out or failed; escalates the breaker one rung.
    Failed,
    /// Caller cancelled or timed out with no verdict; releases probe for retry on next tick.
    NoVerdict,
}

/// Future executing one background store probe.
pub type ProbeFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Probed> + Send>>;

/// Factory for background store recovery probes run by the core flusher.
pub type StoreProber = Arc<dyn Fn() -> ProbeFuture + Send + Sync>;

impl SlotTable {
    /// Register the background prober for a leased store slot.
    pub fn register_store_prober(&self, slot: u32, epoch: u32, prober: StoreProber) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        self.store_probers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((slot, epoch, prober));
    }

    /// Acquire single-flight probes for all open stores whose cooldown elapsed; caller runs them off-lock
    /// and settles with [`Self::settle_probe_won`].
    pub(crate) fn store_probes_won(&self, now: u64) -> Vec<(u32, u32, u64, StoreProber)> {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let mut probers = self
            .store_probers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        probers.retain(|(slot, epoch, _)| {
            self.entry(*slot)
                .and_then(|e| e.cell.load_full())
                .is_some_and(|cell| cell.state(*epoch).is_some())
        });
        let mut due = Vec::new();
        for (slot, epoch, prober) in probers.iter() {
            let Some(e) = self.entry(*slot) else { continue };
            let (Some(cell), Some(rec), Some(breaker)) = (
                e.cell.load_full(),
                e.record.load_full(),
                e.breaker.load_full(),
            ) else {
                continue;
            };
            if cell.state(*epoch) != Some(SlotCell::OPEN)
                || breaker.cell.verdict(now) != BreakerVerdict::ProbeWinnable
            {
                continue;
            }
            if let ProbeAdmit::ProbeWon(won) = breaker.cell.acquire(now) {
                self.moved(
                    &rec,
                    &breaker,
                    HealthState::Probing,
                    HealthCause::Cooldown,
                    false,
                    now,
                );
                due.push((*slot, *epoch, won, Arc::clone(prober)));
            }
        }
        due
    }

    /// Claim the armed recovery probe and return its generation. Both happen under the cold mutex, so
    /// a probe re-armed by a later tick is never taken for the claimed one.
    pub(crate) fn claim_probe(&self, slot: u32, epoch: u32) -> Option<u64> {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let e = self.entry(slot)?;
        let (cell, breaker) = (e.cell.load_full()?, e.breaker.load_full()?);
        cell.claim_probe(epoch).then(|| breaker.cell.probe_epoch())
    }

    /// Settle recovery probe generation `won`; stale generations are ignored so a late settlement
    /// never releases a newer in-flight probe.
    pub(crate) fn settle_probe_won(&self, slot: u32, epoch: u32, won: u64, probed: Probed) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(e) = self.entry(slot) else { return };
        let (Some(cell), Some(rec), Some(breaker)) = (
            e.cell.load_full(),
            e.record.load_full(),
            e.breaker.load_full(),
        ) else {
            return;
        };
        if cell.state(epoch).is_none() || breaker.cell.probe_epoch() != won {
            return;
        }
        let now = steady_now();
        match probed {
            Probed::Served | Probed::Answered => {
                self.probe_answered_locked(epoch, &cell, &rec, &breaker, probed, now);
            }
            Probed::Faulted => {
                // Unreported host fault left HalfOpen intact; release probe so the next tick retries.
                if cell.state(epoch) == Some(SlotCell::OPEN)
                    && breaker.cell.state(now) == BreakerState::HalfOpen
                {
                    breaker.cell.release_probe_owned(won);
                }
            }
            Probed::NoVerdict => breaker.cell.release_probe_owned(won),
            Probed::Failed => {
                if breaker.cell.state(now) != BreakerState::HalfOpen {
                    return;
                }
                breaker
                    .cell
                    .record_failure(now, &breaker.cfg.load(), None, WAIT_CAP);
                cell.shift(epoch, SlotCell::PROBE, SlotCell::OPEN);
                if cell.state(epoch) == Some(SlotCell::OPEN) {
                    self.moved(
                        &rec,
                        &breaker,
                        HealthState::Open,
                        HealthCause::Probe,
                        false,
                        now,
                    );
                }
            }
        }
    }
}

impl SlotTable {
    /// Longest remaining cooldown (seconds) across open/probing instances of `kind`, or `None`.
    /// `now` is a [`steady_now`] reading.
    /// Lock-free single `Acquire` load.
    pub fn open_cooldown(&self, kind: KindCode, now: u64) -> Option<u64> {
        let at = KindCode::ALL.iter().position(|code| *code == kind)?;
        let until = self.open_until[at].load(Ordering::Acquire);
        (until != 0).then(|| until.saturating_sub(now))
    }

    /// Returns `true` if any leased instance of `kind` is latched `STOPPED` (lock-free).
    pub fn kind_stopped(&self, kind: KindCode) -> bool {
        KindCode::ALL
            .iter()
            .position(|code| *code == kind)
            .is_some_and(|at| self.stopped[at].load(Ordering::Acquire) != 0)
    }
}

/// Error returned when a kind name does not match any known [`KindCode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownKind;

impl SlotTable {
    /// Reopen an open instance by kind manifest word and configured name.
    pub fn reopen_named(&self, kind: &str, name: &str) -> Result<Reopen, UnknownKind> {
        let kind = KindCode::ALL
            .into_iter()
            .find(|code| code.word() == kind)
            .ok_or(UnknownKind)?;
        Ok(self.reopen(kind, name))
    }
}

impl SlotTable {
    fn streak_cleared_locked(epoch: u32, cell: &SlotCell, breaker: &PluginBreaker, now: u64) {
        if cell.state(epoch) != Some(SlotCell::FAULTED) {
            return;
        }
        breaker.cell.record_success(now);
        cell.shift(epoch, SlotCell::FAULTED, SlotCell::LIVE);
    }

    fn probe_answered_locked(
        &self,
        epoch: u32,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
        probed: Probed,
        now: u64,
    ) {
        if !breaker.cell.record_success(now) {
            return;
        }
        if probed == Probed::Served {
            breaker.cell.count_ok();
        }
        if cell.shift(epoch, SlotCell::OPEN, SlotCell::LIVE)
            || cell.shift(epoch, SlotCell::PROBE, SlotCell::LIVE)
        {
            self.moved(
                rec,
                breaker,
                HealthState::Closed,
                HealthCause::Probe,
                false,
                now,
            );
        }
    }

    /// Lock-free record of a cold-path answer (streak or probe) awaiting judge validation.
    pub(crate) fn answered(&self, slot: u32, epoch: u32, streak: bool) {
        let Some(e) = self.entry(slot) else { return };
        // Load breaker before cell so a concurrent slot re-lease mismatches `epoch`.
        let breaker = e.breaker.load();
        let cell = e.cell.load();
        let (Some(breaker), Some(cell)) = (&*breaker, &*cell) else {
            return;
        };
        let out = if streak {
            SlotCell::FAULTED
        } else {
            SlotCell::OPEN
        };
        if cell.state(epoch) == Some(out) {
            breaker.answered.fetch_add(1, Ordering::Relaxed);
            // The slot opened between the check and the count: take the streak answer back.
            if streak && cell.state(epoch) == Some(SlotCell::OPEN) {
                let _ = breaker.answered.fetch_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |pending| pending.checked_sub(1),
                );
            }
        }
    }

    /// Record a judge refusal for an answered call and charge the fault.
    pub(crate) fn refused(&self, slot: u32, reason: FaultReason) {
        self.fault_judged(slot, false, reason, true);
    }

    /// Reconcile pending answers before charging a fault: a judge refusal consumes one pending
    /// answer (ripe first); an unrelated fault accepts only already-ripe answers so an unripe
    /// answer that will still be refused cannot clear the streak.
    pub(crate) fn before_fault_locked(
        &self,
        epoch: u32,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
        refused: bool,
        now: u64,
    ) {
        if !refused {
            if breaker.ripe.load(Ordering::Relaxed) != 0 {
                self.accept_locked(epoch, cell, rec, breaker, now);
            }
            return;
        }
        let one_less = |n: u32| n.checked_sub(1);
        if breaker
            .ripe
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_less)
            .is_err()
        {
            let _ = breaker
                .answered
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, one_less);
        }
    }

    /// Two-tick grace window: accept previously ripe answers, then ripen newly observed ones.
    fn ripen_locked(
        &self,
        epoch: u32,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
        now: u64,
    ) {
        if breaker.ripe.load(Ordering::Relaxed) != 0 {
            self.accept_locked(epoch, cell, rec, breaker, now);
        }
        let fresh = breaker.answered.swap(0, Ordering::Relaxed);
        if cell.state(epoch) != Some(SlotCell::LIVE) {
            breaker.ripe.fetch_add(fresh, Ordering::Relaxed);
        }
    }

    fn accept_locked(
        &self,
        epoch: u32,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
        now: u64,
    ) {
        breaker.ripe.store(0, Ordering::Relaxed);
        match cell.state(epoch) {
            Some(SlotCell::FAULTED) => Self::streak_cleared_locked(epoch, cell, breaker, now),
            Some(SlotCell::OPEN) if breaker.cell.state(now) == BreakerState::HalfOpen => {
                self.probe_answered_locked(epoch, cell, rec, breaker, Probed::Served, now);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "breaker_tests.rs"]
mod tests;
