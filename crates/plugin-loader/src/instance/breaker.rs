// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3: one breaker cell per plugin instance, the SAME `BreakerCell` upstream members use
//! (busbar-kernel-breaker), standing alone. Its state is mirrored into the slot's state word, the only thing a
//! call reads: LIVE (closed), OPEN, PROBE (the cooldown passed, one call may enter) and STOPPED (integrity
//! evidence, not the breaker: only a new lease of a verified image clears it). The cell is touched only on the cold side, under the slot table's mutex: the
//! watchdog thread (a hang, a stuck call that returned, a cooldown that passed), the FAULT path, and a returning
//! call that was itself a probe. A healthy call records nothing, so the cell trips on consecutive faults.
//!
//! Every state change is one transition: the word moves, the cell moves, and one `plugin.health` row (the
//! health sink) and one log line name the kind, the instance, the new state and its cause.

use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, PoisonError};

use busbar_kernel_breaker::cell::{
    BreakerCell, BreakerState, BreakerVerdict, FailureEffect, ProbeAdmit,
};
use busbar_kernel_breaker::cfg::BreakerCfg;
use busbar_kernel_breaker::DEFAULT_MAX_HONORED_RETRY_AFTER_SECS as WAIT_CAP;
use busbar_plugin_sdk::fail::FaultReason;
use busbar_plugin_sdk::host_side::watch;
use busbar_plugin_sdk::types::KindCode;

use super::{report_health, HealthCause, HealthState, SlotCell, SlotRecord, SlotTable};

/// Where each instance's breaker configuration comes from: `(kind, configured name)` to the cell
/// configuration the configuration resolved for it (`plugins.breakers.<instance>` over the kind's default).
/// The root installs it ([`SlotTable::set_breaker_cfgs`]); with none installed every instance takes its kind's
/// default.
pub type BreakerCfgs = Arc<dyn Fn(KindCode, &str) -> BreakerCfg + Send + Sync>;

/// Unix seconds, the breaker cell's clock. Read on the cold side only.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// One instance's breaker: the upstream cell, the configuration it was built with, and what the operator view
/// reads besides the cell's own counts.
pub(crate) struct PluginBreaker {
    pub(crate) cell: BreakerCell,
    /// The configuration the cell is judged by: built from the lease's source, re-pointed when a generation's settings
    /// come into force ([`SlotTable::set_breaker_cfgs`], S1). Read and written under the cold mutex only.
    pub(crate) cfg: arc_swap::ArcSwap<BreakerCfg>,
    /// Unix second of the last transition (0 = none since the lease began).
    since: AtomicU64,
    /// Why the instance last opened or stopped ([`HealthCause::code`]; 0 = never).
    last: AtomicU8,
    /// Times the instance left LIVE for OPEN (a trip or a hang), since the lease began.
    trips: AtomicU64,
    /// Designer 2A-sec-B M4: every open or reopen of the instance (one per `open` transition), so a hang's close on
    /// return applies only while nothing reopened the instance since that hang. Cold mutex only.
    opened: AtomicU64,
    /// Designer 2A-sec-B M1: answers the gate let through on its cold side (a FAULTED instance's calls, the
    /// recovery probe) that no judge has refused yet and no watchdog tick has seen yet (unripe). Raised without a
    /// lock by the gate's report ([`SlotTable::answered`]); lowered by a judge's refusal and moved to `ripe` by the
    /// watchdog's tick, both under the cold mutex. Not a fault count: the breaker cell keeps the only one.
    answered: AtomicU32,
    /// Designer 2A-sec M1a: the answered calls a watchdog tick has already seen, with no refusal taking them since
    /// (cold mutex only). Only these are accepted: at the next tick, or by a call's own fault. Never another call's
    /// unripe answer.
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

    /// Force the cell open: a hang is not a statistic. A cell whose recovery probe is out reopens one rung up
    /// the ladder (the probe failed); any other opens at its current rung.
    pub(crate) fn force_open(&self, now: u64) {
        if self.cell.state() == BreakerState::HalfOpen {
            self.cell
                .record_failure(now, &self.cfg.load(), None, WAIT_CAP);
        } else {
            self.cell.open(now, &self.cfg.load(), None, WAIT_CAP);
        }
    }
}

/// An open instance the watchdog tends: the watch words of its calls that were reported hung and have not
/// returned, and the opening a hang made (then the last of those calls returning closes it at once, unless the
/// instance opened again since: designer 2A-sec-B M4).
pub(crate) struct Tended {
    slot: u32,
    epoch: u32,
    stuck: Vec<(u32, u64)>,
    /// The breaker's `opened` count right after the hang that opened it; None = no hang opened it.
    closes: Option<u64>,
}

/// What the operator view reads of one instance's breaker (`/stats`, the metric families, the transition
/// rows).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakerView {
    /// The kind's manifest word.
    pub kind: &'static str,
    /// The configured instance name.
    pub instance: Arc<str>,
    /// `closed`, `open`, `probing` or `stopped` (`closing` while the lease is released).
    pub state: &'static str,
    /// Unix second of the last transition (0 = none).
    pub since: u64,
    /// Unix second the cooldown ends (0 = none armed).
    pub cooldown_until: u64,
    /// Recoveries the cell counted (a healthy call records nothing).
    pub ok: u64,
    /// Faults the cell counted.
    pub err: u64,
    /// Times the instance opened from LIVE.
    pub trips: u64,
    /// Why the instance last opened or stopped (`""` = never): a recovery keeps it.
    pub last_reason: &'static str,
}

impl BreakerView {
    /// The state as a gauge: 0 closed, 1 probing, 2 open, 3 stopped, 4 closing (the upstream lane gauge's order,
    /// one rung added for the latch and one for a released lease). [`SlotTable::breaker`] states only a
    /// [`BreakerViewState`]'s word; it states a cell it cannot name as open, and so does this.
    #[must_use]
    pub fn gauge(&self) -> u8 {
        let state = BreakerViewState::ALL
            .into_iter()
            .find(|s| s.word_gauge().0 == self.state);
        state.unwrap_or(BreakerViewState::Open).word_gauge().1
    }
}

/// An instance breaker's operator state (`Closing`: the lease is being released).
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

    /// The state's word ([`BreakerView::state`]) and its `busbar_plugin_breaker_state` value.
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

/// Whether a FAULT is integrity evidence (an answer outside its buffer, a forged or foreign token) rather than a
/// malformed answer or a panic. A stale handle is no such evidence (designer 2A-sec-B M8): production never builds
/// `StaleHandle` (a stale read is the plugin's own caught panic), so it is a transient fault like any other. An answer outside its buffer is the lease reporting more
/// bytes than the block it was lent: the shims charge it `BadInstance` (call::on_fixed, the abi's
/// proxy::sync_fixed). An answer too long or malformed inside its buffer (`BadRecords`) is Transient. Integrity evidence is not a statistic: it latches the
/// instance STOPPED. Everything else is a `Transient` failure of the one call that met it.
pub(crate) fn integrity(reason: FaultReason) -> bool {
    matches!(
        reason,
        FaultReason::BadToken
            | FaultReason::BadInstance
            | FaultReason::UnknownTag(busbar_plugin_sdk::records::tag::TOKEN)
    )
}

/// What [`SlotTable::reopen`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reopen {
    /// The open instance serves again at once (the rest of its cooldown skipped), its breaker closed and its
    /// counts kept; one `reopened` row.
    Reopened,
    /// The instance is not open (it serves already): nothing changed.
    NotOpen,
    /// The instance is stopped on integrity evidence: refused, nothing changed. Only a new lease of a verified
    /// image clears it (a restart, or a reload that opens the instance again).
    Stopped,
    /// No live instance of that kind has that configured name.
    Unknown,
}

impl SlotTable {
    /// Install where each instance's breaker configuration comes from (boot, and every apply at its publication).
    /// Instances leased after this call take it, and so does every instance already running (designer 2A-sec-A
    /// S1: the bootstrap's instances serve on into the serving generation, and an apply re-leases only what it
    /// reopens): its cell keeps its state and counts and is judged by the installed configuration from its next
    /// transition. Cold: takes the table's mutex.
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

    /// The breaker configuration in force for a new lease of `(kind, name)`: what the installed source
    /// ([`Self::set_breaker_cfgs`]) gives it, else its kind's default. Read once per lease, and by a test
    /// that asks which settings are in force.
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

    /// The breaker a new lease of `(kind, name)` is built with: from `own` when the leasing registry carries
    /// its generation's own source ([`super::Registry::set_breaker_cfgs`]), else the installed one.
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

    /// Hold the lock every transition takes, for a test that proves the call gate takes none.
    #[cfg(test)]
    pub(crate) fn hold_transitions(&self) -> std::sync::MutexGuard<'_, (Vec<u32>, u32)> {
        self.cold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Under the cold mutex: a call of the instance in `slot` (lease `epoch`, state `st`) was reported at its
    /// hard limit on watch word `word`. The instance opens (a cell out on a probe reopens a rung up); one
    /// already open stays as it is. Either way an instance's call is tended, so its return is seen. A slot the
    /// image still owns (describe, check, open: `word` is None) is never tended: no instance exists to close, and
    /// the registry's check when the entry returns is the one decision about its hang.
    pub(crate) fn hang_locked(
        &self,
        slot: u32,
        epoch: u32,
        word: Option<u32>,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
    ) {
        let now = unix_now();
        let mut moved = false;
        let mut tripped = false;
        loop {
            match cell.state(epoch) {
                Some(st @ (SlotCell::LIVE | SlotCell::FAULTED | SlotCell::PROBE)) => {
                    if !cell.shift(epoch, st, SlotCell::OPEN) {
                        continue;
                    }
                    if word.is_none() {
                        // Designer 2A-sec-B M7: the image still owns the slot, so no instance exists: the word
                        // refuses the open (the registry's check) and nothing else moves: no breaker, no trip,
                        // no plugin.health row (no row before adopt).
                        return;
                    }
                    tripped = st != SlotCell::PROBE;
                    breaker.force_open(now);
                    moved = true;
                }
                Some(SlotCell::OPEN) => {
                    // A probe that hung: it failed, one rung up. Another call stuck on an open instance changes
                    // nothing.
                    if word.is_some() && breaker.cell.state() == BreakerState::HalfOpen {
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
            // The opening this hang made (counted by the transition above): its stuck call's return closes it
            // only while nothing reopened the instance since (designer 2A-sec-B M4).
            let closes = moved.then(|| breaker.opened.load(Ordering::Relaxed));
            self.tend_locked(slot, epoch, (value != 0).then_some((word, value)), closes);
        }
    }

    /// Under the cold mutex: tend `slot` (add it, or add to it) with an optional stuck call; `closes` = a hang
    /// opened it now (the breaker's `opened` count after that opening).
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

    /// One watchdog tick over the open instances, at Unix second `now`: an instance a hang opened closes at once
    /// when the last of its stuck calls has returned. An instance no longer open (closed, stopped, released) is
    /// dropped from the list.
    pub(crate) fn tend(&self, now: u64) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let mut tended = self.tended.lock().unwrap_or_else(PoisonError::into_inner);
        tended.retain_mut(|one| self.tend_one(one, now));
    }

    /// Whether `one` stays tended.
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
            // A streak waits for its answers' verdicts.
            Some(SlotCell::FAULTED) => return true,
            Some(SlotCell::OPEN | SlotCell::PROBE) => {}
            _ => return false,
        }
        one.stuck
            .retain(|&(word, value)| watch::word(word) == value);
        // A hang's opening is closed by its stuck calls' return only while it is still the last opening: a probe
        // that failed (or hung) since reopened the instance, and that opening waits out its own cooldown (M4).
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
        // The cooldown passed: arm the organic probe (the next real call that wins the word's CAS). A store is
        // never probed by a request: the core flusher's background clock call is its probe.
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

    /// One transition, under the cold mutex: note it on the breaker, write its log line, report it to the
    /// health sink (one `plugin.health` row). `tripped`: the instance left LIVE for OPEN.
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
        }
        let cooldown_until = breaker.cell.cooldown_until();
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

    /// Under the cold mutex, after a transition or a release of an instance of `kind`: the latest end of a cooldown of
    /// its open or probing instances (at least 1 while one is, so a passed cooldown still reads as open), 0 when none
    /// is. What [`SlotTable::open_cooldown`] reads with one load.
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

    /// The breaker of the instance leasing `slot` now, as the operator view reads it.
    pub fn breaker(&self, slot: u32) -> Option<BreakerView> {
        let e = self.entry(slot)?;
        let (cell, rec, breaker) = (
            e.cell.load_full()?,
            e.record.load_full()?,
            e.breaker.load_full()?,
        );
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
        Some(BreakerView {
            kind: rec.kind.word(),
            instance: Arc::clone(&rec.name),
            state,
            since: breaker.since.load(Ordering::Relaxed),
            cooldown_until: breaker.cell.cooldown_until(),
            ok: breaker.cell.ok_count(),
            err: breaker.cell.err_count(),
            trips: breaker.trips.load(Ordering::Relaxed),
            last_reason: HealthCause::of_code(last).map_or("", HealthCause::word),
        })
    }

    /// Every leased slot's breaker, in slot order. No lock (designer 2A-sec-B K3): the slot entries are read as the
    /// call gate reads them (one load each), so an operator view never contends with the watchdog or the fault path.
    pub fn breakers(&self) -> Vec<BreakerView> {
        (0..)
            .map_while(|slot| self.entry(slot).map(|_| slot))
            .filter_map(|slot| self.breaker(slot))
            .collect()
    }
}

impl SlotTable {
    /// Under the cold mutex: the instance in `slot` (lease `epoch`) broke the interface contract in one call.
    /// Integrity evidence latches it STOPPED (one transition). Any other fault is a `Transient` failure of that
    /// call, recorded on the breaker cell: below the trip count nothing changes (the call alone is refused); the
    /// fault that trips the cell, or fails its recovery probe, opens the instance (one transition).
    pub(crate) fn fault_locked(
        &self,
        slot: u32,
        epoch: u32,
        reason: FaultReason,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
    ) {
        let now = unix_now();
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
            // Below the trip count: the instance serves with a streak, so the next call that returns clears it
            // (B1: the count is consecutive). A clean instance never pays for this.
            FailureEffect::Benched | FailureEffect::Nothing => {
                if cell.shift(epoch, SlotCell::LIVE, SlotCell::FAULTED) {
                    // Tended, so the watchdog takes the streak's accepted answers (M1).
                    self.tend_locked(slot, epoch, None, None);
                }
            }
        }
    }

    /// The operator's reopen of an OPEN instance (`kind`, configured `name`; designer 2A B3): its breaker cell closes
    /// (its lifetime counts kept, the rest of the cooldown skipped), its state word returns to LIVE, and one
    /// `reopened` transition is written. A stopped instance is refused ([`Reopen::Stopped`]): an integrity stop is
    /// never cleared in place. Anything else is left as it is. Cold: takes the table's mutex.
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
            // Designer 2A-sec-A S2: a slot the image still owns holds no instance (a reload's new lease whose open
            // hung sits OPEN until the registry's check refuses it at adopt): the verb never moves it.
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
            // A probe in flight holds the word OPEN; closing the cell releases it, and its settle finds it closed.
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
                unix_now(),
            );
            return Reopen::Reopened;
        }
        drop(cold);
        found
    }
}

/// What a recovery probe's call came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probed {
    /// A real call's probe was answered (any status the plugin may answer) and no judge refused the answer (M1:
    /// the watchdog's acceptance of an answered probe, `SlotTable::answered`): the instance closes, and it is
    /// counted as a served success.
    Served,
    /// A background probe (the store's clock call) was answered: the instance closes; no served answer.
    Answered,
    /// The probe's call FAULTed: a reported FAULT already reopened the cell; a host fault nobody reported releases
    /// the probe, so the next tick arms it again (M2).
    Faulted,
    /// A background probe ended unanswered (its deadline): the cell reopens one rung up.
    Failed,
    /// A real call's probe ended with no verdict (its caller's deadline, a cancel): the probe is released, and
    /// the watchdog's next tick arms it again.
    NoVerdict,
}

/// One background probe's call (the store's `clock`), to its outcome.
pub type ProbeFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Probed> + Send>>;

/// How a store instance is probed in the background: started by the core flusher, never by a request.
pub type StoreProber = Arc<dyn Fn() -> ProbeFuture + Send + Sync>;

impl SlotTable {
    /// The store adapter's background probe for the store instance leasing `slot` in `epoch`.
    pub fn register_store_prober(&self, slot: u32, epoch: u32, prober: StoreProber) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        self.store_probers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((slot, epoch, prober));
    }

    /// Under the cold mutex, at Unix second `now`: every open store whose cooldown has passed wins its cell's
    /// single-flight probe here (one `probing` transition each) and is handed back with its prober, for the
    /// caller to run off this lock, with the probe generation it won (settled by [`Self::settle_probe_won`]).
    /// Probers of released leases are dropped.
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

    /// The single-flight probe generation of the instance leasing `slot` now: what a call that just won its
    /// recovery probe holds as the probe it won (designer 2A-sec-B M3). Cold: read only by that call; 0 = no lease.
    pub(crate) fn probe_won(&self, slot: u32) -> u64 {
        self.entry(slot)
            .and_then(|e| e.breaker.load_full())
            .map_or(0, |breaker| breaker.cell.probe_epoch())
    }

    /// [`Self::store_probes_won`] without the generations won.
    #[cfg(test)]
    pub(crate) fn store_probes_due(&self, now: u64) -> Vec<(u32, u32, StoreProber)> {
        let won = self.store_probes_won(now).into_iter();
        won.map(|(slot, epoch, _, prober)| (slot, epoch, prober))
            .collect()
    }

    /// A recovery probe of the instance leasing `slot` in `epoch`, the one the cell holds now, came to `probed`.
    #[cfg(test)]
    pub(crate) fn settle_probe(&self, slot: u32, epoch: u32, probed: Probed) {
        let won = self.probe_won(slot);
        self.settle_probe_won(slot, epoch, won, probed);
    }

    /// The recovery probe `won` (the generation its call won, [`Self::probe_won`]) of the instance leasing `slot` in
    /// `epoch` came to `probed`. A probe the cell no longer holds (it reopened and armed a later one since) settles
    /// nothing: its outcome is stale, and a release would let a second call in beside the current probe (designer
    /// 2A-sec-B M3). Cold: takes the table's mutex.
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
        let now = unix_now();
        match probed {
            Probed::Served | Probed::Answered => {
                self.probe_answered_locked(epoch, &cell, &rec, &breaker, probed, now);
            }
            Probed::Faulted => {
                // A reported FAULT reopened the cell (no longer HalfOpen). A host fault nobody reported (the boundary
                // crate's nesting bound, an empty driver step) left the probe out: release it, so the next tick arms
                // it again (designer 2A-sec-B M2).
                if cell.state(epoch) == Some(SlotCell::OPEN)
                    && breaker.cell.state() == BreakerState::HalfOpen
                {
                    breaker.cell.release_probe_owned(won);
                }
            }
            Probed::NoVerdict => breaker.cell.release_probe_owned(won),
            Probed::Failed => {
                if breaker.cell.state() != BreakerState::HalfOpen {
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
    /// PLUGIN-FAULT-POLICY v3 N7: the remaining cooldown, at Unix second `now`, of the open instances of `kind`
    /// (the longest of them, whole seconds; 0 once a probe may enter); None when none is open or probing. A
    /// stopped instance has none: it does not recover by itself. One Acquire load, no lock (designer 2A point 7): a
    /// flood of refusals while an instance is open never contends with the watchdog or the fault path.
    pub fn open_cooldown(&self, kind: KindCode, now: u64) -> Option<u64> {
        let at = KindCode::ALL.iter().position(|code| *code == kind)?;
        let until = self.open_until[at].load(Ordering::Acquire);
        (until != 0).then(|| until.saturating_sub(now))
    }

    /// Designer 2A-sec-B K2: whether a leased instance of `kind` is STOPPED (integrity evidence: it does not recover
    /// by itself, so a refusal it causes states no wait). One Acquire load, no lock, like [`Self::open_cooldown`].
    pub fn kind_stopped(&self, kind: KindCode) -> bool {
        KindCode::ALL
            .iter()
            .position(|code| *code == kind)
            .is_some_and(|at| self.stopped[at].load(Ordering::Acquire) != 0)
    }
}

/// A reopen named a kind word no kind answers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownKind;

impl SlotTable {
    /// PLUGIN-FAULT-POLICY v3 N10: the operator's reopen verb, by the kind's manifest word and the configured
    /// instance name ([`SlotTable::reopen`]: an open instance, audited as one `reopened` row). A word no kind answers to is
    /// refused.
    pub fn reopen_named(&self, kind: &str, name: &str) -> Result<Reopen, UnknownKind> {
        let kind = KindCode::ALL
            .into_iter()
            .find(|code| code.word() == kind)
            .ok_or(UnknownKind)?;
        Ok(self.reopen(kind, name))
    }
}

impl SlotTable {
    /// PLUGIN-FAULT-POLICY v3, designer 2A B1: an accepted answer of the FAULTED instance in `slot` (lease `epoch`):
    /// the success is recorded on the breaker (its consecutive streak back to 0) and the word returns to LIVE, so
    /// the healthy gate is one load again. An open, probing or stopped instance is left as it is (a return never
    /// closes a breaker). Cold: takes the table's mutex. Production reaches this only through the watchdog's
    /// acceptance of the gate's answered calls ([`SlotTable::answered`]).
    #[cfg(test)]
    pub(crate) fn returned(&self, slot: u32, epoch: u32) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(e) = self.entry(slot) else { return };
        let (Some(cell), Some(breaker)) = (e.cell.load_full(), e.breaker.load_full()) else {
            return;
        };
        Self::streak_cleared_locked(epoch, &cell, &breaker, unix_now());
    }

    /// Under the cold mutex: a FAULTED instance's answer was accepted: its streak clears, its word returns to LIVE.
    fn streak_cleared_locked(epoch: u32, cell: &SlotCell, breaker: &PluginBreaker, now: u64) {
        if cell.state(epoch) != Some(SlotCell::FAULTED) {
            return;
        }
        breaker.cell.record_success(now);
        cell.shift(epoch, SlotCell::FAULTED, SlotCell::LIVE);
    }

    /// Under the cold mutex: a recovery probe's answer was accepted (`Served`: a real call's; `Answered`: the store's
    /// background clock call): the instance closes, its ladder resets.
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

    /// Designer 2A-sec-B M1: the call gate let a call of the instance in `slot` (lease `epoch`) through its cold
    /// side, a FAULTED instance's call (`streak`) or the recovery probe, and it returned an answer its judge (the
    /// kind's decode or walk) has not yet decided. Nothing is recorded on the breaker: the answer is counted as
    /// answered, and it becomes a success only when no judge refused it ([`SlotTable::refused`]) by the watchdog's
    /// second tick after it, or when the instance's next fault is the call's own (it came after the answer was
    /// taken). No lock: one load of the slot's breaker and cell and one add; an answer of an instance that is no
    /// longer FAULTED (a streak call) or no longer has its probe out (the probe) counts for nothing.
    pub(crate) fn answered(&self, slot: u32, epoch: u32, streak: bool) {
        let Some(e) = self.entry(slot) else { return };
        // The breaker before the cell: a slot re-leased between the two loads shows the cell of another epoch.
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
        }
    }

    /// A judge (the kind's decode or walk) refused an answer of the instance in `slot` the gate let through
    /// (`driver::set_refusal_sink`): the verdict on that answer, so it is no longer counted as answered, and the
    /// contract break is charged on the instance's one fault path (a refused probe reopens it one rung up).
    pub(crate) fn refused(&self, slot: u32, reason: FaultReason) {
        self.fault_judged(slot, false, reason, true);
    }

    /// Under the cold mutex, before a fault of the instance is charged. A judge's refusal (`refused`) is the
    /// verdict on one answered call: it leaves the count, the oldest first (a ripe answer before an unripe one).
    /// Any other fault is a call's own (no answer was let through): the RIPE answers before it (seen on a watchdog
    /// tick with no refusal since) are accepted first and the fault starts a new streak (B1). An answer the watchdog
    /// has not seen yet may still be refused by its judge: it stays counted, never accepted by another call's fault
    /// (designer 2A-sec M1a: else "X answered, Y's own fault, X refused" clears the streak every round).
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

    /// Under the cold mutex, at the watchdog's tick: the ripe answers (the last tick already saw them, no refusal
    /// took them since) are accepted; the answers seen for the first time ripen and wait one more tick for a
    /// judge. An instance an acceptance returned to LIVE (the streak cleared, the probe closed) keeps no count.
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

    /// Under the cold mutex: the ripe answers are accepted (the unripe ones stay counted). A FAULTED instance's
    /// streak clears; an instance whose recovery probe was answered closes (a served answer).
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
            Some(SlotCell::OPEN) if breaker.cell.state() == BreakerState::HalfOpen => {
                self.probe_answered_locked(epoch, cell, rec, breaker, Probed::Served, now);
            }
            _ => {}
        }
    }
}
