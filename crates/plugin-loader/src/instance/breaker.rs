// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3: one breaker cell per plugin instance, the SAME `BreakerCell` upstream members use
//! (busbar-kernel-breaker), standing alone. Its state is mirrored into the slot's state word, the only thing a
//! call reads: LIVE (closed), OPEN, PROBE (the cooldown passed, one call may enter) and STOPPED (integrity
//! evidence, not the breaker). The cell is touched only on the cold side, under the slot table's mutex: the
//! watchdog thread (a hang, a stuck call that returned, a cooldown that passed), the FAULT path, and a returning
//! call that was itself a probe. A healthy call records nothing, so the cell trips on consecutive faults.
//!
//! Every state change is one transition: the word moves, the cell moves, and one `plugin.health` row (the
//! health sink) and one log line name the kind, the instance, the new state and its cause.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, PoisonError};

use busbar_kernel_breaker::cell::{BreakerCell, BreakerState, FailureEffect};
use busbar_kernel_breaker::cfg::BreakerCfg;
use busbar_kernel_breaker::DEFAULT_MAX_HONORED_RETRY_AFTER_SECS as WAIT_CAP;
use busbar_plugin_abi::fail::FaultReason;
use busbar_plugin_abi::host_side::watch;
use busbar_plugin_abi::types::KindCode;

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
    pub(crate) cfg: BreakerCfg,
    /// Unix second of the last transition (0 = none since the lease began).
    since: AtomicU64,
    /// Why the instance last opened or stopped ([`HealthCause::code`]; 0 = never).
    last: AtomicU8,
    /// Times the instance left LIVE for OPEN (a trip or a hang), since the lease began.
    trips: AtomicU64,
}

impl PluginBreaker {
    pub(crate) fn new(cfg: BreakerCfg) -> Self {
        PluginBreaker {
            cell: BreakerCell::escalating_on_reopen(),
            cfg,
            since: AtomicU64::new(0),
            last: AtomicU8::new(0),
            trips: AtomicU64::new(0),
        }
    }

    /// Force the cell open: a hang is not a statistic. A cell whose recovery probe is out reopens one rung up
    /// the ladder (the probe failed); any other opens at its current rung.
    pub(crate) fn force_open(&self, now: u64) {
        if self.cell.state() == BreakerState::HalfOpen {
            self.cell.record_failure(now, &self.cfg, None, WAIT_CAP);
        } else {
            self.cell.open(now, &self.cfg, None, WAIT_CAP);
        }
    }
}

/// An open instance the watchdog tends: the watch words of its calls that were reported hung and have not
/// returned, and whether a hang opened it (then the last of those calls returning closes it at once).
pub(crate) struct Tended {
    slot: u32,
    epoch: u32,
    stuck: Vec<(u32, u64)>,
    closes: bool,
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
    /// The state as a gauge: 0 closed, 1 probing, 2 open, 3 stopped (the upstream lane gauge's order, one
    /// rung added for the latch).
    #[must_use]
    pub fn gauge(&self) -> u8 {
        match self.state {
            "closed" => 0,
            "probing" => 1,
            "stopped" => 3,
            _ => 2,
        }
    }
}

/// Whether a FAULT is integrity evidence (an answer outside its buffer, a forged or foreign token, a stale
/// handle) rather than a malformed answer or a panic. Integrity evidence is not a statistic: it latches the
/// instance STOPPED. Everything else is a `Transient` failure of the one call that met it.
pub(crate) fn integrity(reason: FaultReason) -> bool {
    matches!(
        reason,
        FaultReason::BadToken
            | FaultReason::StaleHandle
            | FaultReason::BadInstance
            | FaultReason::UnknownTag(busbar_plugin_abi::records::tag::TOKEN)
    )
}

/// What [`SlotTable::reopen`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reopen {
    /// The stopped instance serves again, its breaker closed and its counts kept; one `reopened` row.
    Reopened,
    /// The instance is not stopped (live, open or probing recover by themselves): nothing changed.
    NotStopped,
    /// No live instance of that kind has that configured name.
    Unknown,
}

impl SlotTable {
    /// Install where each instance's breaker configuration comes from (boot and every apply). Instances leased
    /// after this call take it; a lease already held keeps the cell it was built with.
    pub fn set_breaker_cfgs(&self, cfgs: BreakerCfgs) {
        *self
            .breaker_cfgs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(cfgs);
    }

    /// The breaker a new lease of `(kind, name)` is built with.
    pub(crate) fn new_breaker(&self, kind: KindCode, name: &str) -> PluginBreaker {
        let installed = self
            .breaker_cfgs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let cfg = match installed {
            Some(cfgs) => cfgs(kind, name),
            None => busbar_kernel_breaker::cfg::plugin_cell_cfg(crate::boot::kind_of(kind)),
        };
        PluginBreaker::new(cfg)
    }

    /// Hold the lock every transition takes, for a test that proves the call gate takes none.
    #[cfg(test)]
    pub(crate) fn hold_transitions(&self) -> std::sync::MutexGuard<'_, (Vec<u32>, u32)> {
        self.cold.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Under the cold mutex: a call of the instance in `slot` (lease `epoch`, state `st`) was reported at its
    /// hard limit on watch word `word`. The instance opens (a cell out on a probe reopens a rung up); one
    /// already open stays as it is. Either way the call is tended, so its return is seen.
    pub(crate) fn hang_locked(
        &self,
        slot: u32,
        epoch: u32,
        word: u32,
        cell: &SlotCell,
        rec: &SlotRecord,
        breaker: &PluginBreaker,
    ) {
        let now = unix_now();
        let mut moved = false;
        let mut tripped = false;
        loop {
            match cell.state(epoch) {
                Some(st @ (SlotCell::LIVE | SlotCell::PROBE)) => {
                    if !cell.shift(epoch, st, SlotCell::OPEN) {
                        continue;
                    }
                    tripped = st == SlotCell::LIVE;
                    breaker.force_open(now);
                    moved = true;
                }
                Some(SlotCell::OPEN) => {
                    // A probe that hung: it failed, one rung up. Another call stuck on an open instance changes
                    // nothing.
                    if breaker.cell.state() == BreakerState::HalfOpen {
                        breaker.force_open(now);
                        moved = true;
                    }
                }
                _ => return,
            }
            break;
        }
        let value = watch::word(word);
        self.tend_locked(slot, epoch, (value != 0).then_some((word, value)), moved);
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
    }

    /// Under the cold mutex: tend `slot` (add it, or add to it) with an optional stuck call; `closes` = a hang
    /// opened it now.
    pub(crate) fn tend_locked(
        &self,
        slot: u32,
        epoch: u32,
        stuck: Option<(u32, u64)>,
        closes: bool,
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
                    closes: false,
                });
                let last = tended.len() - 1;
                &mut tended[last]
            }
        };
        one.stuck.extend(stuck);
        one.closes |= closes;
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
        if !matches!(
            cell.state(one.epoch),
            Some(SlotCell::OPEN | SlotCell::PROBE)
        ) {
            return false;
        }
        one.stuck
            .retain(|&(word, value)| watch::word(word) == value);
        if one.closes && one.stuck.is_empty() {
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
        let cooldown_until = breaker.cell.cooldown_until();
        match state {
            HealthState::Stopped => tracing::error!(
                kind = rec.kind.word(),
                instance = &*rec.name,
                state = state.word(),
                cause = cause.word(),
                "plugin_breaker: a plugin instance is stopped on integrity evidence; it stays refused until \
                 the operator reopens it or the node restarts"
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
            SlotCell::LIVE => "closed",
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

    /// Every leased slot's breaker, in slot order.
    pub fn breakers(&self) -> Vec<BreakerView> {
        let next = self.cold.lock().unwrap_or_else(PoisonError::into_inner).1;
        (0..next).filter_map(|slot| self.breaker(slot)).collect()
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
            Some(SlotCell::LIVE | SlotCell::OPEN | SlotCell::PROBE)
        ) {
            return;
        }
        match breaker
            .cell
            .record_failure(now, &breaker.cfg, None, WAIT_CAP)
        {
            FailureEffect::Tripped | FailureEffect::Reopened => {
                let tripped = cell.shift(epoch, SlotCell::LIVE, SlotCell::OPEN);
                if !tripped {
                    cell.shift(epoch, SlotCell::PROBE, SlotCell::OPEN);
                }
                if cell.state(epoch) != Some(SlotCell::OPEN) {
                    return;
                }
                self.tend_locked(slot, epoch, None, false);
                self.moved(
                    rec,
                    breaker,
                    HealthState::Open,
                    HealthCause::Fault,
                    tripped,
                    now,
                );
            }
            FailureEffect::Benched | FailureEffect::Nothing => {}
        }
    }

    /// The operator's reopen of a STOPPED instance (`kind`, configured `name`): its breaker cell closes (its
    /// lifetime counts kept), its state word returns to LIVE, and one `reopened` transition is written. Anything
    /// but a stopped instance is left as it is. Cold: takes the table's mutex.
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
            let epoch = cell.epoch();
            if !cell.shift(epoch, SlotCell::STOPPED, SlotCell::LIVE) {
                found = Reopen::NotStopped;
                continue;
            }
            breaker.cell.close();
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
