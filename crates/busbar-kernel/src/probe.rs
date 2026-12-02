// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use crate::plane_driver::port_probes::{PortProbes, ProbeFar};
use crate::plane_driver::port_session::Calls;
use crate::plane_driver::route_input::HealthModeInput as HealthMode;

const UNSCHEDULED: u64 = u64::MAX;

/// The least time between two sightings of one member (IF §12.14): resight hints arriving faster are coalesced.
pub const SIGHT_MIN_GAP: Duration = Duration::from_secs(1);

/// One member's resolved probe settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeCfg {
    /// The strategy.
    pub mode: HealthMode,
    /// Between probes; at least one second.
    pub interval: Duration,
    /// Timeout for the probe exchange; at least one second.
    pub timeout: Duration,
}

impl ProbeCfg {
    #[must_use]
    pub fn resolve(
        mode: HealthMode,
        interval_secs: Option<u64>,
        timeout_secs: Option<u64>,
        default_interval_secs: u64,
        default_timeout_secs: u64,
    ) -> Self {
        Self {
            mode,
            interval: Duration::from_secs(interval_secs.unwrap_or(default_interval_secs).max(1)),
            timeout: Duration::from_secs(timeout_secs.unwrap_or(default_timeout_secs).max(1)),
        }
    }

    #[must_use]
    pub fn probes(&self) -> bool {
        self.mode != HealthMode::None
    }
}

#[must_use]
pub fn due(mode: HealthMode, breaker_suppressing: bool) -> bool {
    match mode {
        HealthMode::Active => true,
        HealthMode::Dead => breaker_suppressing,
        HealthMode::None => false,
    }
}

pub struct ProbeSchedule {
    generation: AtomicU64,

    origin: tokio::time::Instant,

    deadlines: Vec<AtomicU64>,

    /// A sighting was asked for the member (DX_RESIGHT): taken by its prober, which sights it at once.
    sight: Vec<AtomicBool>,
    /// Wakes the member's prober when a sighting is asked.
    wake: Vec<tokio::sync::Notify>,
}

impl ProbeSchedule {
    #[must_use]
    pub fn new(members: usize) -> Self {
        Self {
            generation: AtomicU64::new(0),
            origin: tokio::time::Instant::now(),
            deadlines: (0..members).map(|_| AtomicU64::new(UNSCHEDULED)).collect(),
            sight: (0..members).map(|_| AtomicBool::new(false)).collect(),
            wake: (0..members).map(|_| tokio::sync::Notify::new()).collect(),
        }
    }

    /// Ask a sighting of member `i` now (its channel said its listing changed, DX_RESIGHT): its prober wakes and
    /// sights it, at most once per [`SIGHT_MIN_GAP`]; asks made before that sighting starts are one.
    pub fn ask_sight(&self, i: usize) {
        if let (Some(asked), Some(wake)) = (self.sight.get(i), self.wake.get(i)) {
            asked.store(true, Ordering::Release);
            wake.notify_one();
        }
    }

    /// Take member `i`'s pending sighting ask.
    fn take_sight(&self, i: usize) -> bool {
        self.sight
            .get(i)
            .is_some_and(|asked| asked.swap(false, Ordering::AcqRel))
    }

    /// Resolves when a sighting of member `i` is asked (never, for no such member).
    async fn asked(&self, i: usize) {
        match self.wake.get(i) {
            Some(wake) => wake.notified().await,
            None => std::future::pending().await,
        }
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn deadline(&self, i: usize) -> Option<u64> {
        self.deadlines
            .get(i)
            .map(|d| d.load(Ordering::Relaxed))
            .filter(|d| *d != UNSCHEDULED)
    }

    fn elapsed_ms(&self) -> u64 {
        tokio::time::Instant::now()
            .saturating_duration_since(self.origin)
            .as_millis() as u64
    }

    fn begin(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn claim_first(&self, i: usize, interval: Duration) -> u64 {
        let first = self
            .elapsed_ms()
            .saturating_add(interval.as_millis() as u64);
        match self.deadlines.get(i) {
            Some(slot) => slot.fetch_min(first, Ordering::Relaxed).min(first),

            None => first,
        }
    }

    fn advance(&self, i: usize, owned: u64, interval: Duration) -> u64 {
        let next = self
            .elapsed_ms()
            .saturating_add(interval.as_millis() as u64);
        match self.deadlines.get(i) {
            Some(slot) => advance_owned_deadline(slot, owned, next),
            None => next,
        }
    }
}

fn advance_owned_deadline(slot: &AtomicU64, owned: u64, next: u64) -> u64 {
    match slot.compare_exchange(owned, next, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => next,
        Err(theirs) => theirs,
    }
}

/// One member the service may probe.
#[derive(Debug, Clone)]
pub struct ProbeMember {
    /// The member's index in the schedule's table.
    pub index: usize,
    /// The operator's name for it, for the log lines.
    pub name: String,
    /// Its resolved settings.
    pub cfg: ProbeCfg,
}

pub fn spawn_probers<K, F>(
    target: &Arc<PortProbes<K, F>>,
    schedule: &Arc<ProbeSchedule>,
    members: &[ProbeMember],
) -> u64
where
    K: Calls + ?Sized + Send + Sync + 'static,
    F: ProbeFar,
{
    let (generation, work) = prepare_probers(target, schedule, members);
    for worker in work {
        tokio::spawn(worker);
    }
    generation
}

/// A generation-owned probe loop. It prepares the schedule only when first polled;
/// dropping it cancels all of its members rather than leaving detached probe tasks.
pub async fn run_probers<K, F>(
    target: Arc<PortProbes<K, F>>,
    schedule: Arc<ProbeSchedule>,
    members: Vec<ProbeMember>,
) where
    K: Calls + ?Sized + Send + Sync + 'static,
    F: ProbeFar,
{
    let (_, work) = prepare_probers(&target, &schedule, &members);
    futures::future::join_all(work).await;
}

type ProbeWork = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

fn prepare_probers<K, F>(
    target: &Arc<PortProbes<K, F>>,
    schedule: &Arc<ProbeSchedule>,
    members: &[ProbeMember],
) -> (u64, Vec<ProbeWork>)
where
    K: Calls + ?Sized + Send + Sync + 'static,
    F: ProbeFar,
{
    let my_gen = schedule.begin();
    let mut work: Vec<ProbeWork> = Vec::new();
    // A member gets a prober when it is health-probed, or when the instance sights its members (IF §12.14: the
    // trust book's `due` and DX_RESIGHT are run here, on the same per-member schedule).
    let sights = target.sights();
    for m in members.iter().filter(|m| m.cfg.probes() || sights) {
        let deadline_ms = schedule.claim_first(m.index, m.cfg.interval);

        if my_gen == 1 {
            tracing::info!(
                lane = %m.name,
                mode = ?m.cfg.mode,
                interval_secs = m.cfg.interval.as_secs(),
                "active health probing enabled for lane"
            );
        }
        let weak: Weak<PortProbes<K, F>> = Arc::downgrade(target);
        let schedule = schedule.clone();
        let m = m.clone();
        work.push(Box::pin(async move {
            let start = schedule.origin + Duration::from_millis(deadline_ms);
            let mut ticker = tokio::time::interval_at(start, m.cfg.interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut owned = deadline_ms;
            let mut last_sight: Option<tokio::time::Instant> = None;
            loop {
                // Its tick, or a sighting asked for it (DX_RESIGHT), whichever comes first.
                let kicked = tokio::select! {
                    _ = ticker.tick() => false,
                    () = schedule.asked(m.index) => true,
                };
                if schedule.generation() != my_gen {
                    return;
                }
                let Some(target) = weak.upgrade() else {
                    tracing::debug!(lane = %m.name, "health prober exiting: generation replaced");
                    return;
                };
                if !kicked {
                    owned = schedule.advance(m.index, owned, m.cfg.interval);
                    if m.cfg.probes() && due(m.cfg.mode, target.suppressing(m.index)) {
                        target.probe(m.index, m.cfg.timeout).await;
                    }
                }
                // A sighting: asked (at once), or due by the trust book (on the tick). At most one per
                // SIGHT_MIN_GAP: asks arriving faster wait for the gap and are one.
                let asked = schedule.take_sight(m.index);
                if asked || (!kicked && target.sight_due(m.index)) {
                    if let Some(at) = last_sight {
                        tokio::time::sleep_until(at + SIGHT_MIN_GAP).await;
                    }
                    schedule.take_sight(m.index);
                    last_sight = Some(tokio::time::Instant::now());
                    target.sight(m.index, m.cfg.timeout).await;
                }
            }
        }));
    }
    (my_gen, work)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/probe_tests.rs"]
mod probe_tests;
