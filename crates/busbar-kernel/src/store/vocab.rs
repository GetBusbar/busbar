// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

const PROBE_RETRY_FLOOR_MS: u64 = 250;

pub(crate) const SHED_RETRY_FLOOR_MS: u64 = 1000;

pub(crate) const AT_CAPACITY_RECOVERY_FLOOR_MS: u64 = 2_000;

/// Why a lane cannot accept a request right now — the ONE taxonomy every consumer speaks: selection
/// (exclude), least_bad (rank), `Retry-After` (hint), `/stats` + `/metrics` (render), queue (wait).
/// Add a future reason (e.g. `RateLimited { until }`) in ONE place and every consumer inherits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// Administratively down. Does not self-recover (until config change).
    Dead,
    /// Lifetime request budget (`max_requests`) spent. Does not self-recover.
    BudgetExhausted,
    /// Circuit breaker Open (or a Closed cell still inside a pending soft cooldown). `until` is EXACT
    /// (epoch secs) — recovery time is known, not estimated.
    BreakerOpen { until: u64 },
    /// Lost the HalfOpen single-flight probe race to a peer. Transient; the peer's probe resolves the
    /// cell within one request. Recovery is "next tick", carried as [`PROBE_RETRY_FLOOR_MS`].
    ProbeInFlight,
    /// All concurrency permits held. `drain_hint_ms` is an ESTIMATE, NOT exact —
    /// capacity has no scheduled recovery the way a breaker does. `None` when there is no basis to
    /// estimate, in which case `recovery_hint_ms` falls back to [`AT_CAPACITY_RECOVERY_FLOOR_MS`].
    AtCapacity { drain_hint_ms: Option<u64> },
    /// Inbound backpressure shed this request before lane selection (`limits.max_inbound_concurrent`).
    Shedding,
}

impl Unavailable {
    pub fn recovery_hint_ms(&self, now: u64) -> Option<u64> {
        match self {
            Unavailable::Dead | Unavailable::BudgetExhausted => None,
            Unavailable::BreakerOpen { until } => {
                Some(until.saturating_sub(now).saturating_mul(1000))
            }
            Unavailable::ProbeInFlight => Some(PROBE_RETRY_FLOOR_MS),

            Unavailable::AtCapacity { drain_hint_ms } => {
                Some(drain_hint_ms.unwrap_or(AT_CAPACITY_RECOVERY_FLOOR_MS))
            }
            Unavailable::Shedding => Some(SHED_RETRY_FLOOR_MS),
        }
    }

    pub fn variant_name(&self) -> &'static str {
        match self {
            Unavailable::Dead => "dead",
            Unavailable::BudgetExhausted => "budget_exhausted",
            Unavailable::BreakerOpen { .. } => "breaker_open",
            Unavailable::ProbeInFlight => "probe_in_flight",
            Unavailable::AtCapacity { .. } => "at_capacity",
            Unavailable::Shedding => "shedding",
        }
    }
}

/// Breaker state for a lane per ADR-0002.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open { until: u64 },
    HalfOpen,
}

pub fn now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Nanoseconds since the epoch: a wall reading that DATES a record (saturating, never panicking).
pub fn now_ns() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    )
    .unwrap_or(u64::MAX)
}

/// Nanoseconds on the node's monotonic clock since its first reading in this process. It ORDERS
/// and MEASURES (one reading at each end of an interval, subtracted); it never dates anything.
/// The host clock's own origin, so `mono_instant::instant_at` converts a reading exactly.
pub fn monotonic_ns() -> u64 {
    busbar_contract::mono_instant::monotonic_ns()
}

/// One reading of both node clocks at the same instant: the wall reading DATES a record, the
/// monotonic one ORDERS and MEASURES it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub wall_ns: u64,
    pub mono_ns: u64,
}

impl Stamp {
    #[must_use]
    pub fn now() -> Stamp {
        Stamp {
            wall_ns: now_ns(),
            mono_ns: monotonic_ns(),
        }
    }
}

/// The monotonic time since `since`, one reading of the node's monotonic clock.
#[must_use]
pub fn elapsed(since: std::time::Instant) -> std::time::Duration {
    since.elapsed()
}

pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// A 64-bit hash of the string's bytes for in-memory keys; see [`key_hash_bytes`].
pub fn key_hash_u64(s: &str) -> u64 {
    key_hash_bytes(s.as_bytes())
}

/// A 64-bit hash of `bytes` for in-memory keys only (shards, sticky routing, the gate's session
/// key): foldhash with a fixed seed, the one sanctioned hasher (LR-113, ruling 311). Stable within
/// a build; never persisted or sent.
pub fn key_hash_bytes(bytes: &[u8]) -> u64 {
    use std::hash::{BuildHasher as _, Hasher as _};
    let mut hasher = foldhash::fast::FixedState::with_seed(0).build_hasher();
    hasher.write(bytes);
    hasher.finish()
}

#[must_use]
pub enum Permit {
    Bounded(tokio::sync::OwnedSemaphorePermit),
    /// A call on a member with no `max_concurrent`: no slot is taken, but the call is counted live
    /// while the permit is held, so the lane's health states it in flight.
    Unbounded(UnboundedPermit),
}

/// One live call on an unbounded lane: counted in the lane's in-flight number from its acquire
/// until it is dropped.
#[must_use]
pub struct UnboundedPermit(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl UnboundedPermit {
    /// Count one more live call on `live`.
    pub fn enter(live: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Self {
        live.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        Self(std::sync::Arc::clone(live))
    }
}

impl Drop for UnboundedPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Trip configuration mode.
#[derive(Debug, Clone)]
pub enum TripMode {
    ErrorRate,
    Consecutive,
}

/// Trip configuration parameters (ADR-0002 defaults).
#[derive(Debug, Clone)]
pub struct TripConfig {
    pub mode: TripMode,
    pub window_s: u64,
    pub threshold: f64,
    pub min_requests: usize,
    pub consecutive_n: u32,
}

impl Default for TripConfig {
    fn default() -> Self {
        Self {
            mode: TripMode::ErrorRate,
            window_s: 30,
            threshold: 0.5,
            min_requests: 5,
            consecutive_n: 3,
        }
    }
}

/// Breaker configuration per member set.
#[derive(Debug, Clone)]
pub struct BreakerCfg {
    pub base_cooldown_secs: u64,
    pub max_cooldown_secs: u64,
    pub honor_retry_after: bool,
    pub trip: TripConfig,
    /// Whether a transient failure that did NOT breach the trip threshold still benches the cell
    /// for a cooldown. See ADR-0002 / `docs/circuit-breaker.md`: `true` on a walked member set with
    /// siblings, `false` on a degenerate single-member cell (a plane relay leg) that would
    /// otherwise refuse every caller after one blip.
    pub bench_below_trip_threshold: bool,
}

impl Default for BreakerCfg {
    fn default() -> Self {
        Self {
            base_cooldown_secs: 15,
            max_cooldown_secs: 120,
            honor_retry_after: true,
            trip: TripConfig::default(),

            bench_below_trip_threshold: true,
        }
    }
}

pub struct Admit {
    pub permit: Permit,
    pub probe_epoch: Option<u64>,
}

/// Snapshot of lane stats for /stats endpoint.
#[derive(Debug, Clone)]
pub struct LaneSnapshot {
    /// The member the lane serves: the config entry's name, as the routing table keys it.
    pub member: String,
    /// The route the lane dials: the destination entry the member is bound to.
    pub route: String,
    pub max_concurrent: usize,
    pub inflight: i64,
    pub free_slots: usize,
    /// Available concurrency permits for a BOUNDED lane (`Some(n)`); `None` for an unbounded lane
    /// (`max_concurrent` omitted — nothing is counted). Distinct from `free_slots` only in that it
    /// makes "unbounded" explicit rather than reporting an effectively-infinite number: a saturated
    /// lane must be externally distinguishable — `Some(0)` — from an idle or unbounded one.
    pub available: Option<usize>,
    /// True iff this lane is BOUNDED and has zero available permits — i.e. at its `max_concurrent`
    /// limit. Post the at-capacity-exhaustion fix, such a lane sheds/spills rather than queueing, so
    /// this flag is the external signal that a member set is oversubscribed (not merely slow). This is the
    /// CAPACITY axis, deliberately kept INDEPENDENT of `availability`/`breaker_state`: a lane can
    /// be both breaker-Open AND at-capacity, and an operator must see both facts to understand why an
    /// Open lane's breaker never recovers (its recovery probe needs a dispatch it can never win).
    pub at_capacity: bool,
    /// Lane-GLOBAL availability over the shared [`Unavailable`] taxonomy: the SAME
    /// classification `classify`/routing speaks, aggregated across the cells production routes through.
    /// `Ok(())` = the lane would admit; `Err(_)` carries the reason (and its `recovery_hint_ms`). This
    /// is the ONE source `/stats` and (per-member set) `/metrics` render from, so observability cannot drift
    /// from behaviour. Breaker-first: an Open-and-at-capacity lane classifies `BreakerOpen`, while the
    /// orthogonal `at_capacity`/`breaker_state` fields still expose each axis independently.
    pub availability: Result<(), Unavailable>,
    /// Lane-GLOBAL aggregate breaker FSM state (best-case across the routed cells, matching `usable`),
    /// surfaced as its own field so the BREAKER axis is legible independently of `availability` and
    /// `at_capacity`. An expired-Open cell still reports `Open` here even though it would win a
    /// recovery probe (so `availability` may read `at_capacity` while this reads `open`) — that pairing
    /// is exactly the Open+AtCapacity operators need to see.
    pub breaker_state: BreakerState,
    pub ok: u64,
    pub err: u64,
    pub client_fault: u64,
    pub usable: bool,
    pub dead: bool,
    pub dead_reason: String,
    pub cooldown_remaining_s: u64,
    pub streak: u32,
    pub budget: i64,
    /// Monotonic Closed→Open trip count + the most recent trip's epoch (0 = never) — the
    /// poll-safe "did a trip happen since I last looked" signal.
    pub trips: u64,
    pub last_trip_at: u64,
}

/// One lane's PORTABLE health state, keyed by its STABLE IDENTITY (member + route) instead of
/// its array position. A config APPLY does not restore it into the new store: serving breaker
/// state lives in the retained plane breaker unit, which carries itself across generations.
/// Ephemeral state is not in it: semaphores /
/// an in-flight probe records into the OLD store snapshot it was dispatched under), SWRR fairness
/// counters (positional by nature; reset is harmless), and the rolling outcome windows (strictly
/// time-windowed — they refill within seconds and carrying them would import stale samples).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LaneHealthSnapshot {
    /// The member the lane serves ([`LaneSnapshot::member`]).
    pub member: String,
    /// The route the lane dials ([`LaneSnapshot::route`]).
    pub route: String,
    /// Remaining lifetime request budget (`-1` = unlimited).
    pub budget: i64,
    /// Default-cell breaker: FSM state, cooldown deadline (unix secs), consecutive-error streak.
    pub breaker_state: u64,
    pub cooldown_until: u64,
    pub streak: u32,
    /// Lane-global hard-down latch + reason.
    pub dead: bool,
    pub dead_reason: String,
    /// Lifetime counters (feed /stats continuity).
    pub ok: u64,
    pub err: u64,
    pub client_fault: u64,
    /// Latency EWMA (raw f64 bits; 0 = no sample).
    pub latency_ewma_bits: u64,
    /// Monotonic Closed→Open trip count + last-trip epoch (0 = never) — learned reliability, so it
    /// carries across apply/restart like ok/err. `serde(default)` reads pre-1.3 persisted snapshots.
    #[serde(default)]
    pub trips: u64,
    #[serde(default)]
    pub last_trip_at: u64,
    /// Per-(member set) breaker cells for this lane.
    pub cells: Vec<MemberSetCellHealthSnapshot>,
}

/// One per-member set breaker cell's portable state (the FSM triple; windows/probe/SWRR stay ephemeral).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MemberSetCellHealthSnapshot {
    /// The member set the cell guards (`""` = the lane's default cell).
    pub set: String,
    pub breaker_state: u64,
    pub cooldown_until: u64,
    pub streak: u32,
    pub err: u64,
}

pub trait LaneRuntime: Send + Sync + 'static {
    #[cfg(test)]
    fn usable(&self, lane: usize, now: u64) -> bool {
        self.usable_in("", lane, now)
    }

    fn usable_in(&self, set: &str, lane: usize, now: u64) -> bool;

    #[cfg(any(test, feature = "test-support"))]
    fn is_ready(&self, lane: usize, now: u64) -> bool {
        self.ready_in("", lane, now)
    }

    fn is_ready_any_cell(&self, lane: usize, now: u64) -> bool;

    fn ready_in(&self, set: &str, lane: usize, now: u64) -> bool;

    fn breaker_state_snapshot_in(&self, set: &str, lane: usize) -> BreakerState;

    fn error_rate_in(&self, set: &str, lane: usize, now: u64) -> Option<f64>;

    fn available_permits(&self, lane: usize) -> usize;

    fn lane_budget_remaining(&self, lane: usize) -> Option<i64>;

    fn lane_admissible(&self, lane: usize) -> bool;

    fn lane_latency_ms(&self, lane: usize) -> Option<f64>;

    fn record_latency_in(&self, set: &str, lane: usize, latency_ms: f64);

    fn acquire_for_dispatch_in(&self, set: &str, lane: usize, now: u64) -> bool;

    fn classify(&self, set: &str, lane: usize, now: u64) -> Result<(), Unavailable>;

    fn try_admit(&self, set: &str, lane: usize, now: u64) -> Result<Admit, Unavailable>;

    fn lane_semaphore(&self, lane: usize) -> Option<std::sync::Arc<tokio::sync::Semaphore>>;

    fn try_admit_breaker(
        &self,
        set: &str,
        lane: usize,
        now: u64,
    ) -> Result<Option<u64>, Unavailable>;

    fn release_probe_in(&self, set: &str, lane: usize);

    fn probe_epoch_in(&self, set: &str, lane: usize) -> u64;

    fn release_probe_owned_in(&self, set: &str, lane: usize, owned_epoch: u64);

    #[cfg(any(test, feature = "test-support"))]
    fn breaker_state(&self, lane: usize) -> BreakerState {
        self.breaker_state_in("", lane)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn breaker_state_in(&self, set: &str, lane: usize) -> BreakerState;

    #[cfg(any(test, feature = "test-support"))]
    fn force_open_in(&self, set: &str, lane: usize, cooldown_until: u64);

    #[cfg(any(test, feature = "test-support"))]
    fn cooldown_remaining(&self, lane: usize, now: u64) -> u64 {
        self.cooldown_remaining_in("", lane, now)
    }
    fn cooldown_remaining_in(&self, set: &str, lane: usize, now: u64) -> u64;

    fn lane_needs_probe(&self, lane: usize, now: u64) -> bool;

    #[cfg(any(test, feature = "test-support"))]
    fn record_success(&self, lane: usize) {
        self.record_success_in("", lane, super::HealthState::now_secs());
    }

    fn record_success_in(&self, set: &str, lane: usize, now: u64);

    fn record_probe_success_all_cells(&self, lane: usize, now: u64);
    fn record_client_fault(&self, lane: usize);

    #[cfg(test)]
    fn record_transient(
        &self,
        lane: usize,
        what: &str,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
    ) -> bool {
        self.record_transient_in("", lane, what, cfg, retry_after)
    }
    fn record_transient_in(
        &self,
        set: &str,
        lane: usize,
        what: &str,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
    ) -> bool;

    fn record_transient_in_at(
        &self,
        set: &str,
        lane: usize,
        now: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
    ) -> bool;
    #[cfg(test)]
    fn record_rate_limit(
        &self,
        lane: usize,
        now: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
    ) -> bool {
        self.record_rate_limit_in("", lane, now, cfg, retry_after)
    }
    fn record_rate_limit_in(
        &self,
        set: &str,
        lane: usize,
        now: u64,
        cfg: &BreakerCfg,
        retry_after: Option<u64>,
    ) -> bool;

    fn record_hard_down_all_cells(&self, lane: usize, reason: &str, now: u64) -> bool;

    fn recover_lane(&self, lane: usize, now: u64);

    fn record_probe_failure_all_cells(
        &self,
        lane: usize,
        what: &str,
        resolve_cfg: &dyn Fn(&str) -> BreakerCfg,
        retry_after: Option<u64>,
        now: u64,
    );

    fn try_acquire(&self, lane: usize) -> Option<Permit>;

    #[must_use]
    fn spend_budget(&self, lane: usize) -> bool;

    fn refund_budget(&self, lane: usize);

    fn snapshot(&self, lane: usize, now: u64) -> LaneSnapshot;

    fn export_health(&self) -> Vec<LaneHealthSnapshot>;

    fn breaker_unit(&self) -> std::sync::Arc<busbar_kernel_breaker::BreakerUnit>;
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod limit_bounds {
    use super::*;

    /// AT_CAPACITY_RECOVERY_FLOOR_MS is 2000 ms: a lane at capacity with no drain estimate hints
    /// recovery in exactly 2000 ms; with an estimate it hints the estimate itself, either side of
    /// 2000 (1999 and 2001).
    #[test]
    fn at_capacity_recovery_floor_ms_fires_at_its_published_value() {
        assert_eq!(AT_CAPACITY_RECOVERY_FLOOR_MS, 2_000);
        let hint = |drain_hint_ms| Unavailable::AtCapacity { drain_hint_ms }.recovery_hint_ms(0);
        assert_eq!(hint(None), Some(2_000));
        assert_eq!(hint(Some(1_999)), Some(1_999));
        assert_eq!(hint(Some(2_001)), Some(2_001));
    }
}
