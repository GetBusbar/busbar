// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request pipeline: liveness/readiness probes, inbound concurrency cap, authentication, body cap,
//! route matching, and dispatch into [`crate::exchange`].

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::fmt::Write as _;
use std::future::Future;
use std::pin::{pin, Pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use busbar_config::Breaker;
use busbar_host::carriers::{Exchange, Msg, Request, Respond};
use busbar_host::kinds::{Facts, Plane, Transport};
use busbar_plugin_sdk::records::{tag as g, Fixed, Records, Reply, U32Rec, Writer as _};
use busbar_plugin_sdk::{plane as p, secure, transport as t};

use crate::authn::VERIFIER_UNAVAILABLE;
use crate::authn::{
    Chain, Constraint, Keys, Outcome, Principal, CHALLENGE, CHALLENGE_REJECTED, UNVERIFIED,
};
use crate::frozen_customer_text as fct;
use crate::grants::Grants;
use crate::snapshot::{Route, Snapshot, Walk};

/// Default inbound concurrency cap (`limits.max_inbound_concurrent`).
pub const INBOUND_MAX: usize = 8192;
/// 503 body when inbound concurrency cap sheds a request (paired with `retry-after: 1`).
pub const UNAVAILABLE: &str = r#"{"error":{"code":"unavailable","message":"The gateway is at capacity. Please retry shortly."}}"#;
/// 413 body when a request exceeds the body size cap.
pub const TOO_LARGE: &str =
    r#"{"error":{"code":"request_too_large","message":"request too large"}}"#;
/// 404 body when no route matches.
pub const NOT_FOUND: &str =
    r#"{"error":{"code":"not_found","message":"the requested resource was not found"}}"#;
/// 405 body when a route matches path but not method (paired with `allow`).
pub const WRONG_METHOD: &str =
    r#"{"error":{"code":"method_not_allowed","message":"method not allowed for this resource"}}"#;
/// 403 body for a disabled virtual key.
pub const DISABLED: &str =
    r#"{"error":{"code":"forbidden","message":"This API key is disabled."}}"#;
const FORBIDDEN: &str = r#"{"error":{"code":"forbidden","message":"This API key does not have access to this resource."}}"#;
const DELEGATE_PATH: &str = "/auth/delegate";
/// 502 body when an exchange fails before its response begins.
pub const BAD_GATEWAY: &str = r#"{"error":{"code":"bad_gateway","message":"the upstream failed"}}"#;

const JSON: &[u8] = b"application/json";
const TEXT: &[u8] = b"text/plain; charset=utf-8";
/// The most body bytes one `emit` of a core answer carries.
const PIECE: usize = 64 * 1024;

use crate::trust::cached_wall_ms as lane_now_ms;

/// Cache-line-isolated `AtomicUsize` (eliminates false sharing on hot counters like `Node::inflight` and the audit intake's).
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct AlignedAtomicUsize(AtomicUsize);
impl_one! { impl std::ops::Deref for AlignedAtomicUsize { type Target = AtomicUsize; fn deref(&self) -> &AtomicUsize { &self.0 } } }

#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct AlignedAtomicU64(pub(crate) AtomicU64);

const OK_SHARDS: usize = 16;

/// Hot per-request lane counters isolated onto their own cache lines away from read-mostly breaker state.
/// `inflight` stays exact atomic for hard `max_concurrent` caps; observational `ok` is sharded per worker,
/// and `ewma_latency_us` sits on its own cache line sampled every 16th request.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct HotLane {
    pub inflight: AtomicUsize,
    ok_shards: [AlignedAtomicU64; OK_SHARDS],
    pub ewma_latency_us: AlignedAtomicU64,
}

impl HotLane {
    impl_one! {
        fn shard_idx() -> usize { static NEXT: AtomicUsize = AtomicUsize::new(0); thread_local! { static IDX: usize = NEXT.fetch_add(1, Ordering::Relaxed) & (OK_SHARDS - 1); } IDX.with(|&i| i) }
        fn ewma_sample() -> bool { thread_local! { static SEQ: Cell<u32> = const { Cell::new(0) }; } SEQ.with(|c| { let n = c.get(); c.set(n.wrapping_add(1)); n & 15 == 0 }) }
        pub(crate) fn add_ok(&self) { self.ok_shards[Self::shard_idx()].0.fetch_add(1, Ordering::Relaxed); }
        pub(crate) fn total_ok(&self) -> u64 { self.ok_shards.iter().map(|s| s.0.load(Ordering::Relaxed)).sum() }
    }
}

const LANE_OUTCOME_BUCKETS: usize = 1024;
const LANE_BUCKET_UPDATING: u64 = u64::MAX;

/// One per-second slot in a lock-free outcome ring.
#[derive(Debug, Default)]
struct OutcomeBucket {
    /// `second + 1` that this slot currently holds (`0` = empty, `u64::MAX` = updating).
    stamp: AtomicU64,
    /// Packed `(errors << 32) | total` for `stamp`.
    counts: AtomicU64,
}

/// Lock-free per-second outcome ring for `BreakerTripMode::ErrorRate`.
/// Lazily allocated on first use so consecutive-only lanes pay zero memory overhead.
#[derive(Debug, Default)]
struct LaneOutcomeWindow {
    buckets: std::sync::OnceLock<Box<[OutcomeBucket]>>,
}

impl_one! {
    impl LaneOutcomeWindow { fn init_buckets(&self) -> &[OutcomeBucket] { self.buckets.get_or_init(|| { (0..LANE_OUTCOME_BUCKETS) .map(|_| OutcomeBucket::default()) .collect::<Vec<_>>() .into_boxed_slice() }) } fn push(&self, second: u64, is_error: bool) { let buckets = self.init_buckets(); let idx = usize::try_from(second & ((LANE_OUTCOME_BUCKETS - 1) as u64)).unwrap_or(0); let slot = &buckets[idx]; let tag = second.saturating_add(1).min(LANE_BUCKET_UPDATING - 1); let delta: u64 = 1 | (u64::from(is_error) << 32); let mut prev = slot.stamp.load(Ordering::Acquire); loop { if prev == tag { slot.counts.fetch_add(delta, Ordering::Relaxed); return; }
    if prev == LANE_BUCKET_UPDATING { std::hint::spin_loop(); prev = slot.stamp.load(Ordering::Acquire); continue; }
    if prev > tag { return; } match slot.stamp.compare_exchange_weak( prev, LANE_BUCKET_UPDATING, Ordering::AcqRel, Ordering::Acquire, ) { Ok(_) => { slot.counts.store(delta, Ordering::Release); slot.stamp.store(tag, Ordering::Release); return; } Err(next) => prev = next, } } } fn counts(&self, now_s: u64, window_secs: u64) -> (u64, u64) { let Some(buckets) = self.buckets.get() else { return (0, 0); }; let max_offset = window_secs.min((LANE_OUTCOME_BUCKETS - 1) as u64); let (mut total, mut errors) = (0u64, 0u64); for offset in 0..=max_offset { let Some(sec) = now_s.checked_sub(offset) else { break; }; let tag = sec.saturating_add(1).min(LANE_BUCKET_UPDATING - 1); let idx = usize::try_from(sec & ((LANE_OUTCOME_BUCKETS - 1) as u64)).unwrap_or(0); let slot = &buckets[idx]; if slot.stamp.load(Ordering::Acquire) == tag { let packed = slot.counts.load(Ordering::Acquire); if slot.stamp.load(Ordering::Acquire) == tag { total = total.saturating_add(packed & 0xffff_ffff); errors = errors.saturating_add(packed >> 32); } } } (total, errors) } fn clear(&self) { let Some(buckets) = self.buckets.get() else { return; }; for slot in buckets.iter() { slot.stamp.store(0, Ordering::Release); } } }
}

/// Runtime state of one member lane (health probe verdict, breaker cooldown, live counters): read lock-free, and a
/// healthy lane's attempts never lock. Only a breaker transition takes `transition`.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct LaneStats {
    pub unhealthy: AtomicBool,
    pub has_failures: AtomicBool,
    /// True once the breaker has tripped open (distinguishes open/half-open from a soft cooldown).
    pub tripped: AtomicBool,
    /// True when any member set referencing this lane uses `BreakerTripMode::ErrorRate`.
    pub tracks_error_rate: AtomicBool,
    pub err: AtomicU64,
    pub streak: AtomicU64,
    pub cooldown_until_ms: AtomicU64,
    /// Provider `Retry-After` floor deadline in ms (never cleared early by concurrent successes or probes).
    pub retry_after_until_ms: AtomicU64,
    /// Trips since the last success: each doubles the cooldown.
    pub benched: AtomicU64,
    pub trips: AtomicU64,
    pub last_trip_s: AtomicU64,
    /// The breaker's generation: bumped by each trip and by the recovery that ends one. A success, and a probe's
    /// verdict, move the breaker only in the generation their attempt entered at; an older failure still counts
    /// against a breaker that is not tripped.
    pub trip_gen: AtomicU64,
    /// The single half-open probe of a lane past its cooldown is in flight.
    pub probing: AtomicBool,
    transition: std::sync::Mutex<()>,
    outcomes: LaneOutcomeWindow,
    pub hot: HotLane,
}

impl_one! {
    /// One attempt admitted on a lane ([`Serving::try_enter_lane`]): its in-flight slot, the breaker generation it entered at, and
    /// whether it is the half-open probe. Dropped unsettled (a cancelled attempt included), it frees both and moves no breaker.
    #[must_use] pub(crate) struct LaneLease<'a> { lane: &'a LaneStats, pub(crate) gen: u64, pub(crate) probe: bool }
    /// Whether `next` is the lane `prev` was: the member it was named, on the same provider, dialled at the same place.
    fn same_lane(prev: &crate::snapshot::Member, next: &crate::snapshot::Member) -> bool { (&prev.name, &prev.provider) == (&next.name, &next.provider) && (&prev.scheme, &prev.host, prev.port, &prev.prefix) == (&next.scheme, &next.host, next.port, &next.prefix) }
    impl Drop for LaneLease<'_> { fn drop(&mut self) { self.lane.hot.inflight.fetch_sub(1, Ordering::AcqRel); if self.probe { self.lane.release_probe(self.gen); } } }
    /// Settles the attempt's outcome on the breaker. The half-open probe's closes or reopens it; an attempt older than
    /// the last transition closes nothing, and its failure moves only a closed breaker.
    impl LaneLease<'_> {
        #[cfg(test)]
        fn settle_with(self, ok: bool, breaker: Breaker, now: impl FnOnce() -> u64) {
            self.settle_retry(ok, breaker, now, None, 86_400);
        }
        fn settle_retry( self, ok: bool, breaker: Breaker, now: impl FnOnce() -> u64, retry_after_s: Option<u64>, max_honored_s: u64, ) { let lane = self.lane; let track_window = breaker.trip_mode == busbar_config::BreakerTripMode::ErrorRate || lane.tracks_error_rate.load(Ordering::Relaxed); if ok { lane.hot.add_ok(); if !lane.has_failures.load(Ordering::Acquire) { if track_window { lane.record_window_outcome(now() / 1000, false); } return; } } let now_ms = now(); if ok && track_window { lane.record_window_outcome(now_ms / 1000, false); } let _moving = crate::lock_of(&lane.transition); let current = self.gen == lane.trip_gen.load(Ordering::Acquire); let probe = self.probe && current; if ok { if current { if probe || lane.tripped.load(Ordering::Acquire) { lane.recover(); } else { lane.streak.store(0, Ordering::Release); lane.benched.store(0, Ordering::Release); let cd = lane.cooldown_until_ms.load(Ordering::Acquire); let cleared = if cd <= now_ms { if cd != 0 { lane.cooldown_until_ms.store(0, Ordering::Release); } true } else { false }; if cleared { lane.has_failures.store(false, Ordering::Release); } } } } else { let cd = lane.cooldown_until_ms.load(Ordering::Acquire); if probe || !lane.tripped.load(Ordering::Acquire) || cd == 0 { lane.record_with_retry_after( probe, breaker, now_ms, retry_after_s, max_honored_s, ); } else { lane.err.fetch_add(1, Ordering::Relaxed); if track_window { lane.record_window_outcome(now_ms / 1000, true); }
    if let Some(ra_ms) = retry_after_s .filter(|&s| s > 0) .map(|s| s.min(max_honored_s).saturating_mul(1000)) { lane.retry_after_until_ms .fetch_max(now_ms.saturating_add(ra_ms), Ordering::Release); } } } }
        #[cfg(test)]
        fn settle(self, ok: bool, breaker: Breaker, now: u64) {
            self.settle_with(ok, breaker, || now);
        }
    }
}

/// Live per-lane routing status snapshot for admin views.
#[derive(Clone, Copy, Debug)]
pub struct LaneStatus {
    pub usable: bool,
    pub cooldown_s: u64,
    pub available_concurrency: Option<u64>,
    pub inflight: usize,
    pub latency_us: Option<u64>,
    pub ok: u64,
    pub err: u64,
    pub dead: bool,
    pub trips: u64,
    pub last_trip_ms: Option<u64>,
}

impl LaneStats {
    fn record_window_outcome(&self, now_s: u64, is_error: bool) {
        self.outcomes.push(now_s, is_error);
    }

    fn outcomes_in_window(&self, now_s: u64, window_secs: u64) -> (u64, u64) {
        self.outcomes.counts(now_s, window_secs)
    }

    impl_one! {
        /// A success closes the breaker (the caller holds `transition`): no failure streak, no cooldown, no backoff, no probe.
        /// Clears the error-rate outcome window only when the lane was tripped or cooling.
        fn recover(&self) { if !self.has_failures.load(Ordering::Acquire) { return; } let was_tripped = self.tripped.swap(false, Ordering::AcqRel); let old_cd = self.cooldown_until_ms.swap(0, Ordering::AcqRel); let was_suppressed = was_tripped || old_cd != 0; if old_cd != 0 { self.trip_gen.fetch_add(1, Ordering::AcqRel); } self.streak.store(0, Ordering::Release); self.benched.store(0, Ordering::Release); self.probing.store(false, Ordering::Release); if was_suppressed { self.outcomes.clear(); } self.has_failures.store(false, Ordering::Release); }
        /// Effective cooldown deadline in ms: the later of the breaker cooldown and any provider `Retry-After` floor.
        pub(crate) fn cooldown_until(&self) -> u64 { self.cooldown_until_ms.load(Ordering::Acquire).max(self.retry_after_until_ms.load(Ordering::Acquire)) }
        /// Whether the breaker admits an attempt at `now`: past any provider `Retry-After` floor and either closed or past cooldown with no half-open probe in flight.
        fn admits_now(&self) -> bool { let (cd, ra) = (self.cooldown_until_ms.load(Ordering::Acquire), self.retry_after_until_ms.load(Ordering::Acquire)); if cd == 0 && ra == 0 { return true; } self.admits(lane_now_ms()) }
        fn admits(&self, now: u64) -> bool { if now < self.retry_after_until_ms.load(Ordering::Acquire) { return false; } let until = self.cooldown_until_ms.load(Ordering::Acquire); until == 0 || (now >= until && (!self.tripped.load(Ordering::Acquire) || !self.probing.load(Ordering::Acquire))) }
        fn has_room(&self, cap: Option<u64>) -> bool { cap.is_none_or(|cap| (self.hot.inflight.load(Ordering::Acquire) as u64) < cap) }
        /// Gives up the half-open probe won at `gen`, unless the breaker moved since (the token is no longer that probe's).
        fn release_probe(&self, gen: u64) { let _moving = crate::lock_of(&self.transition); if self.trip_gen.load(Ordering::Acquire) == gen { self.probing.store(false, Ordering::Release); } }
        /// Admits one attempt under `cap`: any on a closed breaker, one probe on a breaker past its cooldown, none before.
        fn enter_with(&self, cap: Option<u64>, now: impl FnOnce() -> u64) -> Option<LaneLease<'_>> {  let (mut gen, mut probe) = (self.trip_gen.load(Ordering::Acquire), false); let (cd, ra) = (self.cooldown_until_ms.load(Ordering::Acquire), self.retry_after_until_ms.load(Ordering::Acquire)); if cd != 0 || ra != 0 { let now = now(); if !self.admits(now) { return None; }
    if cd != 0 { let _moving = crate::lock_of(&self.transition); if !self.admits(now) { return None; } gen = self.trip_gen.load(Ordering::Acquire); probe = self.tripped.load(Ordering::Acquire) && self.cooldown_until_ms.load(Ordering::Acquire) != 0; if probe { self.probing.store(true, Ordering::Release); } } }  let entered = match cap { None => { self.hot.inflight.fetch_add(1, Ordering::AcqRel); true } Some(cap) => self.hot.inflight.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| ((n as u64) < cap).then(|| n + 1)).is_ok() }; if entered { return Some(LaneLease { lane: self, gen, probe }); }; if probe { self.release_probe(gen); } None }
        #[cfg(test)] fn enter(&self, cap: Option<u64>, now: u64) -> Option<LaneLease<'_>> { self.enter_with(cap, || now) }
        /// Counts one failure (the caller holds `transition`). Trips at the configured threshold (or immediately on a
        /// failed half-open `probe`), or arms a sub-threshold soft cooldown when `breaker.soft_cooldown` is enabled;
        /// any provider `Retry-After` floor is always enforced independently.
        fn record_with_retry_after( &self, probe: bool, breaker: Breaker, now: u64, retry_after_s: Option<u64>, max_honored_s: u64, ) { self.err.fetch_add(1, Ordering::Relaxed); self.has_failures.store(true, Ordering::Release); let streak = self.streak.fetch_add(1, Ordering::AcqRel) + 1; let now_s = now / 1000; if breaker.trip_mode == busbar_config::BreakerTripMode::ErrorRate || self.tracks_error_rate.load(Ordering::Relaxed) { self.record_window_outcome(now_s, true); } let ra_ms = retry_after_s .filter(|&s| s > 0) .map(|s| s.min(max_honored_s).saturating_mul(1000)); if let Some(ra_ms) = ra_ms { self.retry_after_until_ms .fetch_max(now.saturating_add(ra_ms), Ordering::Release); } let should_trip = match breaker.trip_mode { busbar_config::BreakerTripMode::Consecutive => { streak >= breaker.consecutive_n.max(1) } busbar_config::BreakerTripMode::ErrorRate => { let (total, errors) = self.outcomes_in_window(now_s, breaker.window_secs.max(1)); total >= breaker.min_requests.max(1) && (errors as f64 / total as f64) >= breaker.threshold } }; let base = breaker.base_cooldown_secs.max(1); let max = breaker.max_cooldown_secs.max(1); if probe || should_trip { if !probe && self.tripped.load(Ordering::Acquire) && now < self.cooldown_until_ms.load(Ordering::Acquire) { return; } let doubled = base.saturating_mul(1 << self.benched.fetch_add(1, Ordering::Relaxed).min(20)); let base_ms = doubled.min(max).saturating_mul(1000); self.cooldown_until_ms.store( now.saturating_add(ra_ms.map_or(base_ms, |ra| base_ms.max(ra))), Ordering::Release, ); self.tripped.store(true, Ordering::Release); self.trips.fetch_add(1, Ordering::Relaxed); self.last_trip_s.store(now_s, Ordering::Relaxed); self.trip_gen.fetch_add(1, Ordering::AcqRel); self.probing.store(false, Ordering::Release); } else if breaker.soft_cooldown && now >= self.cooldown_until_ms.load(Ordering::Acquire) { let shift = streak.saturating_sub(1).min(20); let scaled = base.saturating_mul(1u64 << shift); let soft_ms = scaled.min(max).saturating_mul(1000); self.cooldown_until_ms.store( now.saturating_add(ra_ms.map_or(soft_ms, |ra| soft_ms.max(ra))), Ordering::Release, ); } }
    }
}

/// Precomputed routing plan for one member set (zero runtime sorting or allocation).
#[derive(Debug)]
enum SetPlan {
    Fixed,
    Equal,
    Weighted { total: u64, by_weight: Box<[usize]> },
}

pub(crate) type MemberArc = (Arc<str>, Arc<str>);
type InternedSnapshot = (Box<[MemberArc]>, Box<[Arc<str>]>);

/// What one plane's routes are served with: its snapshot, the plane instance and the transport upstreams dial on,
/// and the walk's live state (each member's spent lifetime budget, each member set's next turn).
pub struct Serving {
    pub snapshot: Snapshot,
    pub plane: Arc<Plane>,
    pub transport: Arc<Transport>,
    /// Each member's lifetime budget, shared with the next generation under an unchanged cap; under another, only what is
    /// spent for good is carried.
    spent: Vec<Arc<Budget>>,
    turns: Vec<SetTurn>,
    set_plans: Vec<SetPlan>,
    member_arcs: Box<[MemberArc]>,
    set_arcs: Box<[Arc<str>]>,
    /// Each member's lane, shared with the next generation while the member dials the same place: a reload that leaves it
    /// alone keeps its breaker, its `Retry-After` floor, its probe's verdict and its attempts in flight.
    pub(crate) lanes: Vec<Arc<LaneStats>>,
    /// Whether a hook would act on a walk of each set (its fallbacks included), then of each member.
    hooked: (Vec<bool>, Vec<bool>),
    /// The instance's records (its LOOKUP, STORE and DELETE intents).
    pub(crate) records: crate::records::Records,
    /// The instance's trust book: what its counterparties were seen at and what the operator approved.
    pub trust: Arc<crate::trust::TrustBook>,
    /// Each member's minting binding (by member index), for a member whose provider mints its credential.
    pub(crate) minters: Vec<Option<Arc<busbar_host::mint::Minter>>>,
    /// Per-route `routes.<id>.auth_instances` chain overrides (by route id).
    pub(crate) route_chains: Vec<(u32, Arc<Chain>)>,
    /// Whether each member (by index) already emitted its plaintext-credential admission audit row.
    plaintext_audited: Vec<AtomicBool>,
    /// Last millisecond timestamp an `egress.insecure_transport_refused` row was emitted per member (60 s window).
    plaintext_refused_ms: Vec<AtomicU64>,
    /// Attached `KindCode::Hook` runtime (word hooks, route/send/output gates & taps).
    pub(crate) hooks: Option<Arc<crate::hooks::HookRuntime>>,
    /// Precomputed per-serving hook work flags (avoids rebuilding hook lists per request).
    pub(crate) has_send_hooks: bool,
    pub(crate) has_output_hooks: bool,
    pub(crate) has_project_hooks: bool,
    /// Precomputed immutable route/member flat-eligibility flags (recomputed on construction/builder updates).
    pub(crate) has_any_caller: bool,
    member_flat_flags: Box<[u8]>,
    set_has_capacities: Box<[bool]>,
    /// Held push targets and outbound webhook delivery hub (`PUSH_TARGET` / `PUSH` / `P_PUSH`).
    pub(crate) push: Option<Arc<crate::push::PushHub>>,
    /// Shared long-lived upstream channels (`CHANNEL` / `CH_READY` / `DEMUX` / `EX_MSG`).
    pub(crate) channels: Arc<crate::channel::ChannelHub>,
    /// Instance-local detached session signal registry (`DETACH` / `SIGNAL` / `DX_BROADCAST`).
    pub(crate) signals: Arc<crate::channel::SignalHub>,
    /// Optional datagram transport instance (`FB_DATAGRAM`) for `ROLE_DATAGRAM` media sessions.
    #[cfg(feature = "dtls")]
    pub(crate) datagram: Option<Arc<Transport>>,
    /// Global (1,024) and per-door (64) datagram association concurrency caps.
    #[cfg(feature = "dtls")]
    pub(crate) datagram_caps: Arc<crate::rendezvous::DatagramCaps>,
    /// Opened client transport instances keyed by their declared `D_PROTOCOL` word.
    pub(crate) protocol_transports: Vec<(String, Arc<Transport>)>,
    /// Instance-local durable work custody (`WORK_OPEN`, `WORK_FIND`, `WORK_SETTLE`, `RUN_USAGE`).
    pub(crate) works: Arc<WorkBook>,
    /// Plugin image name and instance name (used for caller-connection grant bindings).
    pub(crate) plugin_name: String,
    pub(crate) instance_name: String,
    /// Node-level caller-connection custody, when any mounted member uses a `STYLE_CALLER` binding.
    pub(crate) connections: Option<Arc<crate::connections::Connections>>,
}

/// One durable paid run opened via `WORK_OPEN`.
#[derive(Clone, Debug)]
pub(crate) struct WorkEntry {
    pub(crate) subject: Option<String>,
    pub(crate) key: Option<String>,
    pub(crate) group: Option<String>,
    pub(crate) target: String,
    pub(crate) settled: bool,
    pub(crate) usage_claimed: bool,
    pub(crate) expires_at_s: u64,
}

impl WorkEntry {
    /// Settled and billed: nothing is left to do for it.
    fn finished(&self) -> bool {
        self.settled && self.usage_claimed
    }
}

/// Instance-local durable run custody (`WORK_OPEN`, `WORK_FIND`, `WORK_SETTLE`, `RUN_USAGE`).
#[derive(Default)]
pub(crate) struct WorkBook {
    runs: std::sync::Mutex<std::collections::HashMap<String, WorkEntry>>,
    /// Each subject's unfinished runs, never understated, and the second they were last counted; locked after `runs`.
    held: std::sync::Mutex<Shares>,
    /// The references whose usage was claimed, and those of runs that expired unclaimed, kept past the runs themselves so
    /// none is billed again; locked after `held`.
    billed: std::sync::Mutex<Billed>,
}

type Shares = std::collections::HashMap<String, (usize, u64)>;

/// The run references nothing more is billed for, by the first half of their SHA-256, the oldest forgotten first.
#[derive(Default)]
struct Billed {
    known: std::collections::HashSet<[u8; 16]>,
    order: std::collections::VecDeque<[u8; 16]>,
}

impl Billed {
    const MAX: usize = 4 * WorkBook::MAX_RUNS;

    impl_one! {
        /// Marks `reference`; false when it was marked already.
        fn mark(&mut self, reference: &str) -> bool { let digest = busbar_crypto::sha256(reference.as_bytes()); let Some(id) = digest.first_chunk::<16>().copied() else { return false; }; if !self.known.insert(id) { return false; } self.order.push_back(id); if self.order.len() > Self::MAX { if let Some(oldest) = self.order.pop_front() { self.known.remove(&oldest); } } true }
    }
}

/// Result of claiming single-billed `RunUsage` ownership from [`WorkBook`].
#[derive(Debug)]
pub(crate) enum RunClaim {
    Claimed(WorkEntry),
    AlreadyClaimed,
    Missing,
    Expired,
    SubjectMismatch,
}

impl WorkBook {
    const MAX_RUNS: usize = 65_536;
    /// The live runs one subject may hold, so none can fill the book for the rest.
    const MAX_PER_SUBJECT: usize = 4_096;
    const SETTLED_GRACE_S: u64 = 300;

    impl_one! {
        /// Whether `subject` holds its whole share. A run that finishes leaves the tally at once; only those that expired are
        /// missed, so a tally at the cap recounts the live runs, at most once a second.
        fn share_spent(runs: &std::collections::HashMap<String, WorkEntry>, held: &mut Shares, subject: &str, now_s: u64) -> bool { let Some((n, counted_s)) = held.get_mut(subject).filter(|(n, _)| *n >= Self::MAX_PER_SUBJECT) else { return false; }; if *counted_s != now_s { *counted_s = now_s; *n = runs.values().filter(|e| e.expires_at_s > now_s && !e.finished() && e.subject.as_deref() == Some(subject)).count(); } *n >= Self::MAX_PER_SUBJECT }
        /// Drops expired, then finished, runs from a full book; retallies when that made room. A run that expired unclaimed is
        /// billed to no one, should its usage be stated later.
        fn reclaim(&self, runs: &mut std::collections::HashMap<String, WorkEntry>, held: &mut Shares, now_s: u64) { let mut billed = crate::lock_of(&self.billed); runs.retain(|reference, e| { let live = e.expires_at_s > now_s; if !live { billed.mark(reference); } live }); if runs.len() >= Self::MAX_RUNS { runs.retain(|_, e| !e.finished()); }; if runs.len() < Self::MAX_RUNS { held.clear(); for s in runs.values().filter(|e| !e.finished()).filter_map(|e| e.subject.as_ref()) { held.entry(s.clone()).or_default().0 += 1; } } }
        /// A run just finished: it leaves its subject's tally.
        fn release_share(&self, subject: Option<&str>) { let mut held = crate::lock_of(&self.held); if let Some((n, _)) = subject.and_then(|s| held.get_mut(s)) { *n = n.saturating_sub(1); } }
    }

    /// Opens a run of `life_s` seconds, as its plane stated.
    pub(crate) fn open_for(
        &self,
        subject: Option<&str>,
        key: Option<&str>,
        group: Option<&str>,
        target: &str,
        life_s: u32,
    ) -> Option<String> {
        let subject = subject.filter(|s| !s.is_empty())?;
        let now_s = crate::authn::now_s();
        let reference = busbar_plugin_sdk::codec::hex_lower(&busbar_crypto::random::<16>().ok()?);
        let mut runs = self.runs.lock().ok()?;
        let mut held = self.held.lock().ok()?;
        if runs.len() >= Self::MAX_RUNS {
            self.reclaim(&mut runs, &mut held, now_s);
        }
        if runs.len() >= Self::MAX_RUNS || Self::share_spent(&runs, &mut held, subject, now_s) {
            return None;
        }
        held.entry(subject.to_owned()).or_default().0 += 1;
        runs.insert(
            reference.clone(),
            WorkEntry {
                subject: Some(subject.to_owned()),
                key: key.map(str::to_owned),
                group: group.map(str::to_owned),
                target: target.to_owned(),
                settled: false,
                usage_claimed: false,
                expires_at_s: now_s.saturating_add(life_s.into()),
            },
        );
        Some(reference)
    }

    pub(crate) fn find(&self, reference: &str, subject: Option<&str>) -> Option<(u32, String)> {
        let subject = subject.filter(|s| !s.is_empty())?;
        let now_s = crate::authn::now_s();
        let runs = self.runs.lock().ok()?;
        let entry = runs.get(reference)?;
        if entry.expires_at_s <= now_s || entry.subject.as_deref() != Some(subject) {
            return None;
        }
        let state = if entry.settled {
            p::WORK_SETTLED
        } else {
            p::WORK_LIVE
        };
        Some((state, entry.target.clone()))
    }

    pub(crate) fn settle(&self, reference: &str, subject: Option<&str>) -> bool {
        let Some(subject) = subject.filter(|s| !s.is_empty()) else {
            return false;
        };
        let now_s = crate::authn::now_s();
        let grace = now_s.saturating_add(Self::SETTLED_GRACE_S);
        let Ok(mut runs) = self.runs.lock() else {
            return false;
        };
        let Some(entry) = runs.get_mut(reference) else {
            return false;
        };
        if entry.expires_at_s <= now_s || entry.subject.as_deref() != Some(subject) {
            return false;
        }
        let was = entry.finished();
        entry.settled = true;
        if entry.usage_claimed {
            entry.expires_at_s = entry.expires_at_s.min(grace);
        }
        if entry.finished() && !was {
            self.release_share(Some(subject));
        }
        true
    }

    impl_one! {
        /// Claims `reference`'s final usage, once however often it is stated and however long after the run is gone.
        /// `Missing` is claimed too: a run this book never held is billed at most once.
        pub(crate) fn claim_run_usage(&self, reference: &str, subject: Option<&str>) -> RunClaim { let now_s = crate::authn::now_s(); let grace = now_s.saturating_add(Self::SETTLED_GRACE_S); let mut runs = crate::lock_of(&self.runs); let Some(entry) = runs.get_mut(reference) else { return if crate::lock_of(&self.billed).mark(reference) { RunClaim::Missing } else { RunClaim::AlreadyClaimed }; }; if subject.filter(|s| !s.is_empty()).is_none() || entry.subject.as_deref() != subject { return RunClaim::SubjectMismatch; }; if entry.usage_claimed { return RunClaim::AlreadyClaimed; }; if entry.expires_at_s <= now_s { return RunClaim::Expired; } entry.usage_claimed = true; if entry.settled { entry.expires_at_s = entry.expires_at_s.min(grace); self.release_share(subject); } crate::lock_of(&self.billed).mark(reference); RunClaim::Claimed(entry.clone()) }
    }
}

/// Validates that a `bbt1.` resource ticket is bound to `serving`'s plane and target resource before consumption.
fn ticket_permits(ticket: &crate::authn::Ticket, serving: &Serving, path: &str) -> bool {
    let instance = crate::audit::instance_of(&serving.snapshot.term);
    if !ticket.plane.is_empty() && ticket.plane != instance && ticket.plane != serving.snapshot.term
    {
        return false;
    }
    let Some((kind, val)) = ticket.resource.split_once(':') else {
        return false;
    };
    match kind {
        "path" => !val.is_empty() && (path == val || path.starts_with(&format!("{val}/"))),
        // The plane's term or a walk kind it declares names something granted; any other kind binds nothing.
        _ => {
            let (term, kinds) = (&serving.snapshot.term, &serving.snapshot.kinds);
            (kind == term || kinds.iter().any(|(_, k)| k == kind))
                && ticket.grants.permits(term, val)
        }
    }
}

fn allow_plaintext_refusal_audit(slot: &AtomicU64, now_ms: u64) -> bool {
    let now = now_ms.max(1);
    slot.fetch_update(Ordering::AcqRel, Ordering::Acquire, |last| {
        (last == 0 || now.saturating_sub(last) >= 60_000).then_some(now)
    })
    .is_ok()
}

/// One member's `max_requests` slots: those taken, and in the high bits those of them an attempt in flight still holds.
/// They are one word, so a reload reads both as of the same moment.
#[derive(Debug, Default)]
struct Budget(AtomicU64);

/// One held slot in a [`Budget`]'s word.
const HELD: u64 = 1 << 40;

impl Budget {
    /// The slots taken, held ones included.
    fn taken(&self) -> u64 {
        self.0.load(Ordering::Acquire) % HELD
    }

    /// The slots spent for good: an attempt in flight settles its own where it reserved it.
    fn settled(&self) -> u64 {
        let word = self.0.load(Ordering::Acquire);
        (word % HELD).saturating_sub(word / HELD)
    }
}

impl_one! {
    fn reserve_slot(budget: &Budget, max: u64) -> Option<BudgetGuard<'_>> { let max = max.min(HELD - 1); budget.0.fetch_update(Ordering::AcqRel, Ordering::Acquire, |word| { (word % HELD < max).then(|| word + 1 + HELD) }).ok()?; Some(BudgetGuard { slot: Some(budget) }) }
}

/// RAII reservation of one `max_requests` slot on a member; refunds on drop unless kept.
pub(crate) struct BudgetGuard<'a> {
    slot: Option<&'a Budget>,
}

impl BudgetGuard<'_> {
    impl_one! { pub(crate) fn keep(mut self) { if let Some(budget) = self.slot.take() { budget.0.fetch_sub(HELD, Ordering::AcqRel); } } }
}

impl Drop for BudgetGuard<'_> {
    fn drop(&mut self) {
        if let Some(budget) = self.slot.take() {
            budget.0.fetch_sub(1 + HELD, Ordering::AcqRel);
        }
    }
}

/// Zero-allocation iterator over a walk's ordered member indices (falls back to `Many` only for hook-ranked orders).
pub(crate) enum Ordered<'a> {
    One(Option<usize>),
    Rotated {
        members: &'a [usize],
        start: usize,
        offset: usize,
    },
    Weighted {
        members: &'a [usize],
        by_weight: &'a [usize],
        lead: Option<usize>,
        skip: usize,
        pos: usize,
    },
    Many(std::vec::IntoIter<usize>),
}

impl Iterator for Ordered<'_> {
    type Item = usize;

    impl_one! {
        fn next(&mut self) -> Option<usize> { match self { Self::One(slot) => slot.take(), Self::Rotated { members, start, offset } => { if *offset >= members.len() { return None; } let at = (*start + *offset) % members.len(); *offset += 1; members.get(at).copied() } Self::Weighted { members, by_weight, lead, skip, pos } => { if let Some(l) = lead.take() { return members.get(l).copied(); } while let Some(&idx) = by_weight.get(*pos) { *pos += 1; if idx != *skip { return members.get(idx).copied(); } } None } Self::Many(iter) => iter.next() } }
    }
}

impl_one! {
    /// One set's round robin: the next turn to draw, and a drawn turn no walk spent (plus one; 0: none).
    #[derive(Debug, Default)] struct SetTurn { next: AtomicUsize, spare: AtomicUsize }
    /// A drawn turn of set `at`: spent by the walk it leads, else handed back on drop, so a request that walks nothing moves no rotation.
    #[derive(Debug)] pub(crate) struct LeadTurn<'a> { slot: Option<&'a SetTurn>, at: usize, turn: usize }
    impl LeadTurn<'_> { fn spend(mut self) -> usize { self.slot = None; self.turn } }
    impl Drop for LeadTurn<'_> { fn drop(&mut self) { if let Some(slot) = self.slot { slot.spare.store(self.turn.wrapping_add(1), Ordering::Relaxed); } } }
    fn compile_set_plan(set: &crate::snapshot::Set) -> SetPlan { let count = set.members.len(); if count <= 1 || !set.explicit_weights { return SetPlan::Fixed; } let first_w = set.weights.first().copied().unwrap_or(1); if !set.weights.iter().any(|&w| w != first_w) { return SetPlan::Equal; } let total = set.weights.iter().copied().sum::<u64>().max(1); let mut by_weight: Vec<usize> = (0..count).collect(); by_weight.sort_by(|&a, &b| { let wa = set.weights.get(a).copied().unwrap_or(1); let wb = set.weights.get(b).copied().unwrap_or(1); wb.cmp(&wa).then_with(|| a.cmp(&b)) }); SetPlan::Weighted { total, by_weight: by_weight.into_boxed_slice() } }
    /// Which of `members` (position and weight, last first) leads `turn` of a cycle of `total` turns: each leads exactly its weight in turns a cycle, spread evenly over it.
    fn smooth_lead(turn: usize, total: u64, mut members: impl Iterator<Item = (usize, u64)>) -> Option<usize> { let mut left = u128::from(total.max(1)); let mut at_turn = u128::from(u64::try_from(turn).unwrap_or(0)) % left; members.find(|&(_, weight)| { let w = u128::from(weight); if w >= left || at_turn * w % left + w >= left { return true; } at_turn -= at_turn * w / left; left -= w; false }).map(|(at, _)| at) }
}

impl Serving {
    pub fn new(snapshot: Snapshot, plane: Arc<Plane>, transport: Arc<Transport>) -> Self {
        let spent = snapshot.members.iter().map(|_| Arc::default()).collect();
        let turns = snapshot.sets.iter().map(|_| SetTurn::default()).collect();
        let set_plans = snapshot.sets.iter().map(compile_set_plan).collect();
        let (member_arcs, set_arcs) = Self::intern_snapshot(&snapshot);
        let lanes: Vec<Arc<LaneStats>> = snapshot.members.iter().map(|_| Arc::default()).collect();
        for set in &snapshot.sets {
            if set.breaker.trip_mode == busbar_config::BreakerTripMode::ErrorRate {
                for &at in &set.members {
                    if let Some(lane) = lanes.get(at) {
                        lane.tracks_error_rate.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
        let plaintext_audited = snapshot
            .members
            .iter()
            .map(|_| AtomicBool::new(false))
            .collect();
        let plaintext_refused_ms = snapshot.members.iter().map(|_| AtomicU64::new(0)).collect();
        let label = crate::audit::instance_of(&snapshot.term);
        let trust = Arc::new(crate::trust::TrustBook::labelled(label, &snapshot.parties));
        trust.set_verify_policies(&snapshot.verify_policies);
        let has_any_caller = snapshot.sets.iter().any(|s| s.caller.is_some())
            || snapshot.members.iter().any(|m| m.caller.is_some());
        let set_has_capacities: Box<[bool]> = snapshot
            .sets
            .iter()
            .map(|s| s.capacities.iter().any(|c| !c.is_empty()))
            .collect();
        let mut serving = Self {
            snapshot,
            plane,
            transport,
            spent,
            turns,
            set_plans,
            member_arcs,
            set_arcs,
            lanes,
            hooked: (Vec::new(), Vec::new()),
            records: crate::records::Records::default(),
            trust,
            minters: Vec::new(),
            route_chains: Vec::new(),
            plaintext_audited,
            plaintext_refused_ms,
            hooks: None,
            has_send_hooks: false,
            has_output_hooks: false,
            has_project_hooks: false,
            has_any_caller,
            member_flat_flags: Box::new([]),
            set_has_capacities,
            push: None,
            channels: Arc::new(crate::channel::ChannelHub::default()),
            signals: Arc::new(crate::channel::SignalHub::default()),
            #[cfg(feature = "dtls")]
            datagram: None,
            #[cfg(feature = "dtls")]
            datagram_caps: Arc::new(crate::rendezvous::DatagramCaps::default()),
            protocol_transports: Vec::new(),
            works: Arc::new(WorkBook::default()),
            plugin_name: String::new(),
            instance_name: String::new(),
            connections: None,
        };
        serving.refresh_flat_flags();
        serving
    }

    impl_one! {
        /// Sets the plugin image name and instance name for this serving.
        #[must_use]
        pub fn named(mut self, plugin: &str, instance: &str) -> Self { plugin.clone_into(&mut self.plugin_name); instance.clone_into(&mut self.instance_name); self }
        /// Replaces the node-level caller-connection custody on this serving.
        pub fn set_connections(&mut self, connections: Option<Arc<crate::connections::Connections>>) { self.connections = connections; }
        /// The serving's plugin image name.
        pub fn plugin_name(&self) -> &str { &self.plugin_name }
        /// The serving's instance name.
        pub fn instance_name(&self) -> &str { &self.instance_name }
        /// Each member's minting binding, aligned with `snapshot.members`.
        pub fn minters(&self) -> &[Option<Arc<busbar_host::mint::Minter>>] { &self.minters }
        /// Attaches a [`crate::push::PushHub`] to this serving, delivering under its plane's operator CAs.
        pub fn with_push(mut self, push: Arc<crate::push::PushHub>) -> Self { self.push = Some(push.trusting(Arc::clone(&self.plane.trusts))); self }
        /// Attaches the datagram transport (`FB_DATAGRAM`) for media rendezvous sessions.
        #[cfg(feature = "dtls")]
        pub fn with_datagram(mut self, datagram: Option<Arc<Transport>>) -> Self { self.datagram = datagram; self }
        /// Attaches the datagram transport (`FB_DATAGRAM`) for media rendezvous sessions (no-op without `dtls`).
        #[cfg(not(feature = "dtls"))]
        pub fn with_datagram(self, _datagram: Option<Arc<Transport>>) -> Self { self }
        /// Attaches the data-driven `D_PROTOCOL -> Transport` table derived from admitted transport plugins.
        #[must_use]
        pub fn with_protocol_transports(mut self, transports: Vec<(String, Arc<Transport>)>) -> Self { self.protocol_transports = transports; self.refresh_flat_flags(); self }
        fn refresh_flat_flags(&mut self) { self.member_flat_flags = self.snapshot.members.iter().enumerate().map(|(at, m)| { let no_minter = self.minters.get(at).and_then(Option::as_ref).is_none(); let non_msg = !self.dial_transport(None, &m.scheme).0.messages(); let base = m.mints.is_none() && m.command.is_none() && m.bearer_lease.is_none() && m.connection.is_none() && no_minter && non_msg; let is_plain = matches!(m.scheme.as_str(), "http" | "ws") || m.tls.is_none(); let in_clear = m.credential.is_some(); let plain_ok = !is_plain || m.plaintext_refusal(in_clear).is_none(); let flat_ok = base && m.params.is_empty() && plain_ok; u8::from(flat_ok) | (u8::from(is_plain && in_clear) << 1) | (u8::from(base) << 2) }).collect(); }
        pub(crate) fn member_flat_ok(&self, at: usize) -> bool { let f = self.member_flat_flags.get(at).copied().unwrap_or(0); (f & 1 != 0) && (f & 2 == 0 || self.is_plaintext_audited(at)) }
        pub(crate) fn member_inline_ok(&self, at: usize) -> bool { self.member_flat_flags.get(at).copied().unwrap_or(0) & 4 != 0 }
        pub(crate) fn set_has_caps(&self, walk: Walk<'_>) -> bool { self.set_index(walk).and_then(|i| self.set_has_capacities.get(i)).copied().unwrap_or(false) }
        fn declared_transport(&self, word: &str) -> Option<(&Transport, Option<&str>)> { self.protocol_transports.iter().find(|(p, _)| p.eq_ignore_ascii_case(word)).map(|(_, tr)| (tr.as_ref(), tr.alpn())) }
        /// Whether `member` at index `at` already emitted its plaintext-credential admission audit row.
        pub(crate) fn is_plaintext_audited(&self, at: usize) -> bool { self.plaintext_audited.get(at).is_some_and(|flag| flag.load(Ordering::Acquire)) }
        /// Marks `member` as having emitted its plaintext-credential admission audit row for this serving;
        /// returns `true` if it was already marked.
        pub(crate) fn mark_plaintext_audited(&self, member: &crate::snapshot::Member) -> bool { self.member_index(member).and_then(|i| self.plaintext_audited.get(i)).is_some_and(|flag| flag.load(Ordering::Acquire) || flag.swap(true, Ordering::AcqRel)) }
        fn member_index(&self, member: &crate::snapshot::Member) -> Option<usize> { self.snapshot.members.iter().position(|m| std::ptr::eq(m, member)) }
        /// This serving keeping its plane instance's records in `records`.
        #[must_use]
        pub fn recording(mut self, records: crate::records::Records) -> Self { self.records = records; self }
        /// This serving minting its members' credentials through `minters` (by member index).
        #[must_use]
        pub fn minting(mut self, minters: Vec<Option<Arc<busbar_host::mint::Minter>>>) -> Self { self.minters = minters; self.refresh_flat_flags(); self }
        /// This serving authenticating routes with `routes.<id>.auth_instances` through `chains`.
        #[must_use]
        pub fn route_chaining(mut self, chains: Vec<(u32, Arc<Chain>)>) -> Self { self.route_chains = chains; self }
        /// Whether member `at` is within its lifetime budget (`max_requests`).
        pub(crate) fn within_budget(&self, at: usize) -> bool { let max = self.snapshot.members.get(at).and_then(|m| m.max_requests); max.is_none_or(|max| { self.spent.get(at).is_some_and(|budget| budget.taken() < max) }) }
        /// Atomically reserves one `max_requests` slot on member `at` before dispatch.
        /// Returns `None` when the member's cap is exhausted; otherwise returns a guard that releases
        /// the slot on drop (failure, non-2xx, or cancellation) unless [`BudgetGuard::keep`] is called.
        pub(crate) fn reserve_budget(&self, at: usize) -> Option<BudgetGuard<'_>> { let Some(max) = self.snapshot.members.get(at).and_then(|m| m.max_requests) else { return Some(BudgetGuard { slot: None }); }; reserve_slot(self.spent.get(at)?, max) }
        fn lane_cap(&self, at: usize) -> Option<u64> { self.snapshot.members.get(at).and_then(|m| m.max_concurrent) }
        /// Whether member `at` may be walked: within its lifetime budget and `max_concurrent`, not down by its active probe, not benched.
        pub(crate) fn lane_usable(&self, at: usize) -> bool { self.within_budget(at) && self.lane_open(at) && self.lanes.get(at).is_none_or(|lane| lane.has_room(self.lane_cap(at)) && !lane.unhealthy.load(Ordering::Acquire)) }
        /// Whether member `at`'s circuit breaker is closed, or past its cooldown with its one half-open probe free to take.
        pub(crate) fn lane_open(&self, at: usize) -> bool { self.lanes.get(at).is_none_or(|lane| lane.admits_now()) }
        /// Whether member `at` counts toward the node's readiness: [`Self::lane_usable`], but a lane full or being probed is still up.
        pub(crate) fn lane_ready(&self, at: usize) -> bool { self.within_budget(at) && self.lanes.get(at).is_none_or(|lane| { let until = lane.cooldown_until(); (until == 0 || lane_now_ms() >= until) && !lane.unhealthy.load(Ordering::Acquire) }) }
        /// Remaining breaker or provider `Retry-After` cooldown seconds on member `at` (0 when open).
        pub(crate) fn lane_cooldown_s(&self, at: usize) -> u64 { self.lanes.get(at).map_or(0, |l| l.cooldown_until().saturating_sub(lane_now_ms()).div_ceil(1000)) }
        /// Soonest active cooldown seconds across `walk` and any visited sets (none when no lane is cooling down).
        pub(crate) fn soonest_cooldown_s(&self, walk: Walk<'_>, visited: &[&str]) -> Option<u64> { let mut best = match walk { Walk::Member(at) => { let s = self.lane_cooldown_s(at); (s > 0).then_some(s) } Walk::Set(_) => None }; for &name in visited { if let Some(set) = self.snapshot.sets.iter().find(|s| s.name == name) { for &at in &set.members { let s = self.lane_cooldown_s(at); if s > 0 { best = Some(best.map_or(s, |b| b.min(s))); } } } } best }
        /// Live lane routing status for admin routing views.
        pub fn lane_status(&self, at: usize, set_cap: Option<u64>, node_avail: Option<u64>) -> LaneStatus { let mcap = self.snapshot.members.get(at).and_then(|m| m.max_concurrent); let eff_cap = match (mcap, set_cap) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) }; let avail_of = |inf: u64| match (eff_cap.map(|c| c.saturating_sub(inf)), node_avail) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b) }; let Some(l) = self.lanes.get(at) else { return LaneStatus { usable: self.within_budget(at), cooldown_s: 0, available_concurrency: avail_of(0), inflight: 0, latency_us: None, ok: 0, err: 0, dead: !self.within_budget(at), trips: 0, last_trip_ms: None }; }; let u = l.cooldown_until(); let cd = u.saturating_sub(lane_now_ms()).div_ceil(1000); let ewma = l.hot.ewma_latency_us.0.load(Ordering::Relaxed); let ts = l.last_trip_s.load(Ordering::Relaxed); let inf = l.hot.inflight.load(Ordering::Relaxed); LaneStatus { usable: self.lane_usable(at), cooldown_s: cd, available_concurrency: avail_of(inf as u64), inflight: inf, latency_us: (ewma > 0).then_some(ewma), ok: l.hot.total_ok(), err: l.err.load(Ordering::Relaxed), dead: l.unhealthy.load(Ordering::Acquire) || !self.within_budget(at), trips: l.trips.load(Ordering::Relaxed), last_trip_ms: (ts > 0).then_some(ts.saturating_mul(1000)) } }
        /// Records one upstream attempt's duration in microseconds into the lane's EWMA latency (sampled 1-in-16 once seeded).
        pub(crate) fn record_lane_latency(&self, at: usize, us: u64) { if let Some(l) = self.lanes.get(at) { let p = l.hot.ewma_latency_us.0.load(Ordering::Relaxed); if p != 0 && !HotLane::ewma_sample() { return; } let s = us.max(1); l.hot.ewma_latency_us.0.store(if p == 0 { s } else { p.saturating_mul(3).saturating_add(s) / 4 }, Ordering::Relaxed); } }
        /// Enters one attempt on member `at`, atomically under its `max_concurrent` and its breaker; `None`: walk past it.
        /// The lease goes to [`Self::leave_lane_with`] or [`Self::leave_lane_neutral`]; dropping it is the latter.
        pub(crate) fn try_enter_lane(&self, at: usize) -> Option<LaneLease<'_>> { self.lanes.get(at)?.enter_with(self.lane_cap(at), lane_now_ms) }
        pub(crate) fn member_arc(&self, at: usize) -> Option<&MemberArc> { self.member_arcs.get(at) }
        pub(crate) fn intern_set_name(&self, name: &str) -> Arc<str> { self.set_arcs.iter().find(|s| s.as_ref() == name).cloned().unwrap_or_else(|| Arc::from(name)) }
        pub(crate) fn intern_walk_name(&self, name: &str) -> std::borrow::Cow<'_, str> { self.snapshot.sets.iter().find(|s| s.name == name).map(|s| s.name.as_str()).or_else(|| self.snapshot.members.iter().find(|m| m.name == name).map(|m| m.name.as_str())).map_or_else(|| std::borrow::Cow::Owned(name.to_owned()), std::borrow::Cow::Borrowed) }
        fn intern_snapshot(snapshot: &Snapshot) -> InternedSnapshot { (snapshot.members.iter().map(|m| (Arc::from(m.name.as_str()), Arc::from(m.provider.as_str()))).collect(), snapshot.sets.iter().map(|s| Arc::from(s.name.as_str())).collect()) }
    }

    /// Attaches a [`crate::hooks::HookRuntime`] to this serving.
    pub fn with_hooks(mut self, hooks: Arc<crate::hooks::HookRuntime>) -> Self {
        let names: Vec<&str> = self
            .snapshot
            .section_hooks
            .iter()
            .chain(self.snapshot.sets.iter().flat_map(|s| &s.hooks))
            .chain(self.snapshot.members.iter().flat_map(|m| &m.hooks))
            .map(String::as_str)
            .collect();
        self.has_send_hooks = hooks.has_send_work(&names);
        self.has_output_hooks = hooks.has_output_work(&names);
        self.has_project_hooks = hooks.has_project_work(&names);
        self.hooked = self.hooked_walks(&hooks);
        self.hooks = Some(hooks);
        self
    }

    impl_one! {
        /// Whether `hooks` holds a hook that acts on a walk, by set and by member: a routing word, a route, send or output gate,
        /// a rewrite. A set's walk may go on to its fallbacks, so theirs count too.
        fn hooked_walks(&self, hooks: &crate::hooks::HookRuntime) -> (Vec<bool>, Vec<bool>) { let snapshot = &self.snapshot; let acts = |strategy: Option<&str>, own: &[String], members: &[usize]| { let of_members = members.iter().filter_map(|&at| snapshot.members.get(at)); let names: Vec<&str> = (snapshot.section_hooks.iter()).chain(own).chain(of_members.flat_map(|m| &m.hooks)).map(String::as_str).collect(); hooks.has_route_work(strategy, &names) || hooks.has_send_work(&names) || hooks.has_output_work(&names) }; let own: Vec<bool> = (snapshot.sets.iter()).map(|set| acts(set.strategy.as_deref(), &set.hooks, &set.members)).collect(); let after = |at: usize| { let fallback = snapshot.sets.get(at)?.fallback.as_deref()?; snapshot.sets.iter().position(|s| s.name == fallback) }; let sets = (0..own.len()).map(|at| { let mut walked = std::iter::successors(Some(at), |&at| after(at)).take(own.len()); walked.any(|at| own.get(at).copied().unwrap_or(true)) }).collect(); let members = (0..snapshot.members.len()).map(|at| acts(None, &[], &[at])).collect(); (sets, members) }
    }

    impl_one! {
        /// Whether a hook of this serving's runtime acts on `walk`.
        pub(crate) fn walk_is_hooked(&self, walk: Walk<'_>) -> bool { if self.hooks.is_none() { return false; } let known = match walk { Walk::Set(_) => self.set_index(walk).and_then(|at| self.hooked.0.get(at)), Walk::Member(at) => self.hooked.1.get(at), }; known.copied().unwrap_or(true) }
    }

    /// Selects the client transport and wire ALPN token for an exchange's `T_PROTOCOL` word.
    pub(crate) fn transport_for<'a>(
        &'a self,
        proto: Option<&'a str>,
    ) -> (&'a Transport, Option<&'a str>) {
        if let Some(word) = proto {
            return self
                .declared_transport(word)
                .unwrap_or((self.transport.as_ref(), Some(word)));
        }
        (self.transport.as_ref(), None)
    }

    /// The client transport an exchange dials: its protocol word's, else its member's scheme's (else the default).
    pub(crate) fn dial_transport<'a>(
        &'a self,
        proto: Option<&'a str>,
        scheme: &str,
    ) -> (&'a Transport, Option<&'a str>) {
        proto.map_or_else(
            || self.transport_for_scheme(scheme),
            |_| self.transport_for(proto),
        )
    }

    /// One `D_TICK_S` tick (`admin(ADMIN_TICK)`): the PUSHes the plane answers are queued on its push hub.
    pub async fn tick(&self) -> Result<(), String> {
        for (ttl_s, raw) in self.plane.admin_tick().await? {
            if let Some(hub) = &self.push {
                hub.queue_addressed(ttl_s, &raw);
            }
        }
        Ok(())
    }

    /// Selects a declared scheme transport (e.g. a message-framing transport's schemes), else the default HTTP transport.
    pub(crate) fn transport_for_scheme<'a>(
        &'a self,
        scheme: &str,
    ) -> (&'a Transport, Option<&'a str>) {
        self.declared_transport(scheme)
            .unwrap_or((self.transport.as_ref(), None))
    }

    impl_one! {
        /// Rate-limits `egress.insecure_transport_refused` audit rows per member to once per 60 s window;
        /// returns `true` when this refusal should emit an audit row.
        pub(crate) fn should_audit_plaintext_refused(&self, member: &crate::snapshot::Member, now_ms: u64) -> bool { self.member_index(member).and_then(|i| self.plaintext_refused_ms.get(i)).is_none_or(|slot| allow_plaintext_refusal_audit(slot, now_ms)) }
    }

    impl_one! {
        /// Like [`Self::order`], placing the deterministic sticky-affinity member first when `sticky` is `Some`.
        pub(crate) fn order_sticky<'a>(&'a self, walk: Walk<'a>, sticky: Option<&str>, lead: &mut Option<LeadTurn<'_>>) -> Ordered<'a> { let (Some(key), Walk::Set(set)) = (sticky.filter(|k| !k.is_empty()), walk) else { return self.order(walk, lead); }; let count = set.members.len(); if count <= 1 { return self.order(walk, lead); } let mut h: u64 = 0xcbf2_9ce4_8422_2325; for &b in key.as_bytes() { h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3); } Ordered::Rotated { members: &set.members, start: usize::try_from(h % u64::try_from(count).unwrap_or(1)).unwrap_or(0), offset: 0 } }
    }

    impl_one! {
        /// The members `walk` tries, in order: one member alone; a set's members from its next turn on (equal weights
        /// take turns; unequal weights lead in turns spread smoothly over a cycle, the rest following by higher weight).
        /// Uses precomputed per-set routing plans for zero-allocation iteration across all routing modes.
        pub(crate) fn order<'a>(&'a self, walk: Walk<'a>, lead: &mut Option<LeadTurn<'_>>) -> Ordered<'a> { let at = self.set_index(walk); let drawn = lead.take().filter(|t| Some(t.at) == at).or_else(|| self.draw_turn(walk)); self.order_at(walk, drawn.map_or(0, LeadTurn::spend)) }
        fn set_index(&self, walk: Walk<'_>) -> Option<usize> { match walk { Walk::Set(set) => self.snapshot.sets.iter().position(|s| std::ptr::eq(s, set)), Walk::Member(_) => None } }
        /// Draws the turn `walk` starts on (none for a walk that takes no turns), a handed-back one first.
        pub(crate) fn draw_turn(&self, walk: Walk<'_>) -> Option<LeadTurn<'_>> { let at = self.set_index(walk)?; if matches!(self.set_plans.get(at), None | Some(SetPlan::Fixed)) { return None; } let slot = self.turns.get(at)?; let spare = if slot.spare.load(Ordering::Relaxed) == 0 { 0 } else { slot.spare.swap(0, Ordering::Relaxed) }; let turn = if spare == 0 { slot.next.fetch_add(1, Ordering::Relaxed) } else { spare - 1 }; Some(LeadTurn { slot: Some(slot), at, turn }) }
        fn order_at<'a>(&'a self, walk: Walk<'a>, turn: usize) -> Ordered<'a> { let set = match walk { Walk::Member(at) => return Ordered::One(Some(at)), Walk::Set(set) => set }; let count = set.members.len(); if count <= 1 { return Ordered::One(set.members.first().copied()); } match self.set_index(walk).and_then(|at| self.set_plans.get(at)) { None | Some(SetPlan::Fixed) => Ordered::Rotated { members: &set.members, start: 0, offset: 0 }, Some(SetPlan::Equal) => Ordered::Rotated { members: &set.members, start: self.usable_lead(set, turn, |_| 1).unwrap_or(turn % count), offset: 0 }, Some(SetPlan::Weighted { total, by_weight }) => { let weigh = |at: usize| set.weights.get(at).copied().unwrap_or(1); let lead = self.usable_lead(set, turn, weigh).or_else(|| smooth_lead(turn, *total, (0..count).rev().map(|at| (at, weigh(at))))).unwrap_or(0); Ordered::Weighted { members: &set.members, by_weight, lead: Some(lead), skip: lead, pos: 0 } } } }
        /// The position leading `turn` among `set`'s usable members alone, by `weight`, so a benched member's share goes to all of
        /// them; `None` when every member is usable (the precomputed plan stands) or none is.
        fn usable_lead(&self, set: &crate::snapshot::Set, turn: usize, weight: impl Fn(usize) -> u64) -> Option<usize> { let usable = |at: &usize| set.members.get(*at).is_some_and(|&member| self.lane_usable(member)); let (mut up, mut total) = (0usize, 0u64); for at in (0..set.members.len()).filter(usable) { up += 1; total = total.saturating_add(weight(at)); }
    if up == set.members.len() || total == 0 { return None; } smooth_lead(turn, total, (0..set.members.len()).rev().filter(usable).map(|at| (at, weight(at)))) }
        /// The member `walk` tries first on `lead`, as the walk itself picks it.
        pub(crate) fn first_usable(&self, walk: Walk<'_>, lead: Option<&LeadTurn<'_>>) -> Option<usize> { self.order_at(walk, lead.map_or(0, |l| l.turn)).find(|&at| self.lane_usable(at)) }
        /// The walk a plane is expected to name next: the last one this worker forwarded here, else the first.
        pub(crate) fn expected_walk(&self) -> Option<Walk<'_>> { let (who, last) = WALK_HINT.get(); let at = if who == std::ptr::from_ref(self) as usize { last } else { 0 }; let sets = &self.snapshot.sets; sets.get(at).map(Walk::Set).or_else(|| at.checked_sub(sets.len()).filter(|&m| m < self.snapshot.members.len()).map(Walk::Member)) }
        pub(crate) fn note_walk(&self, walk: Walk<'_>) { let at = match walk { Walk::Set(_) => self.set_index(walk).unwrap_or(0), Walk::Member(m) => self.snapshot.sets.len() + m }; WALK_HINT.set((std::ptr::from_ref(self) as usize, at)); }
    }

    impl_one! {
        /// Records the outcome of an active health probe on member `at`.
        pub(crate) fn set_probe(&self, at: usize, ok: bool) { if let Some(lane) = self.lanes.get(at) { let _moving = crate::lock_of(&lane.transition); if ok { lane.recover(); } else { lane.streak.fetch_add(1, Ordering::Relaxed); lane.has_failures.store(true, Ordering::Release); } lane.unhealthy.store(!ok, Ordering::Release); } }
        // Releases lane `at` without moving breaker state (caller fault/disconnect or caller-binding auth refusal).
        pub(crate) fn leave_lane_neutral(&self, at: usize, lease: LaneLease<'_>) { debug_assert!(self.lanes.get(at).is_some_and(|lane| std::ptr::eq(&**lane, lease.lane))); drop(lease); }
        /// Records completion of one attempt on member `at` without a provider `Retry-After` floor.
        pub(crate) fn leave_lane_with(&self, at: usize, lease: LaneLease<'_>, ok: bool, breaker: Breaker) { self.leave_lane_retry(at, lease, ok, breaker, None); }
        /// Records completion of one attempt on member `at`, updating its circuit breaker and honoring any provider `Retry-After` floor.
        pub(crate) fn leave_lane_retry(&self, at: usize, lease: LaneLease<'_>, ok: bool, breaker: Breaker, retry_after_s: Option<u64>) { debug_assert!(self.lanes.get(at).is_some_and(|lane| std::ptr::eq(&**lane, lease.lane))); let max_honored = match self.snapshot.max_honored_retry_after_secs { 0 => 86_400, s => s }; lease.settle_retry(ok, breaker, lane_now_ms, retry_after_s, max_honored); }
        /// Records a losing hedged attempt's failure on member `at` when its lease is held by the winning walk step.
        pub(crate) fn record_lane_failure(&self, at: usize, breaker: Breaker) { if let Some(lane) = self.lanes.get(at) { let _moving = crate::lock_of(&lane.transition); let now = lane_now_ms(); if !lane.tripped.load(Ordering::Acquire) || lane.cooldown_until_ms.load(Ordering::Acquire) == 0 { let max_honored = match self.snapshot.max_honored_retry_after_secs { 0 => 86_400, s => s }; lane.record_with_retry_after(false, breaker, now, None, max_honored); } else { lane.err.fetch_add(1, Ordering::Relaxed); if breaker.trip_mode == busbar_config::BreakerTripMode::ErrorRate || lane.tracks_error_rate.load(Ordering::Relaxed) { lane.record_window_outcome(now / 1000, true); } } } }
    }
}

/// An access token verified by the core authorization issuer (`Door::verify`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedToken {
    pub subject: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub audience: Option<String>,
    pub issuer: String,
    /// Bound to a key, and its proof of possession was proven for this request (VF_BOUND).
    pub bound: bool,
}

impl_one! {
    /// What a door knows of a bearer: the token it issued, or none; `Err` when the store that holds its tokens did not answer.
    pub type Judged<'a> = Pin<Box<dyn Future<Output = Result<Option<VerifiedToken>, ()>> + 'a>>;
}

/// A door the data listener answers before Authenticate: the issuer's public endpoints (busbar-admin's issuer). It
/// takes a path only when it serves it; every other path, and every path of a door that serves nothing, takes the
/// locked steps as no door were there.
pub trait Door: crate::authn::SenderConstraint + Send + Sync + std::fmt::Debug {
    /// Its answer to `method` on `target` (with its query) of `request`, when the path is its own (a door
    /// that serves no path answers none).
    fn answer<'a>(
        &'a self,
        _method: &'a str,
        _target: &'a str,
        _request: &'a Request,
    ) -> Option<std::pin::Pin<Box<dyn std::future::Future<Output = Opened> + 'a>>> {
        None
    }

    /// Verifies a bearer access token issued by this door (RFC 8707 audience, revocation, expiry).
    fn verify<'a>(&'a self, _token: &'a str) -> Judged<'a> {
        Box::pin(std::future::ready(Ok(None)))
    }

    impl_one! {
        /// Its identity when it issues tokens for `audience` (the RFC 9728 document's authorization server).
        fn issues_for(&self, _audience: &str) -> Option<&str> { None }
        /// Whether `path` may be answered by [`Door::answer`]; defaults to `true` (safe slow path for unknown doors).
        fn claims(&self, _path: &str) -> bool { true }
        /// Whether `head` is guaranteed to yield [`Constraint::Unbound`] synchronously; defaults to `false`.
        fn unbound(&self, _head: Records<'_>) -> bool { false }
    }
}

/// The group tree a self-serve mint provisions its `user:<sub>` group in: the admin side's, so the ledger judges it.
pub trait GroupTree: Send + Sync + std::fmt::Debug {
    /// Ensures `leaf` under `parent` and holds its pin across `run`, passing its group generation guard.
    fn with_leaf(
        &self,
        leaf: &str,
        parent: &str,
        keys: &crate::authn::Keys,
        run: &mut dyn FnMut(
            Option<crate::store::HostCasGuard<'_>>,
        ) -> Result<(), crate::authn::SelfMint>,
    ) -> Result<(), crate::authn::SelfMint>;
}

/// A door's whole answer: its status, content type, extra fields and body.
#[derive(Debug)]
pub struct Opened {
    pub status: u16,
    pub kind: Vec<u8>,
    pub fields: Vec<(String, Vec<u8>)>,
    pub body: String,
}

/// The planes' rate cards, the sums and attributes they declared, and each declared thing by its instance.
type Pricing = (
    Vec<(String, busbar_config::RateCard)>,
    Vec<crate::audit::UnitSum>,
    Vec<crate::audit::Attribute>,
    Vec<(String, String)>,
);

/// Pre-resolved authorization state for `Principal::Anonymous`, updated on `Node::rebind`.
#[derive(Default)]
struct AnonState {
    grants: Grants,
    group: Option<String>,
}

const METHOD_COUNT: usize = 9;

#[derive(Debug)]
enum Segment {
    Literal(Box<str>),
    Param,
    Wildcard,
}

#[derive(Debug)]
struct ParamRoute {
    serving: usize,
    route: usize,
    literals: usize,
    segs: Box<[Segment]>,
}

#[derive(Debug, Default)]
struct MethodRoutes {
    literals: Box<[(Box<str>, usize, usize)]>,
    params: Box<[ParamRoute]>,
}

/// Compiled immutable route table for one serving generation: method-indexed sorted literal table +
/// specificity-ordered parameterized fallback routes (zero per-request string splitting on literal hits).
#[derive(Debug, Default)]
struct CompiledRouter {
    by_method: [MethodRoutes; METHOD_COUNT],
}

impl_one! {
    fn method_index(method: &str) -> Option<usize> { Some(match method { "GET" => 0, "HEAD" => 1, "POST" => 2, "PUT" => 3, "PATCH" => 4, "DELETE" => 5, "OPTIONS" => 6, "CONNECT" => 7, "TRACE" => 8, _ => return None }) }
    fn is_canonical(path: &str) -> bool { let b = path.as_bytes(); b.first() == Some(&b'/') && (b.len() == 1 || (b[b.len() - 1] != b'/' && !b.windows(2).any(|w| w == b"//"))) }
    fn canonical_path(path: &str) -> String { let mut out = String::new(); for seg in path.split('/').filter(|s| !s.is_empty()) { out.push('/'); out.push_str(seg); }
    if out.is_empty() { out.push('/'); } out }
    fn normalize_into<'a>(path: &str, buf: &'a mut [u8; 256]) -> Option<&'a str> { let mut len = 0usize; for seg in path.split('/').filter(|s| !s.is_empty()) { let need = len + 1 + seg.len(); if need > buf.len() { return None; } buf[len] = b'/'; buf[len + 1..need].copy_from_slice(seg.as_bytes()); len = need; }
    if len == 0 { buf[0] = b'/'; len = 1; } std::str::from_utf8(&buf[..len]).ok() }
    fn param_matches(segs: &[Segment], path: &str) -> bool { let mut have = path.split('/').filter(|s| !s.is_empty()); for seg in segs { match seg { Segment::Wildcard => return true, Segment::Param => if have.next().is_none() { return false; }, Segment::Literal(lit) => if have.next() != Some(lit.as_ref()) { return false; } } } have.next().is_none() }
    fn lookup_literal(literals: &[(Box<str>, usize, usize)], path: &str) -> Option<(usize, usize)> { literals.binary_search_by(|(k, _, _)| k.len().cmp(&path.len()).then_with(|| k.as_bytes().cmp(path.as_bytes()))).ok().map(|i| (literals[i].1, literals[i].2)) }
}

impl CompiledRouter {
    impl_one! {
        fn build(servings: &[Serving]) -> Self { Self::from_route_slices(servings.iter().map(|s| s.snapshot.routes.as_slice())) }
        fn from_route_slices<'a>(groups: impl Iterator<Item = &'a [Route]>) -> Self { type Literal = (Box<str>, usize, usize, usize); let mut lits: [Vec<Literal>; METHOD_COUNT] = std::array::from_fn(|_| Vec::new()); let mut params: [Vec<ParamRoute>; METHOD_COUNT] = std::array::from_fn(|_| Vec::new()); for (s_idx, routes) in groups.enumerate() { 'routes: for (r_idx, route) in routes.iter().enumerate() { if route.methods == 0 { continue; } let raw_segs: Vec<&str> = route.pattern.split('/').filter(|s| !s.is_empty()).collect(); let (mut is_param, mut lit_count) = (false, 0usize); for (i, &seg) in raw_segs.iter().enumerate() { if seg.starts_with("{*") { if i + 1 != raw_segs.len() { continue 'routes; } is_param = true; } else if seg.starts_with('{') { is_param = true; } else { lit_count += 1; } }
    if !is_param { let key = canonical_path(&route.pattern); for (m, bucket) in lits.iter_mut().enumerate() { if route.methods & (1 << m) != 0 && !bucket.iter().any(|(k, ..)| k.as_ref() == key.as_str()) { bucket.push((key.as_str().into(), s_idx, r_idx, lit_count)); } } } else { for (m, bucket) in params.iter_mut().enumerate() { if route.methods & (1 << m) != 0 { let segs: Box<[Segment]> = raw_segs.iter().map(|&s| if s.starts_with("{*") { Segment::Wildcard } else if s.starts_with('{') { Segment::Param } else { Segment::Literal(s.into()) }).collect(); bucket.push(ParamRoute { serving: s_idx, route: r_idx, literals: lit_count, segs }); } } } } } let by_method = std::array::from_fn(|m| { let (mut ml, mut mp) = (std::mem::take(&mut lits[m]), std::mem::take(&mut params[m])); for (key, s_idx, r_idx, lit_count) in &mut ml { if let Some(earlier) = mp.iter().find(|p| (p.serving, p.route) < (*s_idx, *r_idx) && p.literals == *lit_count && param_matches(&p.segs, key)) { (*s_idx, *r_idx) = (earlier.serving, earlier.route); } } ml.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))); mp.sort_by(|a, b| b.literals.cmp(&a.literals).then_with(|| (a.serving, a.route).cmp(&(b.serving, b.route)))); MethodRoutes { literals: ml.into_iter().map(|(k, s, r, _)| (k, s, r)).collect(), params: mp.into_boxed_slice() } }); Self { by_method } }
        fn matched(&self, method: &str, path: &str) -> Option<(usize, usize)> { let mr = &self.by_method[method_index(method)?]; if !mr.literals.is_empty() { let hit = if is_canonical(path) { lookup_literal(&mr.literals, path) } else { let mut stack = [0u8; 256]; normalize_into(path, &mut stack).map_or_else(|| lookup_literal(&mr.literals, &canonical_path(path)), |norm| lookup_literal(&mr.literals, norm)) }; if hit.is_some() { return hit; } } mr.params.iter().find(|p| param_matches(&p.segs, path)).map(|p| (p.serving, p.route)) }
    }
}

/// Snapshot slice of active plane servings stored inside [`ArcSwap`], with compiled route index.
#[derive(Default)]
pub struct ServingSet {
    servings: Vec<Serving>,
    router: CompiledRouter,
}

impl ServingSet {
    impl_one! {
        fn new(servings: Vec<Serving>) -> Self { let router = CompiledRouter::build(&servings); Self { servings, router } }
        fn matched(&self, method: &str, path: &str) -> Option<(&Serving, &Route)> { let (s, r) = self.router.matched(method, path)?; let serving = self.servings.get(s)?; Some((serving, serving.snapshot.routes.get(r)?)) }
    }
}

impl std::ops::Deref for ServingSet {
    type Target = [Serving];
    impl_one! { fn deref(&self) -> &[Serving] { &self.servings } }
}

/// Per-worker cached generation snapshot held as a local `Rc` across `.await` (zero global `Arc` refcount bounces).
struct WorkerSnap {
    servings: Arc<ServingSet>,
    chain: Arc<Chain>,
    anon: Arc<AnonState>,
    bindings: Arc<RoleBindings>,
}

/// One `auth.role_bindings` row: the chain member, the role it binds and the grant that role states.
type RoleGrant = (String, String, Grants);

/// `auth.role_bindings`, swapped as one: the grant each role binds, and the metering group of each row that states one.
#[derive(Default)]
struct RoleBindings {
    rows: Vec<RoleGrant>,
    groups: Vec<(String, String, String)>,
}

/// The serving node's state the pipeline reads.
#[derive(Default)]
pub struct Node {
    /// The door answered before Authenticate (the issuer), when one is open.
    door: std::sync::OnceLock<Arc<dyn Door>>,
    /// The node's store (`store:`), when one is configured and opened.
    store: Option<Arc<crate::store::CoreStore>>,
    stopping: AtomicBool,
    inflight: AlignedAtomicUsize,
    next_id: AtomicU64,
    /// Monotonic generation bumped on `publish`, `rechain`, and `rebind` to validate per-worker `Rc` caches.
    generation: AtomicU64,
    /// Every opened plane's routes, in table order: one snapshot, swapped whole when
    /// an apply or reload publishes the next (built off the request path; a request loads it once).
    servings: ArcSwap<ServingSet>,
    /// The data chain (`auth.chain`) every request but a probe is authenticated by.
    chain: ArcSwap<Chain>,
    /// The key table the `keys` members of both chains judge against, and the admin API mints into.
    keys: Arc<Keys>,
    /// `auth.role_bindings`: each chain member's roles, with the grant and metering group each binds (an apply or reload swaps them).
    bindings: ArcSwap<RoleBindings>,
    /// Pre-resolved anonymous grants and metering group (zero-alloc hot path for `Principal::Anonymous`).
    anon: ArcSwap<AnonState>,
    /// `limits.max_inbound_concurrent` plus one, when stated (0: [`INBOUND_MAX`]).
    cap: AtomicUsize,
    /// `limits.request_body_max_bytes`, when stated (0: transport default).
    max_body: AtomicUsize,
    /// `limits.upstream_request_timeout_secs`, when stated (0: 300 s default).
    upstream_timeout_secs: AtomicU64,
    /// `telemetry.response_headers.server_timing`: every answer states busbar's own time (`Server-Timing`).
    timing: AtomicBool,
    /// `telemetry.response_headers.route_policy`: served answers state `x-busbar-route-policy` and `x-busbar-route-target`.
    route_headers: AtomicBool,
    /// What the self-serve and delegated mints read (`auth.policy`, `auth.key_ttl`, the teams, `public_url`).
    minting: ArcSwap<busbar_config::Minting>,
    /// The group tree a self-serve mint provisions its personal group in (the admin side's), once it is open.
    tree: std::sync::OnceLock<std::sync::Weak<dyn GroupTree>>,
    /// The delegate mint's rate per root key: its window's start and count.
    rates: std::sync::Mutex<std::collections::HashMap<String, (u64, u32)>>,
    /// Refused self-serve mints: one audit row per principal, reason and window.
    refused_mints: std::sync::Mutex<crate::trust::Unverified>,
    /// Money and audit: the rate cards, the group limits and the sealed units.
    ledger: Arc<crate::audit::Ledger>,
    /// The operator's `node.id` (the stable identity the node registers as), when the config names one.
    node_id: Option<String>,
    /// The resolved stable identity (from `node.id` or `BUSBAR_DATA_DIR`/minted), shared by journal and registry.
    stable_id: std::sync::OnceLock<String>,
    holds: Option<Arc<crate::directory::HoldSet>>,
    /// Node-level caller-connection custody (`/auth/connect` and public consent callback routes).
    connections: ArcSwap<Option<Arc<crate::connections::Connections>>>,
    /// Per-node unique epoch (>= 1) isolating thread-local caches and request-id batches across nodes.
    id_epoch: NodeEpoch,
}

#[derive(Default)]
struct NodeEpoch(std::sync::OnceLock<u64>);
crate::opaque_debug!(Node => "Node(..)", Serving => "Serving(..)", ServingSet => "ServingSet(..)", AnonState => "AnonState(..)", WorkBook => "WorkBook(..)");

thread_local! { static WORKER_SNAP_CACHE: RefCell<Option<(u64, u64, Rc<WorkerSnap>)>> = const { RefCell::new(None) }; }
// The walk this worker last forwarded, by serving address: its sets by index, then its members. Only ever a guess.
thread_local! { static WALK_HINT: Cell<(usize, usize)> = const { Cell::new((0, 0)) }; }
impl_one! { impl Drop for NodeEpoch { fn drop(&mut self) { if let Some(&ep) = self.0.get() { let _ = WORKER_SNAP_CACHE.try_with(|c| { if c.borrow().as_ref().is_some_and(|(e, _, _)| *e == ep) { *c.borrow_mut() = None; } }); } } } }

impl Node {
    impl_one! {
        fn epoch(&self) -> u64 { static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1); *self.id_epoch.0.get_or_init(|| NEXT_EPOCH.fetch_add(1, Ordering::Relaxed)) }
        /// Loads the current `(servings, chain, anon)` generation from a per-worker `Rc` cache (zero global `Arc` RMW on hit; never holds an `ArcSwap` guard across `.await`).
        fn worker_snap(&self) -> Rc<WorkerSnap> { let ep = self.epoch(); let gen = self.generation.load(Ordering::Acquire); if let Some(snap) = WORKER_SNAP_CACHE.try_with(|c| c.borrow().as_ref().filter(|(e, g, _)| *e == ep && *g == gen).map(|(_, _, s)| Rc::clone(s))).ok().flatten() { return snap; } let snap = Rc::new(WorkerSnap { servings: self.servings.load_full(), chain: self.chain.load_full(), anon: self.anon.load_full(), bindings: self.bindings.load_full() }); if self.generation.load(Ordering::Acquire) == gen { let _ = WORKER_SNAP_CACHE.try_with(|c| { let _old = c.borrow_mut().replace((ep, gen, Rc::clone(&snap))); }); } snap }
    }

    /// Allocates a globally unique request id using per-thread stride-256 batching.
    pub(crate) fn next_request_id(&self) -> u64 {
        thread_local! {
            static LOCAL: Cell<(u64, u64, u64)> = const { Cell::new((0, 0, 0)) };
        }
        let ep = self.epoch();
        LOCAL.with(|c| {
            let (e, cur, end) = c.get();
            if e == ep && cur < end {
                c.set((e, cur + 1, end));
                return cur;
            }
            let base = self.next_id.fetch_add(256, Ordering::Relaxed) + 1;
            c.set((ep, base + 1, base + 256));
            base
        })
    }

    impl_one! {
        /// A node serving the plane routes of `servings`.
        pub fn new(servings: Vec<Serving>) -> Self { let connections = servings.iter().find_map(|s| s.connections.clone()); let active: Vec<String> = servings.iter().map(|s| crate::audit::instance_of(&s.snapshot.term).to_owned()).collect(); let node = Self { servings: ArcSwap::from_pointee(ServingSet::new(servings)), connections: ArcSwap::from_pointee(connections), ..Self::default() }; node.ledger.set_instances(active); node }
        /// Attaches the directory provisioning hold set to reject held subjects on inbound auth.
        #[must_use]
        pub fn holding(mut self, holds: Option<Arc<crate::directory::HoldSet>>) -> Self { self.holds = holds; self }
        /// This node authenticating its data requests by `chain`.
        #[must_use]
        pub fn authenticating(mut self, chain: Chain) -> Self { self.chain = ArcSwap::from_pointee(chain); self.generation.fetch_add(1, Ordering::Release); self }
        /// The data chain every request is authenticated by from now on (an apply or reload).
        pub fn rechain(&self, chain: Chain) { self.chain.store(Arc::new(chain)); self.generation.fetch_add(1, Ordering::Release); }
        pub(crate) fn auth_chain(&self) -> Arc<Chain> { self.chain.load_full() }
        /// Triggers due scheduled background refreshes on refreshable auth plugins in the active chains.
        pub(crate) fn refresh_due_auth(&self) { self.chain.load().refresh_due(); for s in self.servings().iter() { for (_, c) in &s.route_chains { c.refresh_due(); } } }
        /// Whether any active auth chain holds a plugin with scheduled background refresh enabled.
        pub fn has_refreshable_auth(&self) -> bool { self.chain.load().has_refreshable() || self.servings().iter().any(|s| s.route_chains.iter().any(|(_, c)| c.has_refreshable())) }
        /// Replays persisted trust rulings and quarantines from the store before serving; fails closed if unreadable.
        pub fn admit_trust(&self) -> Result<(), busbar_host::errors::Refusal> { let servings = self.servings.load_full(); let staged = busbar_host::carriers::complete(self.stage_trust(&servings))?.map_err(|why| busbar_host::errors::Refusal::new(9007, why))?; self.commit_trust(&staged); Ok(()) }
        /// Replays `staged` trust rows into every active trust book after publication.
        pub fn commit_trust(&self, staged: &StagedTrust) { for serving in self.servings.load().iter() { let read_at = staged.read_at(&serving.snapshot.term); serving.trust.replay(&staged.rows, read_at); } }
        /// Records a refused self-serve mint on `exchange:<provider>#<reason>`, once per principal, reason and window; whether
        /// this refusal wrote the row.
        pub(crate) async fn mint_refused(&self, (provider, subject): (&str, &str), reason: &str) -> bool { let row = crate::lock_of(&self.refused_mints).latch(crate::authn::now_s(), format!("{provider}:{subject}\u{1f}exchange:{provider}#{reason}")); let Some((actor, resource)) = row.as_deref().and_then(|row| row.rsplit_once('\u{1f}')) else { return false; }; self.ledger.admin_async("self_serve.mint", resource, "rejected", actor).await; true }
        fn mints_owed(&self, drain: bool) -> Vec<String> { crate::lock_of(&self.refused_mints).owed(crate::authn::now_s(), drain) }
        /// Writes the refused-mint rows whose window has passed, all queued before any is awaited: a stop meanwhile loses none.
        pub(crate) async fn sweep_mints(&self) { let owed = self.mints_owed(false); let mut writes: crate::probe::Tasks<'_> = Vec::new(); for row in &owed { if let Some((actor, resource)) = row.rsplit_once('\u{1f}') { writes.push(Box::pin(self.ledger.admin_async("self_serve.mint", resource, "rejected", actor))); } } crate::probe::all(writes).await; }
        /// Emits coalesced `destination_unverified` audit rows whose suppression window elapsed; on `drain` all of them, and
        /// every refused `self_serve.mint` row still owed.
        pub fn sweep_unverified(&self, drain: bool) { for serving in self.servings.load().iter() { for resource in serving.trust.sweep(drain) { self.ledger.admin("destination_unverified", &resource, "rejected", "kernel"); } } if drain { for row in self.mints_owed(true) { if let Some((actor, resource)) = row.rsplit_once('\u{1f}') { self.ledger.admin("self_serve.mint", resource, "rejected", actor); } } } }
        /// Reclaims the store's lapsed one-time replay claims, giving up after `due`.
        pub(crate) async fn sweep_replays(&self, due: Duration) { let Some(store) = self.store.as_deref() else { return }; let swept = busbar_host::carriers::within(due, crate::store::sweep_replays(store)).await; if let Err(why) = swept.unwrap_or_else(|| Err("the store took too long".to_owned())) { warn(&format!("lapsed replay claims were not reclaimed this tick: {why}")); } }
        /// The node's store, when one is open.
        pub fn store(&self) -> Option<&Arc<crate::store::CoreStore>> { self.store.as_ref() }
        /// Sets `limits.upstream_request_timeout_secs`.
        #[must_use]
        pub fn upstream_timeout(self, timeout: std::time::Duration) -> Self { self.upstream_timeout_secs.store(timeout.as_secs().max(1), Ordering::Release); self }
        /// Configured upstream head/request timeout (default 300 s).
        pub(crate) fn upstream_timeout_duration(&self) -> std::time::Duration { let secs = self.upstream_timeout_secs.load(Ordering::Acquire); std::time::Duration::from_secs(if secs == 0 { 300 } else { secs }) }
        /// Installs the door answered before Authenticate once boot preconditions complete.
        pub fn set_door(&self, door: Arc<dyn Door>) { let _ = self.door.set(door); }
        /// This node reading `minting` (an apply or reload replaces it).
        pub fn remint(&self, minting: busbar_config::Minting) { self.minting.store(Arc::new(minting)); }
        /// This node's key tokens signed by `signer`, when the configuration names one.
        #[must_use]
        pub fn signing_by(self, signer: Option<crate::tokens::Signer>) -> Self { match signer { Some(signer) => self.signing(signer), None => self } }
        pub(crate) fn minting(&self) -> Arc<busbar_config::Minting> { self.minting.load_full() }
        pub(crate) fn tree(&self) -> Option<Arc<dyn GroupTree>> { self.tree.get().and_then(std::sync::Weak::upgrade) }
        pub(crate) fn bound(&self, member: &str, roles: &[String]) -> Option<(Grants, Vec<String>)> { let bindings = self.bindings.load(); let granting = granting(&bindings.rows, member, roles); let names = granting.iter().map(|(_, role, _)| role.clone()).collect(); let grants: Vec<Grants> = granting.into_iter().map(|(_, _, g)| g.clone()).collect(); (!grants.is_empty()).then(|| (Grants::union(grants), names)) }
        /// This node's key tokens signed by `signer` (`auth.signing_key`).
        #[must_use]
        pub fn signing(mut self, signer: crate::tokens::Signer) -> Self { self.ledger.set_cursor_keys(Some(signer.cursor_keys())); self.keys = Arc::new(Keys::signed_by(Some(signer))); self }
        /// This node stating `Server-Timing: busbar;dur=<ms>` on every answer when `on`.
        #[must_use]
        pub fn timed(self, on: bool) -> Self { self.retime(on); self }
        /// This node stating `x-busbar-route-policy` / `x-busbar-route-target` on served calls when `on`.
        #[must_use]
        pub fn route_headers(self, on: bool) -> Self { self.reheader(on); self }
        /// This node admitting at most `cap` data requests at once (`limits.max_inbound_concurrent`), when stated.
        #[must_use]
        pub fn capping(self, cap: Option<usize>) -> Self { self.recap(cap); self }
        /// This node capping request bodies at `cap` bytes (`limits.request_body_max_bytes`), when stated.
        #[must_use]
        pub fn body_capping(self, cap: Option<usize>) -> Self { self.max_body.store(cap.unwrap_or(0), Ordering::Release); self }
        /// This node granting the principals `bindings` bind (`auth.role_bindings`).
        #[must_use]
        pub fn granting(self, bindings: &[busbar_config::Binding]) -> Self { self.rebind(bindings); self }
        /// `Server-Timing` on every answer from now on, when `on` (an apply or reload).
        pub fn retime(&self, on: bool) { self.timing.store(on, Ordering::Release); }
        /// `x-busbar-route-policy` / `x-busbar-route-target` on served calls from now on, when `on`.
        pub fn reheader(&self, on: bool) { self.route_headers.store(on, Ordering::Release); }
        /// At most `cap` data requests at once from now on (an apply or reload; [`INBOUND_MAX`] when `None`).
        pub fn recap(&self, cap: Option<usize>) { self.cap.store(cap.map_or(0, |cap| cap.saturating_add(1)), Ordering::Release); }
        /// This node pricing its units on each opened plane's rate card in `settled`, holding them to its `groups:`
        /// limits and sealing them.
        #[must_use]
        pub fn metering(mut self, settled: &busbar_config::Settled) -> Self { self.node_id = settled.node_id(); let prev_ckeys = self.ledger.configured_cursor_keys(); let active: Vec<String> = self.servings.load().iter().map(|s| crate::audit::instance_of(&s.snapshot.term).to_owned()).collect(); self.ledger = Arc::new(crate::audit::Ledger::new(Vec::new(), Vec::new())); if let Some(ks) = prev_ckeys { self.ledger.set_cursor_keys(Some(&ks)); } self.ledger.set_instances(active); self.apply_pricing(settled, "boot"); self.ledger.govern(0, settled.limit_groups(), settled.frozen_groups()); self }
        /// An apply or reload: units sealed from now on are priced on the rate cards `settled` states for the planes in
        /// force (call after [`Node::swap`]); the sealed units and the counters are kept.
        pub fn remeter(&self, settled: &busbar_config::Settled) { self.apply_pricing(settled, "config"); }
        fn apply_pricing(&self, settled: &busbar_config::Settled, who: &str) { let ((cards, sums, attributes, things), resolved) = self.pricing(settled); let expected = self.expected_units(settled); let set_members = self.servings.load().iter().flat_map(|s| { let inst = crate::audit::instance_of(&s.snapshot.term).to_owned(); s.snapshot.sets.iter().map(move |set| (inst.clone(), set.name.clone(), set.members.iter().filter_map(|&idx| s.snapshot.members.get(idx).map(|m| m.name.clone())).collect())) }).collect(); self.ledger.apply_pricing_snapshot(crate::audit::PricingUpdate { cards, sums, attributes, things, expected, set_members }, &resolved, who); }
        fn expected_units(&self, settled: &busbar_config::Settled) -> Vec<(String, String, u64)> { let mut out = Vec::new(); for serving in self.servings.load().iter() { let inst = crate::audit::instance_of(&serving.snapshot.term); for (cls, n) in settled.expected_units(&serving.snapshot.term) { out.push((inst.to_owned(), cls, n)); } } out }
        /// The key table.
        pub fn keys(&self) -> &Keys { &self.keys }
        pub(crate) fn keys_arc(&self) -> Arc<Keys> { Arc::clone(&self.keys) }
        /// The operator's `node.id`, when the config names one.
        pub fn node_id(&self) -> Option<&str> { self.node_id.as_deref() }
        /// Records the resolved stable identity for this node (derived once at boot before journal attach).
        pub fn set_stable_id(&self, id: String) { let _ = self.stable_id.set(id); }
        /// The resolved stable identity when set, falling back to `node.id`.
        pub fn stable_id(&self) -> Option<&str> { self.stable_id.get().map(String::as_str).or(self.node_id.as_deref()) }
        /// The money and audit ledger.
        pub fn ledger(&self) -> &crate::audit::Ledger { &self.ledger }
        pub(crate) fn ledger_arc(&self) -> Arc<crate::audit::Ledger> { Arc::clone(&self.ledger) }
        /// Shutdown began: readiness closes and `/healthz` says the node is draining.
        pub fn stop(&self) { self.stopping.store(true, Ordering::Release); }
        /// The inbound cap in force.
        fn cap(&self) -> usize { match self.cap.load(Ordering::Acquire) { 0 => INBOUND_MAX, stated => stated - 1 } }
        /// Remaining node inbound concurrency slots (`None` if unlimited).
        pub fn inbound_available(&self) -> Option<u64> { let cap = self.cap(); (cap > 0).then(|| cap.saturating_sub(self.inflight.0.load(Ordering::Acquire)) as u64) }
        /// What every opened plane's routes are served with, in the generation in force.
        pub fn servings(&self) -> Arc<ServingSet> { self.servings.load_full() }
        /// Publishes `next` as the active serving generation, carrying over `min(old_remaining, new_cap)` for capped members.
        pub fn swap(&self, next: Vec<Serving>) { self.publish(next, &StagedTrust::default()); }
        /// Allocates a globally unique request id for a line-carrier session request.
        pub(crate) fn next_line_request_id(&self) -> u64 { self.next_request_id() }
        /// Whether `telemetry.response_headers.route_policy` is enabled on this node.
        pub(crate) fn route_headers_enabled(&self) -> bool { self.route_headers.load(Ordering::Acquire) }
        pub fn holds_arc(&self) -> Option<Arc<crate::directory::HoldSet>> { self.holds.clone() }
        pub fn is_subject_held(&self, provider: &str, subject: &str) -> bool { self.holds.as_deref().is_some_and(|holds| holds.holds(provider, subject)) }
        pub async fn refresh_holds(&self) -> Result<(), String> { let (Some(store), Some(holds)) = (self.store.as_deref(), self.holds.as_deref()) else { return Ok(()); }; holds.refreshing(); let persisted = crate::directory::hydrate_holds_async(store).await?; holds.refreshed(persisted); Ok(()) }
        fn is_held(&self, principal: &Principal) -> bool { let Some(holds) = self.holds.as_deref() else { return false; }; match principal { Principal::Identity { provider, subject, .. } => holds.holds(provider, subject), Principal::Key { id, .. } | Principal::Delegate { id, .. } => self.keys.entry(id).is_some_and(|e| e.key.idp.as_ref().is_some_and(|(p, s)| holds.holds(p, s))), Principal::Anonymous => false } }
        fn key_entry_for(&self, principal: &Principal) -> Option<Arc<crate::authn::KeyEntry>> { match principal { Principal::Key { id, .. } | Principal::Delegate { id, .. } => self.keys.entry(id), _ => None } }
        /// RFC 8707: a core-signed key whose audience is not the route's, or a plugin-verified identity whose VF_AUDIENCE is not the audience its route states or whose VF_LIVE_UNTIL has passed, is refused.
        fn refused_on(principal: &Principal, key: Option<&crate::authn::KeyEntry>, audience: Option<&str>) -> bool { match principal { Principal::Key { .. } | Principal::Delegate { .. } => key.and_then(|e| e.key.audience.as_deref()) != audience, Principal::Identity { facts, .. } => facts.live_until.is_some_and(|t| t <= crate::authn::now_s()) || (audience.is_some() && facts.audience.as_deref() != audience), Principal::Anonymous => false } }
        /// Whether catalog route `r` of `s` lists for a caller judged on route `asked` alone: it is that route, or both sit under the node's own chain and `r` states an audience the caller is bound to.
        fn joins((asked, own_chain): (&Route, bool), (principal, key, ticket, path): (&Principal, Option<&crate::authn::KeyEntry>, Option<&crate::authn::Ticket>, &str), (s, r): (&Serving, &Route)) -> bool { std::ptr::eq(r, asked) || (own_chain && ticket.is_none_or(|t| ticket_permits(t, s, path)) && !s.route_chains.iter().any(|(id, _)| *id == r.id) && !Self::refused_on(principal, key, r.audience.as_deref())) }
        /// Redeems a ticket on `route`, while the key it was issued to still stands: one bound to a path there, or to a name of the kind the route walks, which then reaches that name alone and not all its issuer was granted.
        fn redeem(&self, token: &str, (serving, route): (&Serving, &Route), path: &str) -> Option<crate::authn::Ticket> { let term = serving.snapshot.term.as_str(); let walks = |k: &str| k == "path" || k == term || serving.snapshot.kind(route.id) == Some(k); let stands = |t: &crate::authn::Ticket| t.key.as_deref().is_none_or(|key| self.keys.subject_stands(key) && !self.keys.entry(key).is_some_and(|e| e.key.idp.as_ref().is_some_and(|(p, s)| self.is_subject_held(p, s)))) && !t.provider.as_deref().is_some_and(|p| self.is_subject_held(p, &t.subject)); let mut ticket = self.keys.take_ticket_for(token, |t| stands(t) && t.resource.split_once(':').is_some_and(|(k, _)| walks(k)) && ticket_permits(t, serving, path))?; if let Some((_, name)) = ticket.resource.split_once(':').filter(|r| r.0 != "path") { let mut fields = ticket.grants.fields(); fields.retain(|(f, _)| f.strip_prefix("allowed_") != Some(term)); fields.push((format!("allowed_{term}"), format!("[{}]", busbar_host::errors::quote(name)))); ticket.grants = Grants::of_key(&fields); } Some(ticket) }
        /// A token the door verified (as a bearer, or proven under its sender constraint), as the caller it names: refused unless it is bound to exactly the matched route's audience.
        fn issued(verified: VerifiedToken, matched: Option<(&Serving, &Route)>, minted_via: &mut Option<(String, String)>) -> Result<Principal, ()> { if verified.audience.as_deref() != matched.and_then(|(_, r)| r.audience.as_deref()) { return Err(()); } *minted_via = Some((verified.issuer, verified.client_id)); let facts = Facts { audience: verified.audience, bound: verified.bound, ..Facts::default() }; Ok(Principal::Identity { provider: "issuer".to_owned(), subject: verified.subject, operator: false, roles: verified.scopes, replay: None, facts }) }
    }

    /// This node reading and writing its records through `store`.
    #[must_use]
    pub fn storing(mut self, store: Option<Arc<crate::store::CoreStore>>) -> Self {
        if let Some(store) = &store {
            for serving in self.servings.load().iter() {
                serving.trust.attach(store);
            }
        }
        self.store = store;
        self
    }

    /// Reads persisted trust rows and current decision epochs before publishing `next`; fails closed if unreadable.
    pub async fn stage_trust(&self, next: &[Serving]) -> Result<StagedTrust, String> {
        let Some(held) = next.iter().find(|s| !s.snapshot.parties.is_empty()) else {
            return Ok(StagedTrust::default());
        };
        let refused = |denied: &str| {
            let instance = crate::audit::instance_of(&held.snapshot.term);
            format!(
                "plane `{instance}`: its kept trust rulings could not be read ({denied}); nothing is served on trust it \
                 cannot read"
            )
        };
        let store = self.store.as_ref().ok_or_else(|| refused("Unavailable"))?;
        let servings = self.servings.load_full();
        let read_at = servings
            .iter()
            .map(|s| (s.snapshot.term.clone(), s.trust.epochs()))
            .collect();
        // A key still owed has an older row in the Store than its book holds: that row is not replayed.
        let owed: Vec<_> = servings.iter().flat_map(|s| s.trust.owed_keys()).collect();
        let mut rows = crate::trust::kept_rows(store)
            .await
            .map_err(|why| refused(&why))?;
        rows.retain(|(key, _)| !owed.contains(key));
        Ok(StagedTrust { rows, read_at })
    }

    /// The group tree self-serve mints provision in, once the admin side is open (set once).
    pub fn grouping<T: GroupTree + 'static>(&self, tree: &Arc<T>) {
        let _ = self
            .tree
            .set(Arc::downgrade(tree) as std::sync::Weak<dyn GroupTree>);
    }

    impl_one! {
        /// The root term of the plane whose routes walk `kind` (a delegate scope's kind), when a served plane does.
        pub(crate) fn term_of(&self, kind: &str) -> Option<String> { self.servings.load().iter().find_map(|serving| { let snapshot = &serving.snapshot; snapshot.kinds.iter().any(|(_, walked)| walked == kind).then(|| snapshot.term.clone()) }) }
    }

    // Charges one delegate mint against `root`'s window, which starts anew once it has ended (at most 65,536 roots are
    // tracked; a new one is refused while all of them run).
    pub(crate) fn charge(&self, root: &str, now: u64, max: u32, window: u64) -> bool {
        let mut rates = crate::lock_of(&self.rates);
        let ended = |start: u64| now >= start.saturating_add(window);
        if let Some((start, count)) = rates.get_mut(root) {
            if ended(*start) {
                (*start, *count) = (now, 0);
            }
            if *count >= max {
                return false;
            }
            *count += 1;
            return true;
        }
        if rates.len() >= 65_536 {
            rates.retain(|_, (start, _)| !ended(*start));
            if rates.len() >= 65_536 {
                return false;
            }
        }
        if max == 0 {
            return false;
        }
        rates.insert(root.to_owned(), (now, 1));
        true
    }

    impl_one! {
        /// The role bindings `bindings` judge every principal from now on (an apply or reload).
        pub fn rebind(&self, bindings: &[busbar_config::Binding]) { let bound: Vec<RoleGrant> = bindings.iter().map(|binding| { let grants = Grants::stated( binding.grants.iter().map(|(field, names)| (field.as_str(), names.clone())), ); (binding.member.clone(), binding.role.clone(), grants) }).collect(); let anon_grants = granted(&bound, "anonymous", &[]).map_or_else(Grants::default, Cow::into_owned); let groups: Vec<(String, String, String)> = bindings.iter().filter_map(|binding| { binding.group.as_ref().map(|g| (binding.member.clone(), binding.role.clone(), g.clone())) }).collect(); let anon_group = bound_group((&bound, &groups), "anonymous", &[]).map(str::to_owned); self.bindings.store(Arc::new(RoleBindings { rows: bound, groups })); self.anon.store(Arc::new(AnonState { grants: anon_grants, group: anon_group, })); self.generation.fetch_add(1, Ordering::Release); }
    }

    /// Each opened plane's rate card in `settled`, and the sums it declared (`D_LEDGER_SUM`), by its instance,
    /// together with the canonical bytes of those exact resolved cards for rate history.
    fn pricing(&self, settled: &busbar_config::Settled) -> (Pricing, Vec<u8>) {
        use busbar_plugin_sdk::plane::{tag as pt, KeyDeclRec, FK_CORE_NAMED, FK_CORE_SERVED};
        let (mut cards, mut sums, mut attributes) = (Vec::new(), Vec::new(), Vec::new());
        let (mut things, mut by_term) = (Vec::new(), Vec::new());
        for serving in self.servings.load().iter() {
            let term = serving.snapshot.term.as_str();
            let instance = crate::audit::instance_of(term);
            let mut plane_things = Vec::new();
            for rec in serving.plane.describe().flatten() {
                match rec.tag {
                    pt::D_FACT_KEY => {
                        if let Ok((decl, name)) = rec.pod_tail::<KeyDeclRec>() {
                            if decl.flags & (FK_CORE_SERVED | FK_CORE_NAMED) != 0 {
                                attributes.push(crate::audit::Attribute {
                                    instance: instance.to_owned(),
                                    name: Arc::from(String::from_utf8_lossy(name).as_ref()),
                                    served: decl.flags & FK_CORE_SERVED != 0,
                                });
                            }
                        }
                    }
                    g::D_LEDGER => {
                        let cls = String::from_utf8_lossy(rec.body).into_owned();
                        plane_things.push(cls.clone());
                        things.push((instance.to_owned(), cls));
                    }
                    g::D_LEDGER_SUM => {
                        if let Ok(sum) = busbar_plugin_sdk::unit_sum::read(rec.body, &|_| true) {
                            sums.push(crate::audit::UnitSum {
                                instance: instance.to_owned(),
                                name: sum.name.to_owned(),
                                classes: sum.classes.flatten().map(str::to_owned).collect(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            if settled.has_pricing(term, serving.snapshot.legacy) {
                let decl_refs: Vec<&str> = plane_things.iter().map(String::as_str).collect();
                let sheet =
                    settled.rate_card_with_declared(term, serving.snapshot.legacy, &decl_refs);
                by_term.push((term.to_owned(), sheet.clone()));
                cards.push((instance.to_owned(), sheet));
            }
        }
        let refs: Vec<(&str, &busbar_config::RateCard)> =
            by_term.iter().map(|(t, c)| (t.as_str(), c)).collect();
        let resolved = busbar_config::Settled::serialize_rate_cards(&refs);
        ((cards, sums, attributes, things), resolved)
    }

    /// The admin verb (ROUTE_ADMIN) a linked plane states for `method` on `path` (below the admin mount and below the
    /// plane's own root term), the request [`Node::admin_verb`] serves: whether its plane holds it to the config budget
    /// (`x-busbar-rate-class: config`); `None` when no plane states one.
    pub fn admin_verb_class(&self, method: &str, path: &str) -> Option<bool> {
        self.servings.load().iter().find_map(|serving| {
            let below = path
                .strip_prefix('/')
                .and_then(|rest| rest.strip_prefix(serving.snapshot.term.as_str()))
                .is_some_and(|rest| rest.starts_with('/'));
            let snapshot = &serving.snapshot;
            (below && snapshot.admin_route(method, path).is_some())
                .then(|| snapshot.holds_to_config(method, path))
        })
    }

    /// A linked plane's admin verb (ROUTE_ADMIN): `method` on `path` (below the admin mount), served for the
    /// operator (who holds every name of the plane) through the plane's locked steps, its answer the plane's own.
    /// False when no plane states a verb there.
    pub async fn admin_verb<R: Respond>(
        &self,
        method: &str,
        path: &str,
        request: &Request,
        out: &mut R,
    ) -> bool {
        let servings = self.servings.load_full();
        let found = servings.iter().find_map(|serving| {
            let route = serving.snapshot.admin_route(method, path)?;
            Some((serving, route))
        });
        let Some((serving, route)) = found else {
            return false;
        };
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let field = format!("allowed_{}", serving.snapshot.term);
        let grants = Grants::stated([(field.as_str(), vec![crate::grants::ALL.to_owned()])]);
        let meter = crate::exchange::Meter {
            ledger: &self.ledger,
            key: None,
            group: None,
            keys: None,
            held: None,
            operator: true,
            route_headers: false,
            minted_via: None,
            ticket_record: &[],
            ticketed: false,
            node: None,
            principal: None,
            line: None,
            head_timeout: self.upstream_timeout_duration(),
            cap: None,
        };
        let caller = (&grants, Some("admin"), &[][..]);
        let mut captured = AdminCapture::default();
        Box::pin(crate::exchange::run(
            serving,
            route,
            request,
            id,
            caller,
            meter,
            &mut captured,
        ))
        .await;
        if captured.status >= 500 && captured.status != 503 {
            let text = String::from_utf8_lossy(&captured.body);
            let escaped = busbar_plugin_sdk::json::to_string(text.as_ref())
                .unwrap_or_else(|_| "\"\"".to_owned());
            let body = format!(
                r#"{{"code":"BUSBAR-8109","error":{{"code":"internal","reason":"internal","message":"the plugin failed the request (its text is in `details`)","details":{{"text":{escaped}}}}}}}"#
            );
            answer_core(out, 500, &body, &[]);
        } else {
            let sent = captured.chunks.iter().try_for_each(|(pieces, arg, parts)| {
                let slices: Vec<&[u8]> = parts.iter().map(AsRef::as_ref).collect();
                out.emit(*pieces, *arg, &slices)
            });
            if sent.inspect_err(|why| warn(why)).is_err() || captured.cut {
                out.cut();
            }
        }
        true
    }

    /// Like [`Node::swap`], re-admitting and replaying `staged` trust rows atomically before publication.
    pub fn publish(&self, mut next: Vec<Serving>, staged: &StagedTrust) {
        let was = self.servings.load();
        for serving in &mut next {
            let read_at = staged.read_at(&serving.snapshot.term);
            let Some(old) = was
                .iter()
                .find(|old| old.snapshot.term == serving.snapshot.term)
            else {
                if let Some(store) = &self.store {
                    serving.trust.attach(store);
                }
                serving.trust.replay(&staged.rows, read_at);
                continue;
            };
            // Reuse the live trust book across generations under one lock so concurrent rulings are never lost.
            old.trust
                .readmit_kept(&serving.snapshot.parties, &staged.rows, read_at);
            old.trust
                .set_verify_policies(&serving.snapshot.verify_policies);
            serving.trust = Arc::clone(&old.trust);
            serving.works = Arc::clone(&old.works);
            serving.records.resume(&old.records);
            // Sessions detached before the reload hear the signals sent after it.
            serving.signals = Arc::clone(&old.signals);
            crate::push::PushHub::resume(&mut serving.push, old.push.as_ref());
            #[cfg(feature = "dtls")]
            {
                serving.datagram_caps = Arc::clone(&old.datagram_caps);
            }
            let slots = serving.spent.iter_mut().zip(&mut serving.lanes);
            for (member, (spent, lane)) in serving.snapshot.members.iter().zip(slots) {
                let olds = old.snapshot.members.iter();
                let mut olds = olds.zip(old.spent.iter().zip(&old.lanes));
                let Some((prev, (used, was))) = olds.find(|(m, _)| m.name == member.name) else {
                    continue;
                };
                if same_lane(prev, member) {
                    // No prober is left to lift the verdict of a probe that is no longer configured.
                    if member.probe.is_none() {
                        was.unhealthy.store(false, Ordering::Release);
                    }
                    // The shared lane tracks what the new generation's sets read.
                    let tracks = lane.tracks_error_rate.load(Ordering::Relaxed);
                    was.tracks_error_rate.store(tracks, Ordering::Relaxed);
                    *lane = Arc::clone(was);
                }
                let Some((cap, prior)) = member.max_requests.zip(prev.max_requests) else {
                    continue;
                };
                if cap == prior {
                    // One unchanged cap is one budget: an attempt in flight across the reload still counts in it.
                    *spent = Arc::clone(used);
                    continue;
                }
                // An in-flight reservation settles on the old generation: carry only what is spent.
                let left = prior.saturating_sub(used.settled());
                *spent = Arc::new(Budget(AtomicU64::new(
                    cap.saturating_sub(left).min(HELD - 1),
                )));
            }
        }
        if let Some(legacy) = next.iter().find(|s| s.snapshot.legacy) {
            busbar_host::say!(
                3,
                " INFO busbar: {} {}, {} {}",
                legacy.snapshot.members.len(),
                fct::BOOT_MEMBER_NOUN,
                legacy.snapshot.sets.len(),
                legacy.snapshot.term,
            );
        }
        let active: Vec<String> = next
            .iter()
            .map(|s| crate::audit::instance_of(&s.snapshot.term).to_owned())
            .collect();
        let connections = next.iter().find_map(|s| s.connections.clone());
        self.connections.store(Arc::new(connections));
        self.servings.store(Arc::new(ServingSet::new(next)));
        self.generation.fetch_add(1, Ordering::Release);
        self.ledger.set_instances(active);
    }

    /// A delegated token's grant on `route`: the names its scope of the route's walk kind lists that its root key's
    /// own grant reaches, of the route's plane alone (a delegate only ever narrows its root).
    fn delegated(
        &self,
        id: &str,
        scopes: &[(String, Vec<String>)],
        serving: &Serving,
        route: &Route,
    ) -> Grants {
        let term = serving.snapshot.term.as_str();
        let Some(kind) = serving.snapshot.kind(route.id) else {
            return Grants::default();
        };
        let root = self.keys.entry(id);
        let names: Vec<String> = scopes
            .iter()
            .filter(|(scoped, _)| scoped == kind)
            .flat_map(|(_, names)| names.iter())
            .filter(|name| {
                root.as_deref()
                    .is_some_and(|e| e.grants.permits(term, name))
            })
            .cloned()
            .collect();
        let field = format!("allowed_{term}");
        Grants::stated([(field.as_str(), names)])
    }

    impl_one! {
        /// What the chain's refusal of `head`'s bearer becomes once the verifiers core runs itself have judged it.
        async fn recovered(&self, head: Records<'_>, matched: Option<(&Serving, &Route)>, path: &str, door: Option<&dyn Door>, (ticket, via): (&mut Option<crate::authn::Ticket>, &mut Option<(String, String)>)) -> Outcome { let Some(token) = bearer_token(head) else { return Outcome::Unverified { presented: true }; }; match self.recover_bearer(token, matched, path, door, ticket, via).await { Ok(Some(who)) => Outcome::Verified(who), Ok(None) => Outcome::Unverified { presented: true }, Err(why) => *why } }
    }

    /// The caller a bearer the chain refused names, as a ticket or a token of the door's; `Err`: refused outright, or
    /// `Unavailable` when what judges it did not answer.
    async fn recover_bearer(
        &self,
        token: &str,
        matched: Option<(&Serving, &Route)>,
        path: &str,
        door: Option<&dyn Door>,
        ticket_auth: &mut Option<crate::authn::Ticket>,
        minted_via: &mut Option<(String, String)>,
    ) -> Result<Option<Principal>, Box<Outcome>> {
        if crate::authn::bare_ticket(token).is_some() {
            // A key's ticket is judged by the key table: one that may miss a revocation is read again first, as for the
            // key itself. Any other ticket needs no table.
            if self.keys.ticket_waits(token) && self.keys.resync_if_dirty_async().await.is_err() {
                return Err(Box::new(Outcome::Unavailable));
            }
            let Some(ticket) = matched.and_then(|at| self.redeem(token, at, path)) else {
                return Ok(None);
            };
            let subject = ticket.subject.clone();
            let provider = ticket.provider.clone().unwrap_or_default();
            *ticket_auth = Some(ticket);
            return Ok(Some(Principal::Identity {
                // The caller stays who it was issued to, so a directory hold on it and its own connections still apply; a
                // key's ticket names no provider.
                provider,
                subject,
                operator: false,
                roles: Vec::new(),
                replay: None,
                // A ticket is judged against its route by `ticket_permits`: it stands on the route's audience.
                facts: Facts {
                    audience: matched.and_then(|(_, r)| r.audience.clone()),
                    ..Facts::default()
                },
            }));
        }
        let Some(door) = door else {
            return Ok(None);
        };
        let found = door.verify(token).await;
        let Some(verified) = found.map_err(|()| Box::new(Outcome::Unavailable))? else {
            return Ok(None);
        };
        Self::issued(verified, matched, minted_via)
            .map(Some)
            .map_err(|()| Box::new(Outcome::Unverified { presented: true }))
    }

    /// Authenticates and resolves grants/group for a `--stdio` line session on `serving`/`route`.
    pub(crate) async fn authenticate_line(
        &self,
        serving: &Serving,
        route: &Route,
        credential: Option<&str>,
        env: &str,
        plane: &str,
    ) -> Result<crate::lines::LineAdmission, String> {
        let presented = credential.is_some();
        let wrong_aud = || {
            format!(
                "the credential in {env} carries an audience that does not identify this resource. Request a token whose `resource` (RFC 8707) is this deployment's `{plane}.canonical_uri`."
            )
        };
        let refused = || format!("the credential in {env} was refused by the auth chain.");
        let unavailable = || "the auth chain is temporarily unavailable.".to_owned();
        let mut head = Reply::new();
        let _ = head.put_text(g::H_METHOD, "POST");
        let _ = head.put_text(g::H_PATH, "/");
        if let Some(token) = credential {
            let bearer = secure::SecureString::from(format!("Bearer {token}"));
            let _ = head.put_pair(g::PAIR, "authorization", bearer.as_bytes());
        }
        let mut minted_via: Option<(String, String)> = None;
        let mut ticket_auth: Option<crate::authn::Ticket> = None;
        let own = serving.route_chains.iter().find(|(id, _)| *id == route.id);
        let chain = own.map_or_else(|| self.chain.load_full(), |(_, c)| Arc::clone(c));
        let records = Records::new(head.as_bytes());
        let auth_outcome = chain
            .authenticate_async(records, &[], "", &[], &self.keys)
            .await;
        let principal = match auth_outcome {
            Outcome::Verified(principal) => principal,
            Outcome::Unverified { presented: true } => {
                let recovered = match credential {
                    Some(token) => self
                        .recover_bearer(
                            token,
                            Some((serving, route)),
                            "/",
                            self.door.get().map(|d| d.as_ref()),
                            &mut ticket_auth,
                            &mut minted_via,
                        )
                        .await
                        .map_err(|why| match *why {
                            Outcome::Unavailable => unavailable(),
                            _ => wrong_aud(),
                        })?,
                    None => None,
                };
                recovered.ok_or_else(refused)?
            }
            Outcome::Unverified { presented: false } => {
                return Err(format!(
                    "this deployment's `auth.chain` is configured, so an unauthenticated stdio session is refused exactly as an unauthenticated POST is. Set {env} to a credential the chain admits (audience-bound to `{plane}.canonical_uri`)."
                ));
            }
            Outcome::Challenged(_) => return Err(refused()),
            Outcome::Disabled => return Err(format!("the credential in {env} is disabled.")),
            Outcome::Unavailable => return Err(unavailable()),
        };
        if self.is_held(&principal) {
            return Err(format!("the credential in {env} is disabled."));
        }
        // The audience and VF_LIVE_UNTIL are judged before a one-time REPLAY is spent.
        let key_entry = self.key_entry_for(&principal);
        if Self::refused_on(&principal, key_entry.as_deref(), route.audience.as_deref()) {
            return Err(wrong_aud());
        }
        match self.keys.claim_identity(&principal).await {
            Some(true) => {}
            Some(false) => return Err(refused()),
            None => return Err(unavailable()),
        }
        let bindings = self.bindings.load();
        let (grants, key, group) = if let Some(t) = ticket_auth.as_ref() {
            (t.grants.clone(), t.key.clone(), t.group.clone())
        } else {
            match &principal {
                Principal::Key {
                    id, admin: None, ..
                } => {
                    let entry = key_entry.as_deref();
                    let g = entry.map(|e| e.grants.clone()).unwrap_or_default();
                    let grp = entry.and_then(|e| e.key.group.clone());
                    (g, Some(id.clone()), grp)
                }
                Principal::Key { .. } => return Err(crate::lines::no_grant(env, presented)),
                Principal::Delegate { id, scopes, .. } => {
                    let g = self.delegated(id, scopes, serving, route);
                    let grp = key_entry.as_deref().and_then(|e| e.key.group.clone());
                    (g, Some(id.clone()), grp)
                }
                Principal::Identity {
                    provider, roles, ..
                } => {
                    let g = granted(&bindings.rows, provider, roles)
                        .ok_or_else(|| crate::lines::no_grant(env, presented))?;
                    let rows = (&*bindings.rows, &*bindings.groups);
                    let grp = bound_group(rows, provider, roles).map(str::to_owned);
                    // Metered per provider and subject, as its HTTP requests are.
                    (g.into_owned(), identity_key(&principal), grp)
                }
                Principal::Anonymous => {
                    let g = granted(&bindings.rows, "anonymous", &[])
                        .ok_or_else(|| crate::lines::no_grant(env, presented))?;
                    let rows = (&*bindings.rows, &*bindings.groups);
                    let grp = bound_group(rows, "anonymous", &[]).map(str::to_owned);
                    (g.into_owned(), None, grp)
                }
            }
        };
        let subject = subject(&principal);
        Ok(crate::lines::LineAdmission {
            principal,
            grants,
            subject,
            key,
            group,
            minted_via,
            ticketed: ticket_auth.is_some(),
            ticket_record: ticket_auth.map_or_else(Vec::new, |t| t.record),
        })
    }

    /// The grant of a verified principal: the anonymous caller's and an identity's are their role bindings'; a key's
    /// is its own (an admin key carries none on the data plane).
    fn grants<'b>(
        &self,
        bindings: &'b [(String, String, Grants)],
        principal: &Principal,
    ) -> Cow<'b, Grants> {
        let found = match principal {
            Principal::Anonymous => granted(bindings, "anonymous", &[]),
            Principal::Identity {
                provider, roles, ..
            } => granted(bindings, provider, roles),
            Principal::Key {
                id, admin: None, ..
            } => {
                return Cow::Owned(
                    self.keys
                        .entry(id)
                        .map(|e| e.grants.clone())
                        .unwrap_or_default(),
                );
            }
            Principal::Key { .. } | Principal::Delegate { .. } => None,
        };
        found.unwrap_or_default()
    }

    /// Whether shutdown began.
    pub fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// Conditions currently holding this node back from readiness (empty iff `GET /readyz` returns 200).
    pub fn readiness_reasons(&self) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        if self.stopping.load(Ordering::Acquire) {
            reasons.push("draining");
        }
        let servings = self.servings.load();
        let has_members = servings.iter().any(|s| !s.snapshot.members.is_empty());
        let any_usable = servings
            .iter()
            .any(|s| (0..s.snapshot.members.len()).any(|at| s.lane_ready(at)));
        if has_members && !any_usable {
            reasons.push("no_usable_lanes");
        }
        reasons
    }

    impl_one! {
        /// The probe answer for `method` on `path`, when it is a probe.
        pub fn probe(&self, method: &str, path: &str) -> Option<(u16, &'static str)> { if method != "GET" && method != "HEAD" { return None; } match path { "/livez" => Some((200, "ok")), "/healthz" => { let r = self.readiness_reasons(); Some(if r.contains(&"draining") { (503, "draining") } else if r.contains(&"no_usable_lanes") { (503, "no usable lanes") } else { (200, "ok") }) } "/readyz" => Some(if self.readiness_reasons().is_empty() { (200, "ok") } else { (503, "not ready") }), _ => None } }
    }

    /// `GET /stats`: per-lane health snapshot and group membership scoped to the caller's grants.
    fn stats_json(&self, principal: &Principal) -> String {
        let bindings = self.bindings.load();
        let grants = self.grants(&bindings.rows, principal);
        let servings = self.servings.load();
        let legacy = servings
            .iter()
            .filter(|s| s.snapshot.term == crate::frozen_customer_text::LEGACY_TERM);
        let mut out = String::from(r#"{"lanes":["#);
        let mut first = true;
        for serving in legacy.clone() {
            let term = serving.snapshot.term.as_str();
            for (at, member) in serving.snapshot.members.iter().enumerate() {
                // The lanes a caller reaches are those it is granted by name and those of its sets.
                let mut holding = serving.snapshot.sets.iter();
                if !grants.permits(term, &member.name)
                    && !holding.any(|s| s.members.contains(&at) && grants.permits(term, &s.name))
                {
                    continue;
                }
                let lane = serving.lanes.get(at);
                let unhealthy = lane.is_some_and(|l| l.unhealthy.load(Ordering::Acquire));
                let until = lane.map_or(0, |l| l.cooldown_until());
                let tripped = lane.is_some_and(|l| l.tripped.load(Ordering::Acquire));
                let cooldown = until.saturating_sub(lane_now_ms()).div_ceil(1000);
                let b_until = lane.map_or(0, |l| l.cooldown_until_ms.load(Ordering::Acquire));
                let breaker_state = if unhealthy || (tripped && cooldown > 0) {
                    "open"
                } else if !tripped && cooldown > 0 {
                    "cooling"
                } else if tripped && b_until != 0 {
                    "half_open"
                } else {
                    "closed"
                };
                let (availability, usable) = match breaker_state {
                    _ if !serving.within_budget(at) => ("budget_exhausted", false),
                    "open" | "cooling" => ("breaker_open", false),
                    _ => ("available", true),
                };
                let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
                let (ok, err, inflight, streak) = lane.map_or((0, 0, 0, 0), |l| {
                    let inflight = l.hot.inflight.load(Ordering::Relaxed);
                    (l.hot.total_ok(), n(&l.err), inflight, n(&l.streak))
                });
                let budget = member.max_requests.map_or(-1i64, |max| {
                    let used = serving.spent.get(at).map_or(0, |budget| budget.taken());
                    i64::try_from(max.saturating_sub(used)).unwrap_or(i64::MAX)
                });
                if !std::mem::replace(&mut first, false) {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    r#"{{"{}":{},"provider":{},"availability":{},"breaker_state":{},"ok":{ok},"err":{err},"client_fault":0,"inflight":{inflight},"usable":{usable},"dead":false,"dead_reason":"","cooldown_remaining_s":{cooldown},"streak":{streak},"budget":{budget},"at_capacity":false,"recovery_hint_ms":null,"available":"unbounded"}}"#,
                    fct::STATS_MEMBER_KEY,
                    busbar_host::errors::quote(&member.name),
                    busbar_host::errors::quote(&member.provider),
                    busbar_host::errors::quote(availability),
                    busbar_host::errors::quote(breaker_state),
                );
            }
        }
        out.push_str(crate::frozen_customer_text::STATS_GROUPS_OPEN);
        first = true;
        for serving in legacy {
            let term = serving.snapshot.term.as_str();
            for set in &serving.snapshot.sets {
                if !grants.permits(term, &set.name) {
                    continue;
                }
                if !std::mem::replace(&mut first, false) {
                    out.push(',');
                }
                let _ = write!(out, "{}:[", busbar_host::errors::quote(&set.name));
                for (i, &idx) in set.members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let name = serving
                        .snapshot
                        .members
                        .get(idx)
                        .map_or("", |m| m.name.as_str());
                    out.push_str(&busbar_host::errors::quote(name));
                }
                out.push(']');
            }
        }
        out.push_str(r#"},"plugins":[]}"#);
        out
    }
}

impl_one! {
    /// One walk of a request head: its method, its target, whether a field is named `trailer`, and its first eight pairs,
    /// each beside its known header id. `whole`: every record read, and those are all the pairs.
    pub(crate) struct HeadScan<'h> { pub(crate) raw: &'h [u8], pub(crate) method: &'h str, pub(crate) target: &'h str, pub(crate) path: &'h str, pub(crate) query: &'h str, trailer: bool, pairs: [(u16, &'h str, &'h [u8]); 8], len: usize, whole: bool }
    /// Every pair of the head, in order; `None` when there are more than the scan keeps or a record did not read (`raw` is walked then).
    impl<'h> HeadScan<'h> { pub(crate) fn pairs(&self) -> Option<&[(u16, &'h str, &'h [u8])]> { self.whole.then(|| &self.pairs[..self.len]) } }
    pub(crate) fn scan_head(raw: &[u8]) -> HeadScan<'_> { let mut scan = HeadScan { raw, method: "", target: "", path: "", query: "", trailer: false, pairs: [(0, "", &[]); 8], len: 0, whole: true }; for rec in Records::new(raw) { let Ok(rec) = rec else { scan.whole = false; break; }; match rec.tag { g::H_METHOD => scan.method = rec.text().unwrap_or_default(), g::H_PATH => { scan.target = rec.text().unwrap_or_default(); (scan.path, scan.query) = scan.target.split_once('?').unwrap_or((scan.target, "")); } g::PAIR => { if let Ok((name, value)) = rec.pair() { scan.trailer |= name.eq_ignore_ascii_case("trailer"); if let Some(slot) = scan.pairs.get_mut(scan.len) { *slot = (busbar_plugin_sdk::slab::known_header::from_str(name), name, value); scan.len += 1; } else { scan.whole = false; } } else { scan.whole = false; } } _ => {} } } scan }
}

/// One admitted request: it holds a place under [`INBOUND_MAX`] until dropped.
struct Admitted<'n>(&'n AtomicUsize);

impl<'n> Admitted<'n> {
    impl_one! { fn enter(inflight: &'n AtomicUsize, cap: usize) -> Option<Self> { let held = inflight.fetch_add(1, Ordering::AcqRel); let admitted = Self(inflight); (cap == 0 || held < cap).then_some(admitted) } }
}

impl Drop for Admitted<'_> {
    impl_one! { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }
}

impl Exchange for Node {
    impl_one! { fn idle(&self) { let _ = WORKER_SNAP_CACHE.try_with(RefCell::take); } }

    async fn serve<R: Respond>(&self, request: &Request, out: &mut R) {
        let timing = self.timing.load(Ordering::Acquire).then(|| {
            (
                busbar_plugin_sdk::host_side::cached_mono_instant(),
                Duration::ZERO,
            )
        });
        let cell = RefCell::new(Wrapped::new(out, timing));
        let state = Cell::new(AsyncState::Idle);
        let mut dyn_out = DynOut::new(&cell, &state);
        let inner = std::pin::pin!(self.answer(request, &mut dyn_out));
        drive_loop(&cell, &state, inner).await;
    }
}

impl_one! {
    /// Concrete non-generic `-O3` entry into `carriers::serve::<Node>` so the hot data-plane
    /// state machine monomorphizes in `busbar-engine` instead of `-Oz` `busbar`.
    #[inline(never)] pub fn serve_node(listeners: Vec<busbar_host::carriers::Listener>, node: Arc<Node>) -> Result<busbar_host::carriers::Running, busbar_host::errors::Refusal> { busbar_host::carriers::serve(listeners, node) }
    type FastAdmit<'s> = (&'s Serving, &'s Route, Principal, Option<Arc<crate::authn::KeyEntry>>);
}

impl Node {
    /// One request's answer, through the locked steps.
    async fn answer(&self, request: &Request, out: &mut DynOut<'_>) {
        let scan = scan_head(&request.head);
        let (method, target, path) = (scan.method, scan.target, scan.path);
        if let Some((status, body)) = self.probe(method, path) {
            whole(out, status, TEXT, body, &[]);
        } else if request.budget_exhausted {
            answer_core(out, 503, UNAVAILABLE, &[("retry-after", b"1")]);
        } else if let Some(_admitted) = Admitted::enter(&self.inflight.0, self.cap()) {
            let snap = self.worker_snap();
            // Chain responders (`D_RESPONDER`) run first: fields stamp every head and `RSP_STATUS` short-circuits (e.g. CORS preflight).
            if snap.chain.first_responder().is_some() {
                let peer = request.peer.map(|ip| ip.to_string()).unwrap_or_default();
                let cert = request.tls_peer_cert.as_deref().unwrap_or(&[]);
                let stamp = snap.chain.respond(Records::new(&request.head), &peer, cert);
                let short_circuit = stamp.status;
                out.set_stamp(stamp);
                if let Some(status) = short_circuit {
                    bare(out, status);
                    return flush(out).await;
                }
            }
            if let Some(fast) = self.try_admit_fast(request, &snap, (method, path, scan.trailer)) {
                return pin!(self.serve_admitted_fast((request, &scan), out, &snap, fast)).await;
            }
            let head = (method, target, path, &scan);
            return Box::pin(self.answer_admitted(request, out, &snap, head)).await;
        } else {
            answer_core(out, 503, UNAVAILABLE, &[("retry-after", b"1")]);
        }
        if out.has_pending() {
            flush(out).await;
        }
    }

    impl_one! {
        async fn serve_admitted_fast(&self, (request, scan): (&Request, &HeadScan<'_>), out: &mut DynOut<'_>, snap: &WorkerSnap, (serving, route, principal, key_entry): FastAdmit<'_>) { let id = self.next_request_id(); let is_anon = matches!(principal, Principal::Anonymous); let grants = self.fast_grants(snap, &principal, key_entry.as_deref(), (serving, route), is_anon); let identity_key = identity_key(&principal); let caller = (&*grants, subject_str(&principal), &[][..]); let (key, group) = self.fast_meter_scope(snap, &principal, key_entry.as_deref(), identity_key.as_deref(), is_anon); let meter = crate::exchange::Meter { ledger: &self.ledger, key, group, keys: Some(&self.keys), held: match &principal { Principal::Key { held, .. } => Some((held, &[][..])), Principal::Delegate { held, ids, .. } => Some((held, ids.as_slice())), _ => None }, operator: false, route_headers: self.route_headers.load(Ordering::Acquire), minted_via: None, ticket_record: &[], ticketed: false, node: Some(self), principal: Some(&principal), line: None, head_timeout: self.upstream_timeout_duration(), cap: None }; pin!(crate::exchange::run_dyn(serving, route, (request, scan), id, caller, meter, out.reborrow())).await; if out.has_pending() { flush(out).await; } }
        fn fast_grants<'a>(&self, snap: &'a WorkerSnap, principal: &Principal, key_entry: Option<&'a crate::authn::KeyEntry>, (serving, route): (&Serving, &Route), is_anon: bool) -> Cow<'a, Grants> { if is_anon { return Cow::Borrowed(&snap.anon.grants); } match principal { Principal::Key { admin: None, .. } => key_entry.map_or_else(|| Cow::Owned(Grants::default()), |e| Cow::Borrowed(&e.grants)), Principal::Delegate { id, scopes, .. } => Cow::Owned(self.delegated(id, scopes, serving, route)), _ => self.grants(&snap.bindings.rows, principal) } }
        fn fast_meter_scope<'a>(&self, snap: &'a WorkerSnap, principal: &'a Principal, key_entry: Option<&'a crate::authn::KeyEntry>, identity_key: Option<&'a str>, is_anon: bool) -> (Option<&'a str>, Option<&'a str>) { if is_anon { return (None, snap.anon.group.as_deref()); } match principal { Principal::Key { id, .. } | Principal::Delegate { id, .. } => (Some(id.as_str()), key_entry.and_then(|e| e.key.group.as_deref())), Principal::Identity { provider, roles, .. } => (Some(identity_key.unwrap_or(provider)), bound_group((&snap.bindings.rows, &snap.bindings.groups), provider, roles)), Principal::Anonymous => (None, None) } }
        /// Synchronous fast-path admission for normal data-plane routes (no door claim/constraint, core endpoints, catalog, plugin auth, or errors).
        fn try_admit_fast<'s>(&self, request: &Request, snap: &'s WorkerSnap, (method, path, has_trailer): (&str, &str, bool)) -> Option<FastAdmit<'s>> { let body_cap = self.max_body.load(Ordering::Acquire); if request.over || has_trailer || (body_cap > 0 && request.body.len() > body_cap) || self.door.get().is_some_and(|d| d.claims(path)) || self.keys.is_dirty() { return None; }; if (method == "GET" && (path == crate::token_exchange::PATH || path == crate::connections::CONNECT_PATH || path == "/stats" || path == fct::WELL_KNOWN_PROTECTED_RESOURCE || path.starts_with(fct::WELL_KNOWN_PROTECTED_RESOURCE_PREFIX) || self.connections.load().as_deref().is_some_and(|c| c.has_callback(path)))) || (method == "HEAD" && (path == "/stats" || path == fct::WELL_KNOWN_PROTECTED_RESOURCE || path.starts_with(fct::WELL_KNOWN_PROTECTED_RESOURCE_PREFIX))) || (method == "DELETE" && path.starts_with(DELEGATE_PATH)) || (method == "POST" && (path == crate::token_exchange::PATH || path == crate::token_exchange::DELEGATE)) { return None; } let (serving, route) = snap.servings.matched(method, path)?; if route.flags & (p::ROUTE_CATALOG | p::ROUTE_LINE | p::ROUTE_UPGRADE | p::ROUTE_ADMIN | p::ROUTE_RECOVERY) != 0 { return None; } let route_chain = serving.route_chains.iter().find(|(id, _)| *id == route.id).map(|(_, c)| c.as_ref()); let principal = if route.caller == p::CALLER_PUBLIC { Principal::Anonymous } else { let chain = route_chain.unwrap_or(&snap.chain); let head = Records::new(&request.head); let chain_open = matches!(chain.0.as_slice(), [crate::authn::Link::Anonymous]); if self.door.get().is_some_and(|d| !(chain_open || d.unbound(head))) { return None; } match chain.try_authenticate_sync(head, &self.keys)? { Outcome::Verified(p) => p, Outcome::Unverified { presented: false }
    if route.caller == p::CALLER_ANYONE => Principal::Anonymous, _ => return None } }; if self.is_held(&principal) || matches!(principal, Principal::Identity { replay: Some(_), .. }) { return None; } let key_entry = self.key_entry_for(&principal); if Self::refused_on(&principal, key_entry.as_deref(), route.audience.as_deref()) { return None; } Some((serving, route, principal, key_entry)) }
    }

    /// An admitted request's answer (inside the inbound cap), through the locked steps.
    async fn answer_admitted(
        &self,
        request: &Request,
        out: &mut DynOut<'_>,
        snap: &WorkerSnap,
        (method, target, path, scan): (&str, &str, &str, &HeadScan<'_>),
    ) {
        {
            let body_cap = self.max_body.load(Ordering::Acquire);
            let over = request.over || (body_cap > 0 && request.body.len() > body_cap);
            // The door's own paths (the issuer's) are public: they answer before Authenticate, under the body cap.
            let door = self.door.get().map(|d| d.as_ref());
            if let Some(answer) = door.and_then(|door| door.answer(method, target, request)) {
                if over {
                    answer_core(out, 413, TOO_LARGE, &[]);
                } else {
                    let opened = answer.await;
                    let body = secure::SecureString::from(opened.body);
                    let fields: Vec<_> = opened.fields.iter().map(|(n, v)| (&**n, &**v)).collect();
                    whole(out, opened.status, &opened.kind, &body, &fields);
                    // A redirect's code and a browser's session are wiped as the body is.
                    for (_, value) in opened.fields {
                        drop(secure::SecureVec::from(value));
                    }
                }
                return flush(out).await;
            }
            // Public caller-connection consent callback routes (`GET <redirect_uri path>`), before Authenticate.
            if method == "GET"
                && self
                    .connections
                    .load()
                    .as_deref()
                    .is_some_and(|c| c.has_callback(path))
            {
                let conns = self.connections.load_full();
                if let Some(conns) = conns.as_deref().filter(|c| c.has_callback(path)) {
                    let query = target.split_once('?').map_or("", |(_, q)| q);
                    let cookies = head_texts(Records::new(&request.head), "cookie");
                    let cookies = secure::SecureString::from(cookies.collect::<Vec<_>>().join(";"));
                    let answer = conns.callback(path, query, &cookies).await;
                    return send_conn_answer(out, answer).await;
                }
            }
            if method == "GET" && path == crate::token_exchange::PATH {
                whole(
                    out,
                    200,
                    b"text/html; charset=utf-8",
                    "<!doctype html><html><body>Busbar sign-in</body></html>",
                    &[],
                );
                return flush(out).await;
            }
            // RFC 9728 protected-resource metadata:
            // public before Authenticate, matching any mounted route's audience path suffix.
            if (method == "GET" || method == "HEAD")
                && (path == fct::WELL_KNOWN_PROTECTED_RESOURCE
                    || path.starts_with(fct::WELL_KNOWN_PROTECTED_RESOURCE_PREFIX))
            {
                let suffix = path
                    .strip_prefix(fct::WELL_KNOWN_PROTECTED_RESOURCE)
                    .unwrap_or("");
                // The plane's configured authorization servers, else the core issuer when it issues for the audience.
                let body = protected_resource_audience(&snap.servings, suffix).map(|(aud, servers)| {
                    let issuer = door.and_then(|d| d.issues_for(&aud)).filter(|_| servers.is_empty());
                    let named = servers.iter().map(String::as_str).chain(issuer);
                    let named: Vec<String> = named.map(busbar_host::errors::quote).collect();
                    format!(
                        r#"{{"resource":{},"authorization_servers":[{}],"bearer_methods_supported":["header"]}}"#,
                        busbar_host::errors::quote(&aud),
                        named.join(","),
                    )
                    // RFC 9728 s3.2: a member that names nothing is left out.
                    .replace(r#""authorization_servers":[],"#, "")
                });
                if let Some(body) = body {
                    whole(out, 200, JSON, &body, &[]);
                    return flush(out).await;
                }
            }
            // Authenticate (step 4) runs on the head, before the body cap and the route: an unverified caller is
            // told one answer whatever it asked, in the matched route's wire format where its plane renders every
            // refusal there (D_REFUSAL_ENVELOPE, [`crate::envelope`]).
            // Match the route ONCE against the generation's compiled route index.
            let auth_body = if over { &[][..] } else { &request.body };
            let servings = &snap.servings;
            let matched = servings.matched(method, path);
            let route_chain = matched.and_then(|(s, r)| {
                s.route_chains
                    .iter()
                    .find(|(id, _)| *id == r.id)
                    .map(|(_, chain)| chain.as_ref())
            });
            let mut minted_via: Option<(String, String)> = None;
            let mut ticket_auth: Option<crate::authn::Ticket> = None;
            let principal = if matched.is_some_and(|(_, r)| r.caller == p::CALLER_PUBLIC) {
                Principal::Anonymous
            } else {
                let peer_cert = request.tls_peer_cert.as_deref().unwrap_or(&[]);
                let chain = route_chain.unwrap_or(&snap.chain);
                let peer_text = if chain.has_plugin() {
                    request.peer.map(|ip| ip.to_string()).unwrap_or_default()
                } else {
                    String::new()
                };
                let head = Records::new(&request.head);
                // The door reads the head's sender constraint before any verifier; an open chain reads no credential.
                let open = matches!(chain.0.as_slice(), [crate::authn::Link::Anonymous]);
                let held = match door.filter(|_| !open) {
                    Some(door) => door.constraint(method, path, head).await,
                    None => Constraint::Unbound,
                };
                let auth_outcome = match held {
                    Constraint::Unbound => {
                        let keys = &self.keys;
                        chain
                            .authenticate_async(head, auth_body, &peer_text, peer_cert, keys)
                            .await
                    }
                    // A proven token not bound to this route's audience is the one rejected 401 (below).
                    Constraint::Proven(verified) => {
                        Self::issued(verified, matched, &mut minted_via)
                            .map_or(Outcome::Unverified { presented: true }, Outcome::Verified)
                    }
                    Constraint::Unavailable => Outcome::Unavailable,
                    Constraint::Refused(challenge) => {
                        let fields = [("www-authenticate", challenge)];
                        crate::envelope::refuse(
                            matched,
                            (method, path),
                            out,
                            (401, UNVERIFIED),
                            &fields,
                        );
                        return flush(out).await;
                    }
                };
                let auth_outcome = match auth_outcome {
                    Outcome::Unverified { presented: true } => {
                        let found = (&mut ticket_auth, &mut minted_via);
                        self.recovered(head, matched, path, door, found).await
                    }
                    judged => judged,
                };
                match auth_outcome {
                    Outcome::Verified(principal) => principal,
                    Outcome::Unverified { presented: false }
                        if matched.is_some_and(|(_, r)| r.caller == p::CALLER_ANYONE) =>
                    {
                        Principal::Anonymous
                    }
                    Outcome::Unverified { presented } => {
                        return refuse_401(matched, (method, path), out, presented).await;
                    }
                    Outcome::Challenged(ch) => {
                        answer_challenge(out, method, &ch);
                        return flush(out).await;
                    }
                    Outcome::Unavailable => {
                        crate::envelope::refuse(
                            matched,
                            (method, path),
                            out,
                            (503, VERIFIER_UNAVAILABLE),
                            &[("retry-after", b"1")],
                        );
                        return flush(out).await;
                    }
                    // A disabled key at `/auth/token` or delegate routes returns the uniform 401.
                    Outcome::Disabled
                        if (method == "POST"
                            && (path == crate::token_exchange::PATH
                                || path == crate::token_exchange::DELEGATE))
                            || (method == "DELETE" && path.starts_with(DELEGATE_PATH)) =>
                    {
                        answer_core(out, 401, UNVERIFIED, REJECTED_HDR);
                        return flush(out).await;
                    }
                    Outcome::Disabled => {
                        answer_core(out, 403, DISABLED, &[]);
                        return flush(out).await;
                    }
                }
            };
            if self.is_held(&principal) {
                answer_core(out, 403, DISABLED, &[]);
                return flush(out).await;
            }
            let key_entry = self.key_entry_for(&principal);
            let is_connect = method == "GET" && path == crate::connections::CONNECT_PATH;
            let core_ep = (method == "DELETE" && path.starts_with(DELEGATE_PATH))
                || (method == "POST"
                    && (path == crate::token_exchange::PATH
                        || path == crate::token_exchange::DELEGATE))
                || ((method == "GET" || method == "HEAD") && path == "/stats");
            let refused = if is_connect {
                matches!(&principal, Principal::Identity { facts, .. }
    if facts.live_until.is_some_and(|t| t <= crate::authn::now_s()))
            } else {
                let aud = (!core_ep)
                    .then(|| matched.and_then(|(_, r)| r.audience.as_deref()))
                    .flatten();
                Self::refused_on(&principal, key_entry.as_deref(), aud)
            };
            if refused {
                return refuse_401(matched, (method, path), out, true).await;
            }
            // Claim identity replay tokens before serving; `/auth/token` claims last after its own checks.
            let exchange = method == "POST" && path == crate::token_exchange::PATH;
            if !exchange {
                match self.keys.claim_identity(&principal).await {
                    Some(true) => {}
                    Some(false) => return refuse_401(matched, (method, path), out, true).await,
                    None => {
                        crate::envelope::refuse(
                            matched,
                            (method, path),
                            out,
                            (503, VERIFIER_UNAVAILABLE),
                            &[("retry-after", b"1")],
                        );
                        return flush(out).await;
                    }
                }
            }
            if let Principal::Identity { facts, .. } = &principal {
                if !facts.rsp_fields.is_empty() {
                    out.add_stamp_fields(&facts.rsp_fields);
                }
            }
            if let Some(rest) = path
                .strip_prefix(DELEGATE_PATH)
                .filter(|_| method == "DELETE")
            {
                match &principal {
                    Principal::Key { .. } | Principal::Delegate { .. } => {
                        let status = match rest
                            .strip_prefix('/')
                            .filter(|id| !id.is_empty() && !id.contains('/'))
                        {
                            Some(id) => match self.keys.revoke_delegate_async(&principal, id).await
                            {
                                Ok(true) => 204,
                                Ok(false) => 404,
                                Err(_) => 503,
                            },
                            None => 404,
                        };
                        crate::token_exchange::revoked(out, status);
                    }
                    Principal::Anonymous | Principal::Identity { .. } => {
                        crate::token_exchange::keyless(&principal, out);
                    }
                }
                return flush(out).await;
            }
            // `POST /auth/token` (the self-serve exchange) and `POST /auth/delegate` (the delegate mint).
            if method == "POST"
                && (path == crate::token_exchange::PATH || path == crate::token_exchange::DELEGATE)
            {
                if over {
                    answer_core(out, 413, TOO_LARGE, &[]);
                } else if path == crate::token_exchange::PATH {
                    crate::token_exchange::exchange(self, &principal, out).await;
                } else {
                    crate::token_exchange::delegate(self, &principal, &request.body, out);
                }
                return flush(out).await;
            }
            // `GET /auth/connect?id=<opaque>`: verified caller consent entry for caller-connection seats.
            if is_connect {
                let conns = self.connections.load_full();
                if matches!(
                    &principal,
                    Principal::Key { .. } | Principal::Delegate { .. }
                ) {
                    let key_aud = key_entry.as_deref().and_then(|e| e.key.audience.as_deref());
                    let admitted = match conns.as_deref() {
                        Some(conns) => conns.admits_audience(key_aud),
                        None => key_aud.is_none(),
                    };
                    if !admitted {
                        answer_core(out, 401, UNVERIFIED, REJECTED_HDR);
                        return flush(out).await;
                    }
                }
                let Some(conns) = conns.as_deref() else {
                    bare(out, 404);
                    return flush(out).await;
                };
                let query = target.split_once('?').map_or("", |(_, q)| q);
                let provider = match &principal {
                    Principal::Identity { provider, .. } => Some(provider.as_str()),
                    _ => None,
                };
                let visitor =
                    subject(&principal).map(|s| crate::connections::caller_id(provider, &s));
                let visitor = visitor.unwrap_or_default();
                return send_conn_answer(out, conns.visit(query, &visitor).await).await;
            }
            // `GET /stats`: per-lane health snapshot and group membership behind the data auth chain.
            if (method == "GET" || method == "HEAD") && path == "/stats" {
                let body = self.stats_json(&principal);
                whole(out, 200, JSON, &body, &[]);
                return flush(out).await;
            }
            if let Some((mut serving, mut route)) = matched {
                let id = self.next_request_id();
                let is_anon = ticket_auth.is_none() && matches!(principal, Principal::Anonymous);
                let grants = if let Some(ticket) = ticket_auth.as_ref() {
                    Cow::Borrowed(&ticket.grants)
                } else {
                    self.fast_grants(
                        snap,
                        &principal,
                        key_entry.as_deref(),
                        (serving, route),
                        is_anon,
                    )
                };
                // Refuse callers holding no grant on this plane before judging 413 body cap or 400 trailers,
                // while letting normal requests reach the plane to preserve protocol-native envelopes.
                if over || scan.trailer {
                    let term = serving.snapshot.term.as_str();
                    let plane_names = serving.snapshot.names();
                    let can_reach_plane = route.scope == p::SCOPE_NONE
                        || route.flags & p::ROUTE_CATALOG != 0
                        || (grants.holds(term)
                            && (plane_names.is_empty()
                                || plane_names.iter().any(|n| grants.permits(term, n))
                                || serving.snapshot.members.iter().any(|m| {
                                    grants.permits(term, &format!("{}/{}", m.provider, m.name))
                                })));
                    if !can_reach_plane {
                        crate::envelope::refuse(
                            Some((serving, route)),
                            (method, path),
                            out,
                            (403, FORBIDDEN),
                            &[],
                        );
                        return flush(out).await;
                    }
                    if over {
                        answer_core(out, 413, TOO_LARGE, &[]);
                    } else {
                        answer_core(
                            out,
                            400,
                            r#"{"error":{"code":"bad_request","message":"request trailers are not supported"}}"#,
                            &[],
                        );
                    }
                    return flush(out).await;
                }
                // Multi-plane catalog listing: select the sole granted plane or merge all granted planes' visible names.
                let mut extra_catalog: Vec<&str> = Vec::new();
                if route.flags & p::ROUTE_CATALOG != 0 {
                    let catalog_matches: Vec<(&Serving, &Route)> = servings
                        .iter()
                        .filter_map(|s| {
                            let (_, r) = s.snapshot.matched(method, path)?;
                            (r.flags & p::ROUTE_CATALOG != 0).then_some((s, r))
                        })
                        .collect();
                    if catalog_matches.len() > 1 {
                        let who = (&principal, key_entry.as_deref(), ticket_auth.as_ref(), path);
                        let granted_planes: Vec<(&Serving, &Route)> = catalog_matches
                            .iter()
                            .copied()
                            .filter(|(s, r)| {
                                let t = s.snapshot.term.as_str();
                                Self::joins((route, route_chain.is_none()), who, (*s, *r))
                                    && grants.holds(t)
                                    && s.snapshot.names().into_iter().any(|n| grants.permits(t, n))
                            })
                            .collect();
                        if let Some(&(first_s, first_r)) = granted_planes.first() {
                            serving = first_s;
                            route = first_r;
                            for &(other_s, _) in granted_planes.iter().skip(1) {
                                let t = other_s.snapshot.term.as_str();
                                for name in other_s.snapshot.names() {
                                    if grants.permits(t, name) {
                                        extra_catalog.push(name);
                                    }
                                }
                            }
                        }
                    }
                }
                let identity_key = identity_key(&principal);
                let caller = (&*grants, subject_str(&principal), extra_catalog.as_slice());
                let (key, group) = if let Some(ticket) = ticket_auth.as_ref() {
                    (ticket.key.as_deref(), ticket.group.as_deref())
                } else {
                    self.fast_meter_scope(
                        snap,
                        &principal,
                        key_entry.as_deref(),
                        identity_key.as_deref(),
                        is_anon,
                    )
                };
                let meter = crate::exchange::Meter {
                    ledger: &self.ledger,
                    key,
                    group,
                    keys: Some(&self.keys),
                    held: match &principal {
                        Principal::Key { held, .. } => Some((held, &[][..])),
                        Principal::Delegate { held, ids, .. } => Some((held, ids.as_slice())),
                        _ => None,
                    },
                    operator: false,
                    route_headers: self.route_headers.load(Ordering::Acquire),
                    minted_via: minted_via
                        .as_ref()
                        .map(|(issuer, client)| (issuer.as_str(), client.as_str())),
                    ticket_record: ticket_auth
                        .as_ref()
                        .map_or(&[][..], |t| t.record.as_slice()),
                    ticketed: ticket_auth.is_some(),
                    node: Some(self),
                    principal: Some(&principal),
                    line: None,
                    head_timeout: self.upstream_timeout_duration(),
                    cap: None,
                };
                pin!(crate::exchange::run_dyn(
                    serving,
                    route,
                    (request, scan),
                    id,
                    caller,
                    meter,
                    out.reborrow(),
                ))
                .await;
            } else {
                let allow = core_allowed(path)
                    | servings
                        .iter()
                        .fold(0, |bits, s| bits | s.snapshot.allowed(path));
                if allow == 0 {
                    answer_core(out, 404, NOT_FOUND, &[]);
                } else {
                    answer_core(
                        out,
                        405,
                        WRONG_METHOD,
                        &[("allow", allow_value(allow).as_bytes())],
                    );
                }
            }
        }
        if out.has_pending() {
            flush(out).await;
        }
    }
}

fn strip_http_scheme(url: &str) -> Option<&str> {
    url.strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
}

/// Finds a mounted route's RFC 8707 audience URL whose path suffix matches `suffix` (for RFC 9728 PRM),
/// falling back to `<public_url><suffix>` when a serving plane declaring `D_PUBLIC_URL_PATH` serves `suffix`; with
/// the serving plane's configured authorization servers.
fn protected_resource_audience<'a>(
    servings: &'a [Serving],
    suffix: &str,
) -> Option<(Cow<'a, str>, &'a [String])> {
    for serving in servings {
        for route in &serving.snapshot.routes {
            let Some(aud) = route.audience.as_deref() else {
                continue;
            };
            let Some(rest) = strip_http_scheme(aud) else {
                continue;
            };
            let path = rest.split_once('/').map_or("", |(_, p)| p);
            let expected = if path.is_empty() {
                ""
            } else {
                // `suffix` starts with `/` when non-empty.
                suffix.strip_prefix('/').unwrap_or(suffix)
            };
            if path == expected && (path.is_empty() == suffix.is_empty()) {
                return Some((Cow::Borrowed(aud), &serving.snapshot.authorization_servers));
            }
        }
    }
    let serves = |s: &&Snapshot| !suffix.is_empty() && s.routes.iter().any(|r| r.pattern == suffix);
    let mut snapshots = servings.iter().map(|s| &s.snapshot).filter(serves);
    let (base, s) = snapshots.find_map(|s| Some((s.public_url.as_deref()?, s)))?;
    let aud = format!("{}{suffix}", base.trim_end_matches('/'));
    Some((Cow::Owned(aud), &s.authorization_servers))
}

pub(crate) const REJECTED_HDR: &[(&str, &[u8])] = &[("www-authenticate", CHALLENGE_REJECTED)];

async fn refuse_401(
    matched: Option<(&Serving, &Route)>,
    req: (&str, &str),
    out: &mut DynOut<'_>,
    rejected: bool,
) {
    let challenge = challenge_for(matched, rejected);
    crate::envelope::refuse(
        matched,
        req,
        out,
        (401, UNVERIFIED),
        &[("www-authenticate", challenge.as_ref())],
    );
    flush(out).await;
}

/// RFC 9728 s5.1 `WWW-Authenticate` challenge for a 401 on `matched`: carries `resource_metadata` when the route
/// is bound to an RFC 8707 audience, and `error="invalid_token"` when a credential was presented and rejected.
fn challenge_for(matched: Option<(&Serving, &Route)>, rejected: bool) -> Cow<'static, [u8]> {
    let default = || {
        Cow::Borrowed(if rejected {
            CHALLENGE_REJECTED
        } else {
            CHALLENGE
        })
    };
    let Some((_, route)) = matched else {
        return default();
    };
    let Some(aud) = route.audience.as_deref() else {
        return default();
    };
    let Some(rest) = strip_http_scheme(aud) else {
        return default();
    };
    let scheme_len = aud.len() - rest.len();
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let origin = aud.get(..scheme_len + authority.len()).unwrap_or(aud);
    let suffix = if path.is_empty() {
        String::new()
    } else {
        format!("/{path}")
    };
    let meta = format!("{origin}{}{suffix}", fct::WELL_KNOWN_PROTECTED_RESOURCE);
    let header = if rejected {
        format!("Bearer error=\"invalid_token\", resource_metadata=\"{meta}\"")
    } else {
        format!("Bearer resource_metadata=\"{meta}\"")
    };
    Cow::Owned(header.into_bytes())
}

async fn send_conn_answer(out: &mut DynOut<'_>, ans: crate::connections::BrowserAnswer) {
    let mut fields: Vec<(&str, &[u8])> = vec![("cache-control", b"no-store")];
    if let Some(loc) = ans.location.as_deref() {
        fields.push(("location", loc.as_bytes()));
    }
    if let Some(cookie) = ans.cookie.as_deref() {
        fields.push(("set-cookie", cookie.as_bytes()));
    }
    whole(out, ans.status, TEXT, ans.body, &fields);
    // The login its cookie binds is wiped here too.
    drop([ans.location, ans.cookie].map(|text| text.map(secure::SecureString::from)));
    flush(out).await;
}

impl_one! {
    fn subject_str(principal: &Principal) -> Option<&str> { match principal { Principal::Anonymous => None, Principal::Key { id, .. } | Principal::Delegate { id, .. } => Some(id.as_str()), Principal::Identity { subject, .. }
    if subject == "anonymous" => None, Principal::Identity { subject, .. } => Some(subject.as_str()) } }
    fn subject(principal: &Principal) -> Option<String> { subject_str(principal).map(str::to_owned) }
    /// The key an identity is metered under: two identity providers may each name the same subject.
    fn identity_key(principal: &Principal) -> Option<String> { match principal { Principal::Identity { provider, subject, .. }
    if !subject.is_empty() => Some(crate::connections::caller_id(Some(provider.as_str()), subject)), _ => None } }
}

/// The text values of every `name` header in `head`.
fn head_texts<'h>(head: Records<'h>, name: &'h str) -> impl Iterator<Item = &'h str> + 'h {
    head.flatten()
        .filter(|rec| rec.tag == g::PAIR)
        .filter_map(|rec| rec.pair().ok())
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .filter_map(|(_, value)| std::str::from_utf8(value).ok())
}

/// Extracts the raw token from an `Authorization: Bearer <token>` header in `head`.
fn bearer_token(head: Records<'_>) -> Option<&str> {
    head_texts(head, "authorization")
        .next()
        .map(str::trim)
        .and_then(|value| {
            let (scheme, rest) = value.split_once(char::is_whitespace)?;
            scheme
                .eq_ignore_ascii_case("bearer")
                .then(|| rest.trim())
                .filter(|t| !t.is_empty())
        })
}

/// Allowed HTTP method bitmask for core-owned data-listener paths (for verified 405 answers).
fn core_allowed(path: &str) -> u32 {
    use busbar_plugin_sdk::codes::route::{METHOD_DELETE, METHOD_GET, METHOD_HEAD, METHOD_POST};
    match path {
        "/healthz" | "/livez" | "/readyz" | "/stats" => METHOD_GET | METHOD_HEAD,
        p if p == crate::connections::CONNECT_PATH => METHOD_GET,
        p if p == crate::token_exchange::PATH => METHOD_GET | METHOD_POST,
        p if p == crate::token_exchange::DELEGATE => METHOD_POST,
        p if p
            .strip_prefix(DELEGATE_PATH)
            .is_some_and(|rest| rest.starts_with('/')) =>
        {
            METHOD_DELETE
        }
        _ => 0,
    }
}

impl_one! {
    /// The metering group of a principal of `member` holding `roles`: the first in role order that a binding granting it states.
    /// One granted by a named role is judged by those bindings alone, so `*`'s group is never its own.
    fn bound_group<'a>( (bindings, groups): (&[RoleGrant], &'a [(String, String, String)]), member: &str, roles: &[String], ) -> Option<&'a str> { let granting = granting(bindings, member, roles); granting.into_iter().find_map(|(_, role, _)| { let row = groups.iter().find(|(m, r, _)| m == member && r == role); row.map(|(_, _, group)| group.as_str()) }) }
}

/// The `allow` value of METHOD_* bits: the methods they hold, in the vocabulary's order.
fn allow_value(methods: u32) -> String {
    let names = [
        "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
    ];
    let held: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|(at, _)| methods & (1 << at) != 0)
        .map(|(_, name)| *name)
        .collect();
    held.join(", ")
}

/// Writes what the answer holds; a failure is logged.
async fn flush(out: &mut DynOut<'_>) {
    if let Err(why) = out.flush().await {
        warn(&why);
    }
}

/// Object-safe synchronous portion of [`Respond`] (used by [`DynOut`] to collapse monomorphizations).
pub(crate) trait SyncRespond {
    fn emit(&self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String>;
    impl_one! {
        fn emit_stamped(&self, pieces: u32, arg: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { let _ = head_stamped; self.emit(pieces, arg, parts) }
        fn with_security_policy(&self, f: &mut dyn FnMut(Option<&str>, bool)) { f(None, false); }
        fn hold(&self, _msg: Msg) {} fn held(&self) -> Option<Msg> { None }
        fn is_gone(&self) -> bool { false }
    }
    fn cut(&self);
    fn waited(&self, upstream: Duration);
    fn upgrade(&self) -> bool;
    fn has_pending(&self) -> bool;
    fn close(&self, reason: u32);
    fn set_stamp(&self, stamp: crate::authn::Stamp) {
        let _ = stamp;
    }
    fn add_stamp_fields(&self, fields: &[(Box<str>, Vec<u8>)]) {
        let _ = fields;
    }
}

/// Handshake slot between the single non-generic pipeline/exchange future and the stack-pinned [`drive_loop`].
#[derive(Default)]
pub(crate) enum AsyncState {
    #[default]
    Idle,
    WantFlush,
    InFlightFlush,
    FlushDone(Result<(), String>),
    WantMessage,
    InFlightMessage,
    MessageDone(Msg),
    WantCancelled,
    InFlightCancelled,
    CancelledDone,
    Cancel,
}

/// Concrete, non-generic [`Respond`] facade erasing concrete responder types with zero per-chunk boxed futures.
pub(crate) struct DynOut<'a> {
    sync: &'a dyn SyncRespond,
    state: &'a Cell<AsyncState>,
}

impl<'a> DynOut<'a> {
    impl_one! {
        pub(crate) fn new(sync: &'a dyn SyncRespond, state: &'a Cell<AsyncState>) -> Self { Self { sync, state } }
        pub(crate) fn reborrow(&mut self) -> DynOut<'_> { DynOut { sync: self.sync, state: self.state } }
        pub(crate) fn with_security_policy(&self, f: &mut dyn FnMut(Option<&str>, bool)) { self.sync.with_security_policy(f); }
        pub(crate) fn emit_stamped(&mut self, pieces: u32, arg: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { self.sync.emit_stamped(pieces, arg, parts, head_stamped) }
        fn set_stamp(&mut self, stamp: crate::authn::Stamp) { self.sync.set_stamp(stamp); }
        fn add_stamp_fields(&mut self, fields: &[(Box<str>, Vec<u8>)]) { self.sync.add_stamp_fields(fields); }
        /// Whether the caller has left, as far as its connection shows without a write to it.
        pub(crate) fn is_gone(&self) -> bool { self.sync.is_gone() }
        /// Synchronizes cancellation with [`drive_loop`] after a `select!`/`timeout` drops a pending `flush`/`message` future.
        pub(crate) async fn cancel_sync(&self) { std::future::poll_fn(|_| match self.state.replace(AsyncState::Idle) { AsyncState::Cancel => { self.state.set(AsyncState::Cancel); Poll::Pending } other => { self.state.set(other); Poll::Ready(()) } }).await; }
    }
}

struct DynFlush<'a> {
    state: &'a Cell<AsyncState>,
    active: bool,
}

impl Future for DynFlush<'_> {
    type Output = Result<(), String>;

    impl_one! {
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> { if !self.active { self.state.set(AsyncState::WantFlush); self.active = true; return Poll::Pending; } match self.state.replace(AsyncState::Idle) { AsyncState::FlushDone(res) => { self.active = false; Poll::Ready(res) } other => { self.state.set(other); Poll::Pending } } }
    }
}

impl Drop for DynFlush<'_> {
    impl_one! {
        fn drop(&mut self) { if !self.active { return; } match self.state.replace(AsyncState::Idle) { AsyncState::InFlightFlush => self.state.set(AsyncState::Cancel), AsyncState::WantFlush | AsyncState::FlushDone(_) | AsyncState::Idle => {} other => self.state.set(other) } }
    }
}

struct DynMessage<'a> {
    sync: &'a dyn SyncRespond,
    state: &'a Cell<AsyncState>,
    active: bool,
}

impl Future for DynMessage<'_> {
    type Output = Msg;

    impl_one! {
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> { if !self.active { if let Some(msg) = self.sync.held() { return Poll::Ready(msg); } self.state.set(AsyncState::WantMessage); self.active = true; return Poll::Pending; } match self.state.replace(AsyncState::Idle) { AsyncState::MessageDone(msg) => { self.active = false; Poll::Ready(msg) } other => { self.state.set(other); Poll::Pending } } }
    }
}

impl Drop for DynMessage<'_> {
    impl_one! {
        fn drop(&mut self) { if !self.active { return; } match self.state.replace(AsyncState::Idle) { AsyncState::InFlightMessage => self.state.set(AsyncState::Cancel), AsyncState::MessageDone(msg) => self.sync.hold(msg), AsyncState::WantMessage | AsyncState::Idle => {} other => self.state.set(other) } }
    }
}

struct DynCancelled<'a> {
    state: &'a Cell<AsyncState>,
    active: bool,
}

impl Future for DynCancelled<'_> {
    type Output = ();

    impl_one! {
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> { if !self.active { self.state.set(AsyncState::WantCancelled); self.active = true; return Poll::Pending; } match self.state.replace(AsyncState::Idle) { AsyncState::CancelledDone => { self.active = false; Poll::Ready(()) } other => { self.state.set(other); Poll::Pending } } }
    }
}

impl Drop for DynCancelled<'_> {
    impl_one! {
        fn drop(&mut self) { if !self.active { return; } match self.state.replace(AsyncState::Idle) { AsyncState::InFlightCancelled => self.state.set(AsyncState::Cancel), AsyncState::WantCancelled | AsyncState::CancelledDone | AsyncState::Idle => {} other => self.state.set(other) } }
    }
}

impl Respond for DynOut<'_> {
    impl_one! {
        fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> { self.sync.emit(pieces, arg, parts) }
        fn emit_stamped(&mut self, pieces: u32, arg: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { self.sync.emit_stamped(pieces, arg, parts, head_stamped) }
        fn flush(&mut self) -> impl Future<Output = Result<(), String>> { DynFlush { state: self.state, active: false } }
        fn cut(&mut self) { self.sync.cut(); }
        fn waited(&mut self, upstream: Duration) { self.sync.waited(upstream); }
        fn upgrade(&mut self) -> bool { self.sync.upgrade() }
        fn message(&mut self) -> impl Future<Output = Msg> { DynMessage { sync: self.sync, state: self.state, active: false } }
        fn cancelled(&mut self) -> impl Future<Output = ()> { DynCancelled { state: self.state, active: false } }
        fn has_pending(&self) -> bool { self.sync.has_pending() }
        fn close(&mut self, reason: u32) { self.sync.close(reason); }
    }
}

impl<R: Respond> SyncRespond for RefCell<Wrapped<'_, R>> {
    impl_one! {
        fn emit(&self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> { self.borrow_mut().emit(pieces, arg, parts) }
        fn emit_stamped(&self, pieces: u32, arg: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { self.borrow_mut().emit_stamped(pieces, arg, parts, head_stamped) }
        fn with_security_policy(&self, f: &mut dyn FnMut(Option<&str>, bool)) { let b = self.borrow(); if let Some(r) = b.out.as_deref() { let (h, n) = r.security_policy(); f(h, n); } else { f(None, false); } }
        fn cut(&self) { self.borrow_mut().cut(); }
        fn waited(&self, upstream: Duration) { self.borrow_mut().waited(upstream); }
        fn upgrade(&self) -> bool { self.borrow_mut().upgrade() }
        fn has_pending(&self) -> bool { self.borrow().has_pending() }
        fn is_gone(&self) -> bool { self.borrow().out.as_deref().is_some_and(Respond::is_gone) }
        fn close(&self, reason: u32) { self.borrow_mut().close(reason); }
        fn set_stamp(&self, stamp: crate::authn::Stamp) { self.borrow_mut().stamp = Some(stamp); }
        fn add_stamp_fields(&self, fields: &[(Box<str>, Vec<u8>)]) {
            self.borrow_mut()
                .stamp
                .get_or_insert_with(crate::authn::Stamp::default)
                .push_fields(fields);
        }
        fn hold(&self, msg: Msg) { self.borrow_mut().held = Some(msg); } fn held(&self) -> Option<Msg> { self.borrow_mut().held.take() }
    }
}

/// Poll the operation first, then let the caller observe cancellation on subsequent polls.
async fn poll_op<T>(
    op: impl Future<Output = T>,
    done: impl Fn(T) -> AsyncState,
    inner: &mut Pin<&mut dyn Future<Output = ()>>,
    state: &Cell<AsyncState>,
) -> Option<AsyncState> {
    let mut op = std::pin::pin!(op);
    let mut first = true;
    std::future::poll_fn(|cx| {
        if let Poll::Ready(val) = op.as_mut().poll(cx) {
            return Poll::Ready(Some(done(val)));
        }
        if std::mem::replace(&mut first, false) {
            return Poll::Pending;
        }
        if inner.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        match state.replace(AsyncState::Idle) {
            AsyncState::Cancel => Poll::Ready(Some(AsyncState::Idle)),
            other => {
                state.set(other);
                Poll::Pending
            }
        }
    })
    .await
}

impl_one! {
    /// Drives one non-generic pipeline/exchange future against a concrete responder.
    pub(crate) async fn drive_loop<R: Respond>( cell: &RefCell<Wrapped<'_, R>>, state: &Cell<AsyncState>, mut inner: Pin<&mut dyn Future<Output = ()>>, ) { loop { let step = std::future::poll_fn(|cx| { if inner.as_mut().poll(cx).is_ready() { return Poll::Ready(None); } match state.replace(AsyncState::Idle) { AsyncState::WantFlush => Poll::Ready(Some(AsyncState::InFlightFlush)), AsyncState::WantMessage => Poll::Ready(Some(AsyncState::InFlightMessage)), AsyncState::WantCancelled => Poll::Ready(Some(AsyncState::InFlightCancelled)), other => { state.set(other); Poll::Pending } } }) .await; let Some(step) = step else { return };   let out = cell.borrow_mut().out.take().expect("responder available"); let is_flush = matches!(step, AsyncState::InFlightFlush); let is_cancelled = matches!(step, AsyncState::InFlightCancelled); state.set(step); let result = if is_flush { poll_op(out.flush(), AsyncState::FlushDone, &mut inner, state).await } else if is_cancelled { poll_op( out.cancelled(), |()| AsyncState::CancelledDone, &mut inner, state, ) .await } else { poll_op(out.message(), AsyncState::MessageDone, &mut inner, state).await }; cell.borrow_mut().out = Some(out); match result { Some(next) => state.set(next), None => return, } } }
}

// Wraps a responder to stamp `D_RESPONDER` headers and/or `Server-Timing: busbar;dur=<ms>` (excluding upstream RTT) on `E_HEAD`.
pub(crate) struct Wrapped<'o, R: Respond> {
    out: Option<&'o mut R>,
    timing: Option<(Instant, Duration)>,
    stamp: Option<crate::authn::Stamp>,
    /// A client message received for a `message` future that was dropped before it took it: the next one's.
    held: Option<Msg>,
}

impl<'o, R: Respond> Wrapped<'o, R> {
    impl_one! {
        pub(crate) fn new(out: &'o mut R, timing: Option<(Instant, Duration)>) -> Self { Self { out: Some(out), timing, stamp: None, held: None } }
        fn responder(&mut self) -> &mut R { self.out.as_deref_mut().expect("responder available") }
    }
}

/// Adds each comma-separated token of `raw` to `vary`, once (case-insensitive).
fn push_vary(vary: &mut Vec<String>, raw: &[u8]) {
    let Ok(text) = std::str::from_utf8(raw) else {
        return;
    };
    for tok in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !vary.iter().any(|e| e.eq_ignore_ascii_case(tok)) {
            vary.push(tok.to_owned());
        }
    }
}

/// `head` restated with the responders' fields: a responder's field replaces the answer's own of that name (an
/// `access-control-*` field no responder stamps stays), its `vary` merges with the answer's; `None` when there is
/// nothing to stamp or the answer switches protocols (101).
fn stamp_head_bytes(head: &[u8], stamp: &crate::authn::Stamp) -> Result<Option<Reply>, String> {
    let fields: Vec<(&str, &[u8])> = stamp.fields().collect();
    if fields.is_empty()
        || Records::new(head)
            .flatten()
            .any(|r| r.tag == g::H_STATUS && r.pod::<U32Rec>().ok().is_some_and(|c| c.value == 101))
    {
        return Ok(None);
    }
    let (mut vary_add, mut other) = (Vec::new(), Vec::new());
    for (n, v) in fields {
        if n.eq_ignore_ascii_case("vary") {
            vary_add.push(v);
        } else {
            other.push((n, v));
        }
    }
    // One block for the head and what the responders add: growing it would copy and wipe it each time.
    let (mut out_head, mut vary) = (Reply::with_capacity(head.len() + 512), Vec::new());
    let fit = |_| "a client head does not fit".to_owned();
    for rec in Records::new(head).flatten() {
        if rec.tag != g::PAIR {
            out_head.put(rec.tag, rec.body).map_err(fit)?;
            continue;
        }
        let Ok((n, v)) = rec.pair() else { continue };
        if n.eq_ignore_ascii_case("vary") && !vary_add.is_empty() {
            push_vary(&mut vary, v);
            continue;
        }
        // Only the fields the responders stamp replace the upstream's own.
        if other.iter().any(|(s, _)| s.eq_ignore_ascii_case(n)) {
            continue;
        }
        out_head.put_pair(g::PAIR, n, v).map_err(fit)?;
    }
    for v in vary_add {
        push_vary(&mut vary, v);
    }
    if !vary.is_empty() {
        out_head
            .put_pair(g::PAIR, "vary", vary.join(", ").as_bytes())
            .map_err(fit)?;
    }
    for (n, v) in other {
        out_head.put_pair(g::PAIR, n, v).map_err(fit)?;
    }
    Ok(Some(out_head))
}

impl_one! {
    /// Applies optional responder field stamping and `Server-Timing` onto `head` in one non-generic pass.
    fn decorate_head(head: &[u8], timing: Option<(Instant, Duration)>, stamp: Option<&crate::authn::Stamp>) -> Result<Option<secure::SecureVec>, String> { let mut buf = match stamp.map(|s| stamp_head_bytes(head, s)).transpose()? { Some(Some(b)) => Some(b.into_secure()), _ => None }; if let Some((start, upstream)) = timing { use std::io::Write as _; let micros = start.elapsed().saturating_sub(upstream).as_micros().max(1); let mut val_buf = [0u8; 48]; let val_len = { let mut cur = std::io::Cursor::new(&mut val_buf[..]); let _ = write!(cur, "busbar;dur={}.{:03}", micros / 1000, micros % 1000); usize::try_from(cur.position()).unwrap_or(val_buf.len()) }; let mut field_buf = [0u8; 96]; let mut field = Fixed::new(&mut field_buf); field.put_pair(g::PAIR, "server-timing", &val_buf[..val_len]).map_err(|_| "a client head does not fit".to_owned())?; let target = buf.get_or_insert_with(|| { let mut v = secure::SecureVec::with_capacity(head.len() + field.len()).unwrap_or_default(); v.extend_from_slice(head); v }); target.extend_from_slice(field.as_bytes()); } Ok(buf) }
}

impl<R: Respond> Respond for Wrapped<'_, R> {
    impl_one! {
        fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> { self.emit_stamped(pieces, arg, parts, false) }
        fn emit_stamped(&mut self, pieces: u32, arg: u32, parts: &[&[u8]], head_stamped: bool) -> Result<(), String> { if self.timing.is_none() && self.stamp.is_none() { return self.responder().emit_stamped(pieces, arg, parts, head_stamped); } let Some((head, rest)) = parts.split_first().filter(|_| pieces & t::E_HEAD != 0) else { return self.responder().emit_stamped(pieces, arg, parts, head_stamped); }; let Some(stamped) = decorate_head(head, self.timing, self.stamp.as_ref())? else { return self.responder().emit_stamped(pieces, arg, parts, head_stamped); }; if parts.len() <= 4 { let mut stack = [&[][..]; 4]; stack[0] = stamped.as_slice(); stack[1..parts.len()].copy_from_slice(rest); return self.responder().emit_stamped(pieces, arg, &stack[..parts.len()], head_stamped); } let mut all = Vec::with_capacity(parts.len()); all.push(stamped.as_slice()); all.extend_from_slice(rest); self.responder().emit_stamped(pieces, arg, &all, head_stamped) }
        fn has_pending(&self) -> bool { self.out.as_deref().expect("responder available").has_pending() }
        fn cut(&mut self) { self.responder().cut(); }
        fn upgrade(&mut self) -> bool { self.responder().upgrade() }
        fn close(&mut self, reason: u32) { self.responder().close(reason); }
        fn waited(&mut self, upstream: Duration) { if let Some((_, u)) = &mut self.timing { *u += upstream; } self.responder().waited(upstream); }
    }

    async fn flush(&mut self) -> Result<(), String> {
        self.responder().flush().await
    }
}

/// One emitted response frame captured from a plane admin verb.
type EmittedChunk = (u32, u32, Vec<secure::SecureVec>);

// Buffers a plane admin verb's emitted response so non-503 5xx answers can be wrapped in core's error envelope.
#[derive(Default)]
struct AdminCapture {
    status: u16,
    body: secure::SecureVec,
    chunks: Vec<EmittedChunk>,
    cut: bool,
}

/// One emitted frame's status (the last `H_STATUS` its head carries) and its body piece.
pub(crate) fn emitted<'a>(pieces: u32, parts: &[&'a [u8]]) -> (Option<u16>, Option<&'a [u8]>) {
    let at = usize::from(pieces & t::E_HEAD != 0);
    let status = parts.first().filter(|_| at == 1).and_then(|head| {
        Records::new(head)
            .flatten()
            .filter(|r| r.tag == g::H_STATUS)
            .filter_map(|r| r.pod::<U32Rec>().ok())
            .last()
    });
    let body = parts.get(at).filter(|_| pieces & t::E_BODY != 0).copied();
    (status.map(|c| u16::try_from(c.value).unwrap_or(500)), body)
}

impl Respond for AdminCapture {
    fn emit(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let (status, body) = emitted(pieces, parts);
        self.status = status.unwrap_or(self.status);
        self.body.extend_from_slice(body.unwrap_or_default());
        self.chunks.push((
            pieces,
            arg,
            parts.iter().map(|part| (*part).into()).collect(),
        ));
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }

    impl_one! { fn cut(&mut self) { self.cut = true; } }
}

pub(crate) fn warn(line: &str) {
    busbar_host::say!(2, " WARN busbar: {line}");
}

impl_one! {
    trait EmitCut { fn emit_raw(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String>; fn cut_raw(&mut self); }
    impl<R: Respond> EmitCut for R { fn emit_raw(&mut self, pieces: u32, arg: u32, parts: &[&[u8]]) -> Result<(), String> { self.emit(pieces, arg, parts) } fn cut_raw(&mut self) { self.cut(); } }
    pub(crate) fn answer_core<R: Respond>(out: &mut R, status: u16, body: &str, extra: &[(&str, &[u8])]) { whole_bytes_dyn(out, status, JSON, body.as_bytes(), extra); }
    pub(crate) fn bare<R: Respond>(out: &mut R, status: u16) { bare_dyn(out, status); }
    /// Emits a complete response (chunked at `PIECE` bytes when larger).
    pub fn whole<R: Respond>(out: &mut R, status: u16, kind: &[u8], body: &str, extra: &[(&str, &[u8])]) { whole_bytes_dyn(out, status, kind, body.as_bytes(), extra); }
    /// Writes a complete response with arbitrary body bytes (e.g. structured auth challenge refusal).
    pub(crate) fn whole_bytes<R: Respond>(out: &mut R, status: u16, kind: &[u8], body: &[u8], extra: &[(&str, &[u8])]) { whole_bytes_dyn(out, status, kind, body, extra); }
    /// Writes a structured auth challenge refusal (`CHALLENGE_STATUS`, validated `CHALLENGE_FIELD*`, optional `CHALLENGE_BODY`).
    pub(crate) fn answer_challenge<R: Respond>(out: &mut R, method: &str, ch: &busbar_plugin_sdk::host_side::codec::auth::ChallengeRefusal) { let (mut kind, mut fields) = (JSON, Vec::with_capacity(ch.fields.len())); for (n, v) in &ch.fields { if n.eq_ignore_ascii_case("content-type") { kind = v.as_slice(); } else { fields.push((n.as_ref(), v.as_slice())); } } let body: &[u8] = if method.eq_ignore_ascii_case("HEAD") { &[] } else { ch.body.as_deref().unwrap_or(UNVERIFIED.as_bytes()) }; whole_bytes(out, ch.status, kind, body, &fields); }
    fn whole_bytes_dyn(out: &mut dyn EmitCut, status: u16, kind: &[u8], body: &[u8], extra: &[(&str, &[u8])]) { let mut head = Reply::new(); let length = itoa(body.len()); let status = U32Rec { value: u32::from(status), _r: 0 }; let mut wrote = head.put_pod(g::H_STATUS, &status).and_then(|()| head.put_pair(g::PAIR, "content-type", kind)).and_then(|()| head.put_pair(g::PAIR, "content-length", length.text())); for (name, value) in extra { wrote = wrote.and_then(|()| head.put_pair(g::PAIR, name, value)); } let sent = wrote.map_err(|_| "a core answer does not fit".to_owned()).and_then(|()| { if body.len() <= PIECE { return out.emit_raw(t::E_HEAD | t::E_BODY | t::E_END, 0, &[head.as_bytes(), body, &[]]); } out.emit_raw(t::E_HEAD, 0, &[head.as_bytes()])?; for piece in body.chunks(PIECE) { out.emit_raw(t::E_BODY, 0, &[piece])?; } out.emit_raw(t::E_END, 0, &[&[]]) }); if let Err(why) = sent { warn(&why); out.cut_raw(); } }
}

fn bare_dyn(out: &mut dyn EmitCut, status: u16) {
    let mut head = Reply::new();
    let code = U32Rec {
        value: u32::from(status),
        _r: 0,
    };
    let mut wrote = head.put_pod(g::H_STATUS, &code);
    if status != 204 {
        wrote = wrote.and_then(|()| head.put_pair(g::PAIR, "content-length", b"0"));
    }
    let sent = wrote
        .map_err(|_| "a core answer does not fit".to_owned())
        .and_then(|()| out.emit_raw(t::E_HEAD | t::E_END, 0, &[head.as_bytes(), &[]]));
    if let Err(why) = sent {
        warn(&why);
        out.cut_raw();
    }
}

/// A decimal length, on the stack.
struct Digits([u8; 20], usize);

impl Digits {
    impl_one! { fn text(&self) -> &[u8] { self.0.get(self.1..).unwrap_or_default() } }
}

fn itoa(mut n: usize) -> Digits {
    let mut digits = Digits([0; 20], 20);
    loop {
        digits.1 -= 1;
        if let Some(d) = digits.0.get_mut(digits.1) {
            *d = b'0' + (n % 10) as u8;
        }
        n /= 10;
        if n == 0 || digits.1 == 0 {
            return digits;
        }
    }
}

/// A generation's kept trust rows, read before it is published ([`Node::stage_trust`]), and the decision epochs of
/// each book in force at the read, by plane root term.
#[derive(Debug, Default)]
pub struct StagedTrust {
    rows: Vec<(Vec<u8>, Vec<u8>)>,
    read_at: Vec<(String, std::collections::BTreeMap<String, u64>)>,
}

impl StagedTrust {
    impl_one! {
        /// The decision epochs read for plane `term`'s book (none: a plane the read did not know).
        fn read_at(&self, term: &str) -> &std::collections::BTreeMap<String, u64> { static NONE: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new(); self.read_at.iter().find(|(at, _)| at == term).map_or(&NONE, |(_, epochs)| epochs) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_breaker_trips_on_three_and_recovers_after_a_success() {
        let lane = LaneStats::default();
        let until = || lane.cooldown_until_ms.load(Ordering::Acquire);
        for _ in 0..2 {
            lane.record_with_retry_after(false, busbar_config::BREAKER, 100, None, 86_400);
        }
        assert_eq!(until(), 0);
        lane.record_with_retry_after(false, busbar_config::BREAKER, 100, None, 86_400);
        assert_eq!(until(), 15_100);
        lane.record_with_retry_after(false, busbar_config::BREAKER, 200, None, 86_400);
        assert_eq!(until(), 15_100);
        lane.record_with_retry_after(false, busbar_config::BREAKER, 15_100, None, 86_400);
        assert_eq!(until(), 45_100);
        lane.recover();
        assert_eq!(until(), 0);
        assert_eq!(lane.streak.load(Ordering::Acquire), 0);
        assert_eq!(lane.benched.load(Ordering::Acquire), 0);
        assert_eq!(lane.trips.load(Ordering::Acquire), 2);
    }

    /// A lane the default breaker tripped at 100 ms: benched until 15 100 ms.
    fn tripped() -> LaneStats {
        let lane = LaneStats::default();
        for _ in 0..3 {
            let lease = lane.enter(None, 100).expect("a closed breaker admits");
            assert!(!lease.probe);
            lease.settle(false, busbar_config::BREAKER, 100);
        }
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);
        lane
    }

    #[test]
    fn max_concurrent_refuses_entry_past_the_cap_and_admits_again_after_leave() {
        let lane = LaneStats::default();
        let first = lane.enter(Some(2), 100).expect("first");
        let second = lane.enter(Some(2), 100).expect("second");
        assert!(!lane.has_room(Some(2)));
        assert!(lane.enter(Some(2), 100).is_none(), "the cap is hard");
        assert_eq!(lane.hot.inflight.load(Ordering::Acquire), 2);
        first.settle(true, busbar_config::BREAKER, 100);
        assert!(lane.has_room(Some(2)));
        let third = lane.enter(Some(2), 100).expect("a settled slot is free");
        drop(second);
        drop(third);
        assert_eq!(lane.hot.inflight.load(Ordering::Acquire), 0);
        assert!(lane.enter(Some(0), 100).is_none(), "0 admits none");
        assert!(lane.enter(None, 100).is_some());
    }

    #[test]
    fn max_concurrent_holds_under_concurrent_entry() {
        let (lane, gate) = (LaneStats::default(), std::sync::Barrier::new(16));
        let leases: Vec<_> = std::thread::scope(|s| {
            let enter = || {
                gate.wait();
                lane.enter(Some(3), 100)
            };
            let threads: Vec<_> = (0..16).map(|_| s.spawn(enter)).collect();
            threads
                .into_iter()
                .filter_map(|t| t.join().expect("join"))
                .collect()
        });
        assert_eq!(leases.len(), 3);
        assert_eq!(lane.hot.inflight.load(Ordering::Acquire), 3);
    }

    #[test]
    fn a_lane_past_its_cooldown_admits_exactly_one_probe_until_it_settles() {
        let (lane, gate) = (tripped(), std::sync::Barrier::new(16));
        assert!(lane.enter(None, 15_099).is_none(), "still cooling");
        let mut leases: Vec<_> = std::thread::scope(|s| {
            let enter = || {
                gate.wait();
                lane.enter(None, 15_100)
            };
            let threads: Vec<_> = (0..16).map(|_| s.spawn(enter)).collect();
            threads
                .into_iter()
                .filter_map(|t| t.join().expect("join"))
                .collect()
        });
        assert_eq!(leases.len(), 1, "one probe, no thundering herd");
        assert!(!lane.admits(15_100));
        let probe = leases.pop().expect("the probe");
        assert!(probe.probe);
        probe.settle(true, busbar_config::BREAKER, 15_200);
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 0);
        assert_eq!(lane.benched.load(Ordering::Acquire), 0);
        assert!(!lane.probing.load(Ordering::Acquire));
        let (a, b) = (lane.enter(None, 15_200), lane.enter(None, 15_200));
        assert!(a.is_some_and(|l| !l.probe) && b.is_some_and(|l| !l.probe));
    }

    #[test]
    fn a_failed_probe_benches_the_lane_again_for_twice_as_long_and_frees_the_probe() {
        let lane = tripped();
        let probe = lane.enter(None, 15_100).expect("the probe");
        probe.settle(false, busbar_config::BREAKER, 15_100);
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 45_100);
        assert_eq!(lane.trips.load(Ordering::Acquire), 2);
        assert_eq!(lane.trip_gen.load(Ordering::Acquire), 2);
        assert!(!lane.probing.load(Ordering::Acquire));
        assert_eq!(lane.hot.inflight.load(Ordering::Acquire), 0);
        assert!(lane.enter(None, 45_099).is_none());
        assert!(lane.enter(None, 45_100).is_some_and(|l| l.probe));
    }

    #[test]
    fn a_probe_that_ends_neutral_frees_the_probe_and_moves_no_breaker() {
        let lane = tripped();
        let probe = lane.enter(None, 15_100).expect("the probe");
        assert!(lane.enter(None, 15_100).is_none());
        drop(probe);
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);
        assert_eq!(lane.benched.load(Ordering::Acquire), 1);
        assert_eq!(lane.trips.load(Ordering::Acquire), 1);
        assert!(lane.enter(None, 15_100).is_some_and(|l| l.probe));
    }

    #[test]
    fn a_probe_refused_by_the_cap_frees_the_probe() {
        let lane = LaneStats::default();
        let slow = lane.enter(Some(4), 100).expect("enters before the trip");
        for _ in 0..3 {
            let lease = lane.enter(Some(4), 100).expect("closed");
            lease.settle(false, busbar_config::BREAKER, 100);
        }
        assert!(lane.enter(Some(1), 15_100).is_none(), "the slot is held");
        assert!(!lane.probing.load(Ordering::Acquire));
        drop(slow);
        assert!(lane.enter(Some(1), 15_100).is_some_and(|l| l.probe));
    }

    #[test]
    fn an_outcome_from_before_the_trip_neither_closes_nor_extends_it() {
        let lane = LaneStats::default();
        let [late_ok, late_err] = [(); 2].map(|()| lane.enter(None, 100).expect("closed"));
        for _ in 0..3 {
            let lease = lane.enter(None, 100).expect("closed");
            lease.settle(false, busbar_config::BREAKER, 100);
        }
        late_ok.settle(true, busbar_config::BREAKER, 200);
        assert_eq!(lane.hot.total_ok(), 1, "it still counts as served");
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);
        assert_eq!(lane.benched.load(Ordering::Acquire), 1);
        assert_eq!(lane.streak.load(Ordering::Acquire), 3);
        assert!(lane.enter(None, 200).is_none(), "the lane stays benched");
        // Past the cooldown, a late failure must not bench the lane again under its probe.
        let probe = lane.enter(None, 15_100).expect("the probe");
        late_err.settle(false, busbar_config::BREAKER, 15_100);
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 15_100);
        assert_eq!(lane.err.load(Ordering::Acquire), 4);
        assert!(lane.probing.load(Ordering::Acquire));
        probe.settle(true, busbar_config::BREAKER, 15_200);
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 0);
    }

    #[test]
    fn a_probe_outlived_by_a_recovery_is_an_ordinary_attempt() {
        let lane = tripped();
        let probe = lane.enter(None, 15_100).expect("the probe");
        // An active health probe closes the breaker while the half-open attempt is still in flight.
        lane.recover();
        assert!(!lane.probing.load(Ordering::Acquire));
        probe.settle(false, busbar_config::BREAKER, 15_200);
        assert_eq!(lane.cooldown_until_ms.load(Ordering::Acquire), 0);
        assert_eq!(lane.streak.load(Ordering::Acquire), 1);
    }

    #[test]
    fn the_probes_answer_as_rc1s() {
        let node = Node::default();
        assert_eq!(node.probe("GET", "/livez"), Some((200, "ok")));
        assert_eq!(node.probe("GET", "/healthz"), Some((200, "ok")));
        assert_eq!(node.probe("GET", "/readyz"), Some((200, "ok")));
        node.stop();
        assert_eq!(node.probe("GET", "/livez"), Some((200, "ok")));
        assert_eq!(node.probe("GET", "/healthz"), Some((503, "draining")));
        assert_eq!(node.probe("HEAD", "/readyz"), Some((503, "not ready")));
    }

    #[test]
    fn any_other_request_is_no_probe() {
        assert_eq!(Node::default().probe("POST", "/healthz"), None);
        assert_eq!(Node::default().probe("GET", "/v1/models"), None);
    }

    #[test]
    fn the_inbound_cap_sheds_past_its_count_and_frees_on_drop() {
        let inflight = AtomicUsize::new(INBOUND_MAX - 1);
        let first = Admitted::enter(&inflight, INBOUND_MAX);
        assert!(first.is_some());
        assert!(Admitted::enter(&inflight, INBOUND_MAX).is_none());
        drop(first);
        assert_eq!(inflight.load(Ordering::Acquire), INBOUND_MAX - 1);
    }

    #[test]
    fn a_length_is_its_decimal_text() {
        assert_eq!(itoa(0).text(), b"0");
        assert_eq!(itoa(413).text(), b"413");
        assert_eq!(itoa(usize::MAX).text(), usize::MAX.to_string().as_bytes());
    }

    #[test]
    fn compiled_router_matches_literal_param_wildcard_and_ties() {
        use busbar_plugin_sdk::codes::route::{METHOD_GET, METHOD_POST};
        let mk = |id: u32, methods: u32, pattern: &str| Route {
            id,
            methods,
            pattern: pattern.to_owned(),
            ..Route::default()
        };
        let s0 = vec![
            mk(1, METHOD_POST, "/v1/chat/completions"),
            mk(2, METHOD_GET, "/v1/items/{id}"),
            mk(3, METHOD_GET, "/v1/items/special"),
            mk(4, METHOD_GET, "/wild/{*rest}"),
            mk(5, METHOD_GET, "/wild"),
            mk(6, METHOD_GET, "/bad/{*mid}/tail"),
            mk(7, METHOD_GET, "/"),
        ];
        let s1 = vec![
            mk(10, METHOD_POST, "/v1/chat/completions/"),
            mk(11, METHOD_GET, "/v1/items/{id}/meta"),
        ];
        let router = CompiledRouter::from_route_slices([s0.as_slice(), s1.as_slice()].into_iter());

        // Exact literal hit + non-canonical normalization + earlier serving tie-break.
        assert_eq!(router.matched("POST", "/v1/chat/completions"), Some((0, 0)));
        assert_eq!(
            router.matched("POST", "//v1//chat/completions/"),
            Some((0, 0))
        );
        assert_eq!(router.matched("GET", "/v1/chat/completions"), None);
        assert_eq!(router.matched("GET", "/"), Some((0, 6)));
        assert_eq!(router.matched("GET", "///"), Some((0, 6)));

        // Literal beats parameterized route even when declared after it.
        assert_eq!(router.matched("GET", "/v1/items/special"), Some((0, 2)));
        assert_eq!(router.matched("GET", "/v1/items/abc"), Some((0, 1)));
        assert_eq!(router.matched("GET", "/v1/items/abc/meta"), Some((1, 1)));

        // Earlier terminal wildcard ties literal on `/wild` (1 literal each) and wins by declaration order.
        assert_eq!(router.matched("GET", "/wild"), Some((0, 3)));
        assert_eq!(router.matched("GET", "/wild/a/b"), Some((0, 3)));

        // Non-terminal wildcard is unreachable.
        assert_eq!(router.matched("GET", "/bad/x/tail"), None);
    }

    #[test]
    fn worker_snap_tracks_reloads_and_isolates_nodes() {
        let node_a = Node::default();
        let node_b = Node::default();
        let s1 = node_a.worker_snap();
        assert!(s1.anon.group.is_none());
        let s2 = node_a.worker_snap();
        assert!(Rc::ptr_eq(&s1, &s2), "steady-state hits local Rc cache");

        let binding = busbar_config::Binding {
            member: "anonymous".to_owned(),
            role: "*".to_owned(),
            grants: Vec::new(),
            group: Some("g-anon".to_owned()),
            admin_scope: None,
        };
        node_a.rebind(&[binding]);
        let s3 = node_a.worker_snap();
        assert!(!Rc::ptr_eq(&s1, &s3), "rebind invalidates worker cache");
        assert_eq!(s3.anon.group.as_deref(), Some("g-anon"));

        let sb = node_b.worker_snap();
        assert!(
            sb.anon.group.is_none(),
            "distinct nodes never cross-contaminate thread-local cache"
        );
    }

    #[test]
    fn scan_head_extracts_method_target_and_trailer_in_one_pass() {
        let mut head = Reply::new();
        head.put_text(g::H_METHOD, "POST").unwrap();
        head.put_text(g::H_PATH, "/v1/chat?x=1").unwrap();
        head.put_pair(g::PAIR, "content-type", b"application/json")
            .unwrap();
        let read = |head: &Reply| {
            let scan = scan_head(head.as_bytes());
            assert_eq!((scan.method, scan.target), ("POST", "/v1/chat?x=1"));
            scan.trailer
        };
        assert!(!read(&head));
        head.put_pair(g::PAIR, "Trailer", b"x-checksum").unwrap();
        assert!(read(&head));
    }

    #[test]
    fn aligned_counters_are_cache_line_padded() {
        assert!(std::mem::align_of::<AlignedAtomicUsize>() >= 128);
        assert!(std::mem::align_of::<LaneStats>() >= 128);
        assert!(std::mem::align_of::<HotLane>() >= 128);
    }

    #[test]
    fn drive_loop_handles_cancel_sync_and_merged_timing_plus_stamp() {
        use busbar_plugin_sdk::auth::tag as atag;
        use busbar_plugin_sdk::host_side::codec::auth::decode_respond_ok;
        struct SlowFlush {
            emits: Vec<Vec<u8>>,
            cut: bool,
        }
        impl Respond for SlowFlush {
            fn emit(&mut self, pieces: u32, _: u32, parts: &[&[u8]]) -> Result<(), String> {
                if let Some(h) = parts.first().filter(|_| pieces & t::E_HEAD != 0) {
                    self.emits.push((*h).to_vec());
                }
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                std::future::pending::<()>().await;
                Ok(())
            }
            fn cut(&mut self) {
                self.cut = true;
            }
        }
        let mut resp = Reply::new();
        resp.put_pair(atag::RSP_FIELD, "access-control-allow-origin", b"*")
            .unwrap();
        let responded = decode_respond_ok(Records::new(resp.as_bytes()), false).unwrap();
        let stamp = crate::authn::Stamp::from_answers(vec![responded]);

        let mut sink = SlowFlush {
            emits: Vec::new(),
            cut: false,
        };
        {
            let timing = Some((Instant::now(), Duration::ZERO));
            let cell = RefCell::new(Wrapped::new(&mut sink, timing));
            let state = Cell::new(AsyncState::Idle);
            let mut dyn_out = DynOut::new(&cell, &state);
            let rt = busbar_host::rt::current_thread().expect("rt");
            rt.block_on(async {
                let inner = std::pin::pin!(async {
                    dyn_out.set_stamp(stamp);
                    bare(&mut dyn_out, 204);
                    tokio::select! {
                        _ = dyn_out.flush() => {}
                        () = tokio::time::sleep(Duration::from_millis(5)) => {}
                    }
                    dyn_out.cancel_sync().await;
                    dyn_out.cut();
                });
                drive_loop(&cell, &state, inner).await;
            });
        }
        assert!(sink.cut, "cut after cancel_sync must not panic on RefCell");
        assert_eq!(sink.emits.len(), 1);
        let names: Vec<String> = Records::new(&sink.emits[0])
            .flatten()
            .filter(|r| r.tag == g::PAIR)
            .filter_map(|r| r.pair().ok().map(|(k, _)| k.to_ascii_lowercase()))
            .collect();
        assert!(names.contains(&"access-control-allow-origin".to_owned()));
        assert!(names.contains(&"server-timing".to_owned()));
    }
}

fn granting<'b>(
    bindings: &'b [(String, String, Grants)],
    member: &str,
    roles: &[String],
) -> Vec<&'b (String, String, Grants)> {
    const UNGOVERNED: &str = "*";
    let table = || bindings.iter().filter(move |(name, _, _)| name == member);
    let named = |role: &str| role != UNGOVERNED;
    let mut out: Vec<&(String, String, Grants)> = roles
        .iter()
        .filter(|role| named(role.as_str()))
        .filter_map(|role| table().find(|(_, bound, _)| bound == role))
        .collect();
    let roleless = !roles.iter().any(|role| named(role.as_str()));
    let only_ungoverned = table().all(|(_, role, _)| !named(role.as_str()));
    if out.is_empty() && (roleless || only_ungoverned) {
        out.extend(table().find(|(_, role, _)| !named(role.as_str())));
    }
    out
}

/// The grant `member`'s role bindings give a principal holding `roles`: the one granting binding's own, lent, or the union
/// of several.
fn granted<'b>(
    bindings: &'b [RoleGrant],
    member: &str,
    roles: &[String],
) -> Option<Cow<'b, Grants>> {
    let granting = granting(bindings, member, roles);
    match granting.as_slice() {
        [] => None,
        [(_, _, only)] => Some(Cow::Borrowed(only)),
        several => {
            let grants = several.iter().map(|(_, _, g)| g.clone());
            Some(Cow::Owned(Grants::union(grants)))
        }
    }
}

#[cfg(test)]
mod role_binding_tests {
    use super::*;

    fn grant(name: &str) -> Grants {
        Grants::stated([("allowed_pools", vec![name.to_owned()])])
    }

    #[test]
    fn an_identity_is_granted_by_the_roles_it_holds_as_rc1_grants_it() {
        let bindings = vec![
            ("okta".to_owned(), "eng".to_owned(), grant("e2e")),
            ("okta".to_owned(), "ops".to_owned(), grant("ops")),
            ("okta".to_owned(), "*".to_owned(), grant("open")),
            ("anon".to_owned(), "*".to_owned(), grant("anon")),
        ];
        let reach = |member: &str, roles: &[&str], name: &str| {
            let roles: Vec<String> = roles.iter().map(|r| (*r).to_owned()).collect();
            granted(&bindings, member, &roles).is_some_and(|g| g.permits("pools", name))
        };
        assert!(reach("okta", &["eng"], "e2e"));
        assert!(
            !reach("okta", &["eng"], "ops"),
            "a role it does not hold grants nothing"
        );
        assert!(
            !reach("okta", &["eng"], "open"),
            "a granting named role keeps `*` out"
        );
        assert!(
            reach("okta", &[], "open"),
            "a roleless identity is granted `*`"
        );
        assert!(
            !reach("okta", &["other"], "open"),
            "a named role no binding names is no `*` caller"
        );
        assert!(
            reach("anon", &["other"], "anon"),
            "a member binding only `*` grants it to every role"
        );
        assert!(granted(&bindings, "nobody", &[]).is_none());
    }

    #[test]
    fn max_inbound_concurrent_zero_disables_cap() {
        let node = Node::default().capping(Some(0));
        assert_eq!(node.cap(), 0);
        let inflight = AtomicUsize::new(10_000);
        let permit = Admitted::enter(&inflight, node.cap());
        assert!(
            permit.is_some(),
            "0 must disable inbound cap, not shed 100%"
        );
        drop(permit);
        assert_eq!(inflight.load(Ordering::Acquire), 10_000);
        let capped = Node::default().capping(Some(2));
        assert_eq!(capped.cap(), 2);
        let small = AtomicUsize::new(2);
        assert!(Admitted::enter(&small, capped.cap()).is_none());
    }

    #[test]
    fn work_book_refuses_new_work_when_full_of_live_unmetered_runs() {
        let book = WorkBook::default();
        let mut refs = Vec::new();
        for i in 0..WorkBook::MAX_RUNS {
            let subject = format!("u{}", i % 64);
            let r = book
                .open(Some(&subject), Some("k1"), Some("g1"), &format!("t{i}"))
                .expect("slot available");
            refs.push(r);
        }
        assert!(
            book.open(Some("alice"), Some("k1"), Some("g1"), "overflow")
                .is_none(),
            "must refuse instead of silently evicting live unmetered work"
        );
        assert!(book.settle(&refs[0], Some("u0")));
        assert!(matches!(
            book.claim_run_usage(&refs[0], Some("u0")),
            RunClaim::Claimed(_)
        ));
        assert!(matches!(
            book.claim_run_usage(&refs[0], Some("u0")),
            RunClaim::AlreadyClaimed
        ));
        assert!(
            book.open(Some("alice"), Some("k1"), Some("g1"), "reclaimed")
                .is_some(),
            "settled+claimed entry must be reclaimed to admit new work"
        );
    }

    #[test]
    fn stamp_head_replaces_only_stamped_fields_merges_vary_and_skips_101() {
        use busbar_plugin_sdk::auth::tag as atag;
        use busbar_plugin_sdk::host_side::codec::auth::decode_respond_ok;
        let mut resp = Reply::new();
        resp.put_pair(
            atag::RSP_FIELD,
            "access-control-allow-origin",
            b"https://app.example",
        )
        .unwrap();
        resp.put_pair(atag::RSP_FIELD, "vary", b"origin").unwrap();
        let responded = decode_respond_ok(Records::new(resp.as_bytes()), false).unwrap();
        let stamp = crate::authn::Stamp::from_answers(vec![responded]);

        let make_head = |status: u32, pairs: &[(&str, &[u8])]| {
            let mut h = Reply::new();
            h.put_pod(
                g::H_STATUS,
                &U32Rec {
                    value: status,
                    _r: 0,
                },
            )
            .unwrap();
            for (k, v) in pairs {
                h.put_pair(g::PAIR, k, v).unwrap();
            }
            h.as_bytes().to_vec()
        };
        let pairs_of = |bytes: &[u8]| -> Vec<(String, String)> {
            Records::new(bytes)
                .flatten()
                .filter(|r| r.tag == g::PAIR)
                .filter_map(|r| r.pair().ok())
                .map(|(k, v)| (k.to_owned(), String::from_utf8_lossy(v).into_owned()))
                .collect()
        };

        let head = make_head(
            403,
            &[
                ("content-type", b"application/json"),
                ("vary", b"accept-encoding"),
                ("access-control-allow-origin", b"*"),
                ("access-control-max-age", b"5"),
            ],
        );
        let once = stamp_head_bytes(&head, &stamp)
            .unwrap()
            .unwrap()
            .into_secure();
        assert_eq!(
            pairs_of(&once),
            vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                // An upstream field no responder stamps is the upstream's own: it stays.
                ("access-control-max-age".to_owned(), "5".to_owned()),
                ("vary".to_owned(), "accept-encoding, origin".to_owned()),
                (
                    "access-control-allow-origin".to_owned(),
                    "https://app.example".to_owned(),
                ),
            ]
        );
        let twice = stamp_head_bytes(&once, &stamp)
            .unwrap()
            .unwrap()
            .into_secure();
        assert_eq!(pairs_of(&twice), pairs_of(&once), "idempotent stamp");

        let stated = make_head(401, &[("vary", b"Origin")]);
        let merged = stamp_head_bytes(&stated, &stamp)
            .unwrap()
            .unwrap()
            .into_secure();
        let vary: Vec<_> = pairs_of(&merged)
            .into_iter()
            .filter(|(k, _)| k == "vary")
            .collect();
        assert_eq!(vary, vec![("vary".to_owned(), "Origin".to_owned())]);

        let switched = make_head(101, &[("access-control-allow-origin", b"*")]);
        assert!(stamp_head_bytes(&switched, &stamp).unwrap().is_none());
    }

    #[test]
    fn budget_exhausted_request_returns_503_distinct_from_413() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let node = Node::default();
        let mut head = Reply::new();
        head.put_text(g::H_METHOD, "POST").expect("m");
        head.put_text(g::H_PATH, "/v1/test").expect("p");
        let req = Request {
            head: head.as_bytes().to_vec(),
            budget_exhausted: true,
            ..Request::default()
        };
        let mut cap = AdminCapture::default();
        rt.block_on(node.serve(&req, &mut cap));
        assert_eq!(cap.status, 503, "body budget exhaustion must answer 503");
        let head_chunk = &cap.chunks[0].2[0];
        let retry_after = Records::new(head_chunk).flatten().find_map(|r| {
            (r.tag == g::PAIR)
                .then(|| r.pair().ok())
                .flatten()
                .filter(|(n, _)| n.eq_ignore_ascii_case("retry-after"))
                .map(|(_, v)| v.to_vec())
        });
        assert_eq!(retry_after.as_deref(), Some(b"1".as_slice()));
    }

    #[test]
    fn work_book_claim_run_usage_distinguishes_all_outcomes() {
        let book = WorkBook::default();
        assert!(matches!(
            book.claim_run_usage("unknown", Some("alice")),
            RunClaim::Missing
        ));
        let r1 = book
            .open(Some("alice"), Some("k1"), Some("g1"), "t1")
            .expect("open r1");
        assert!(matches!(
            book.claim_run_usage(&r1, Some("bob")),
            RunClaim::SubjectMismatch
        ));
        assert!(matches!(
            book.claim_run_usage(&r1, None),
            RunClaim::SubjectMismatch
        ));
        // Subject mismatch must not mark the entry as claimed.
        match book.claim_run_usage(&r1, Some("alice")) {
            RunClaim::Claimed(entry) => {
                assert_eq!(entry.key.as_deref(), Some("k1"));
                assert_eq!(entry.group.as_deref(), Some("g1"));
            }
            other => panic!("expected Claimed, got {other:?}"),
        }
        assert!(matches!(
            book.claim_run_usage(&r1, Some("alice")),
            RunClaim::AlreadyClaimed
        ));
        let r2 = book
            .open(Some("alice"), Some("k2"), Some("g2"), "t2")
            .expect("open r2");
        if let Ok(mut runs) = book.runs.lock() {
            if let Some(entry) = runs.get_mut(&r2) {
                entry.expires_at_s = 0;
            }
        }
        assert!(matches!(
            book.claim_run_usage(&r2, Some("alice")),
            RunClaim::Expired
        ));
    }

    #[test]
    fn reserve_slot_is_atomic_under_concurrency_and_refunds_on_drop() {
        let budget = Arc::new(Budget(AtomicU64::new(99)));
        let max = 100u64;
        let n_threads = 32usize;
        let barrier = Arc::new(std::sync::Barrier::new(n_threads));
        let wins = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let (s, b, w) = (Arc::clone(&budget), Arc::clone(&barrier), Arc::clone(&wins));
            handles.push(std::thread::spawn(move || {
                b.wait();
                if let Some(guard) = reserve_slot(&s, max) {
                    w.fetch_add(1, Ordering::AcqRel);
                    guard.keep();
                }
            }));
        }
        for h in handles {
            h.join().expect("join");
        }
        assert_eq!(
            wins.load(Ordering::Acquire),
            1,
            "at most one caller may take the final slot"
        );
        let counts = |b: &Budget| (b.taken(), b.settled());
        assert_eq!(counts(&budget), (100, 100), "kept reservations settle");
        assert!(reserve_slot(&budget, max).is_none());

        // Dropping BudgetGuard without .keep() must refund the slot (dispatch failure / non-2xx / cancel).
        let refund = Budget(AtomicU64::new(99));
        {
            let _guard = reserve_slot(&refund, max).expect("reserved");
            assert_eq!(
                counts(&refund),
                (100, 99),
                "an in-flight reservation is taken and not yet settled"
            );
            assert!(reserve_slot(&refund, max).is_none());
        }
        assert_eq!(counts(&refund), (99, 99));
        let guard = reserve_slot(&refund, max).expect("slot freed after drop");
        guard.keep();
        assert_eq!(counts(&refund), (100, 100));
    }

    #[test]
    fn plaintext_refusal_audit_rate_limits_within_60s_window() {
        let slot_a = AtomicU64::new(0);
        let slot_b = AtomicU64::new(0);
        assert!(allow_plaintext_refusal_audit(&slot_a, 1_000));
        assert!(!allow_plaintext_refusal_audit(&slot_a, 1_000));
        assert!(!allow_plaintext_refusal_audit(&slot_a, 60_999));
        assert!(
            allow_plaintext_refusal_audit(&slot_b, 1_500),
            "distinct members must have independent rate-limit windows"
        );
        assert!(allow_plaintext_refusal_audit(&slot_a, 61_000));
        assert!(!allow_plaintext_refusal_audit(&slot_a, 61_001));
    }

    #[test]
    fn work_book_requires_non_empty_subject_and_uses_unguessable_references() {
        let book = WorkBook::default();
        assert!(
            book.open(None, None, None, "t").is_none(),
            "anonymous caller must not open a work run"
        );
        assert!(
            book.open(Some(""), None, None, "t").is_none(),
            "empty subject must not open a work run"
        );
        let r1 = book
            .open(Some("alice"), Some("k1"), Some("g1"), "t1")
            .expect("r1");
        let r2 = book
            .open(Some("alice"), Some("k1"), Some("g1"), "t2")
            .expect("r2");
        assert_eq!(r1.len(), 32);
        assert_eq!(r2.len(), 32);
        assert_ne!(r1, r2);
        assert!(
            !r1.ends_with("0000000000000001") && !r2.ends_with("0000000000000002"),
            "work references must not use a predictable sequential counter: {r1}, {r2}"
        );
        if let Ok(mut runs) = book.runs.lock() {
            runs.insert(
                "anon-ref".to_owned(),
                WorkEntry {
                    subject: None,
                    key: None,
                    group: None,
                    target: "t".to_owned(),
                    settled: false,
                    usage_claimed: false,
                    expires_at_s: crate::authn::now_s().saturating_add(600),
                },
            );
        }
        assert!(book.find("anon-ref", None).is_none());
        assert!(!book.settle("anon-ref", None));
        assert!(matches!(
            book.claim_run_usage("anon-ref", None),
            RunClaim::SubjectMismatch
        ));
    }

    mod expired_auth_fx {
        use busbar_plugin_sdk::auth::{self, AuthReq};
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{tag as g, Out, Writer as _};
        use busbar_plugin_sdk::Auth;

        pub(super) struct ExpiredAuth;

        impl Open for ExpiredAuth {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(auth::M_VERIFY);
                d.schema(r#"{"type":"object"}"#);
            }
        }

        impl Auth for ExpiredAuth {
            fn verify(&self, _h: &Host, _req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                out.put_text(g::ID_SUBJECT, "alice")?;
                out.put_fact(auth::VF_LIVE_UNTIL, 1)?;
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Auth, ExpiredAuth, name: "engine-fixture-expired-core");
    }

    #[test]
    fn core_http_endpoints_refuse_expired_identities_and_audience_bound_keys() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let send = |node: &Node, method: &str, path: &str, token: Option<&str>| -> u16 {
            let mut h = Reply::new();
            h.put_text(g::H_METHOD, method).expect("m");
            h.put_text(g::H_PATH, path).expect("p");
            if let Some(t) = token {
                h.put_pair(g::PAIR, "authorization", format!("Bearer {t}").as_bytes())
                    .expect("auth");
            }
            let req = Request {
                head: h.as_bytes().to_vec(),
                ..Request::default()
            };
            let mut cap = AdminCapture::default();
            rt.block_on(node.serve(&req, &mut cap));
            cap.status
        };

        // 1. Audience-bound key must be refused on core endpoints (/stats, /auth/token, /auth/delegate, DELETE /auth/delegate/{id}).
        let signer = crate::tokens::Signer::of_secret(&[9; 32]).expect("signer");
        let node = Node::default()
            .signing(signer)
            .authenticating(Chain(vec![crate::authn::Link::Keys]));
        let (_, aud_tok) = node
            .keys()
            .mint(crate::authn::Mint {
                name: "mcp-bound".to_owned(),
                audience: Some("https://gw.example/mcp".to_owned()),
                ..crate::authn::Mint::default()
            })
            .expect("mint");
        for (method, path) in [
            ("GET", "/stats"),
            ("POST", "/auth/token"),
            ("POST", "/auth/delegate"),
            ("DELETE", "/auth/delegate/d1"),
        ] {
            assert_eq!(
                send(&node, method, path, Some(&aud_tok)),
                401,
                "audience-bound key must be refused on {method} {path}"
            );
        }

        // 2. Expired VF_LIVE_UNTIL identity must be refused on every core endpoint.
        let linked = busbar_host::Linked {
            alias: "engine-fixture-expired-core",
            plugin: &expired_auth_fx::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("admit expired fixture");
        let member = busbar_config::Member::Provider {
            name: "idp".to_owned(),
            module: "engine-fixture-expired-core".to_owned(),
            settings: Some("{}".to_owned().into()),
        };
        let (chain, _) = Chain::open(&[image], &[member], None, None, &|_| 0).expect("open chain");
        let exp_node = Node::default().authenticating(chain);
        for (method, path) in [
            ("GET", "/stats"),
            ("POST", "/auth/token"),
            ("GET", "/auth/connect"),
        ] {
            assert_eq!(
                send(&exp_node, method, path, Some("any")),
                401,
                "expired VF_LIVE_UNTIL identity must be refused on {method} {path}"
            );
        }
    }
}

#[cfg(test)]
mod fix1_serving_tests {
    use super::*;

    mod idle_transport {
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Endpoints, Open};
        use busbar_plugin_sdk::records::Out;
        use busbar_plugin_sdk::transport::ConnInfo;
        use busbar_plugin_sdk::Transport;

        pub struct Idle;

        impl Open for Idle {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Idle)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        impl Transport for Idle {
            type Session = Idle;

            fn begin(
                &self,
                _h: &Host,
                _conn: &ConnInfo<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Idle, Fail> {
                Ok(Idle)
            }
        }

        busbar_plugin_sdk::plugin!(Transport, Idle, name: "engine-fix1-idle-transport");
    }

    mod idle_plane {
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::Out;
        use busbar_plugin_sdk::types::Bytes;
        use busbar_plugin_sdk::Plane;

        pub struct Idle;
        pub struct Sess;

        impl Open for Idle {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Idle)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                    .schema(r#"{"type":"object"}"#)
                    .item_text(pt::D_ROOT_TERM, "pools");
            }
        }

        impl Plane for Idle {
            type Session = Sess;

            fn request(
                &self,
                _h: &Host,
                _req: &PlaneReq<'_>,
                _body: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<Sess, Fail> {
                Ok(Sess)
            }

            fn upstream(
                &self,
                _h: &Host,
                _s: &mut Sess,
                _target: &Target<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn piece(
                &self,
                _h: &Host,
                _s: &mut Sess,
                _from: u32,
                _exchange: u32,
                _flags: u32,
                _bytes: Bytes<'_>,
                _out: &mut Out<'_>,
            ) -> Result<(), Fail> {
                Ok(())
            }

            fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Plane, Idle, name: "engine-fix1-idle-plane");
    }

    /// A serving of the plane `pools`, whose route 1 walks the kind `pool`.
    pub(super) fn serving(member: crate::snapshot::Member) -> Serving {
        let linked = busbar_host::Linked {
            alias: "engine-fix1-idle-transport",
            plugin: &idle_transport::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("admit transport");
        let transport = Transport::open(&image, "idle-tr").expect("open transport");
        let linked = busbar_host::Linked {
            alias: "engine-fix1-idle-plane",
            plugin: &idle_plane::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("admit plane");
        let accept = busbar_host::egress::Accept::default();
        let plane = Plane::open(&image, "idle-pl", b"{}", None, accept).expect("open plane");
        let snapshot = Snapshot {
            term: "pools".into(),
            kinds: vec![(1, "pool".into())],
            members: vec![member],
            ..Snapshot::default()
        };
        Serving::new(snapshot, plane, Arc::new(transport))
    }

    fn ticket_for(keys: &Keys, resource: &str) -> String {
        let names = vec!["a".to_owned(), "b".to_owned()];
        let spec = crate::authn::TicketSpec {
            subject: "alice".into(),
            provider: None,
            grants: Grants::stated([
                ("allowed_pools", names),
                ("allow_caller_credential", vec!["byok".to_owned()]),
            ]),
            group: None,
            key: None,
            plane: "pools".into(),
            resource: resource.into(),
            record: Vec::new(),
            once: false,
            ttl_s: 60,
        };
        keys.issue_ticket(spec).expect("issued").0
    }

    #[test]
    fn fix1_a_ticket_for_an_undeclared_kind_or_an_ungranted_name_is_refused() {
        let serving = serving(crate::snapshot::Member::default());
        let keys = Keys::default();
        let permits = |resource: &str| {
            let token = ticket_for(&keys, resource);
            keys.take_ticket_for(&token, |t| ticket_permits(t, &serving, "/v1/x"))
                .is_some()
        };
        assert!(permits("pools:a") && permits("pool:a") && permits("path:/v1"));
        assert!(!permits("widget:a"), "a kind the plane never declared");
        assert!(!permits("pool:c"), "a name its issuer was never granted");
    }

    #[test]
    fn fix1_a_redeemed_ticket_reaches_only_the_name_it_was_issued_for() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let serving = serving(crate::snapshot::Member::default());
        let route = Route {
            id: 1,
            ..Route::default()
        };
        let node = Node::default();
        let token = ticket_for(node.keys(), "pool:a");
        let (mut ticket, mut minted) = (None, None);
        let matched = Some((&serving, &route));
        let who = rt.block_on(node.recover_bearer(
            &token,
            matched,
            "/v1/x",
            None,
            &mut ticket,
            &mut minted,
        ));
        assert!(matches!(who, Ok(Some(Principal::Identity { .. }))));
        let grants = ticket.expect("a ticket").grants;
        assert!(grants.permits("pools", "a"));
        assert!(grants.permits(crate::grants::CALLER, "byok"));
        assert!(!grants.permits("pools", "b"), "the issuer's other names");
    }

    #[test]
    fn fix1_a_line_session_is_judged_by_its_routes_own_auth_chain() {
        let rt = busbar_host::rt::current_thread().expect("rt");
        let binding = busbar_config::Binding {
            member: "anonymous".to_owned(),
            role: "*".to_owned(),
            grants: vec![("allowed_pools".to_owned(), vec!["*".to_owned()])],
            group: None,
            admin_scope: None,
        };
        let node = Node::default()
            .authenticating(Chain(vec![crate::authn::Link::Anonymous]))
            .granting(&[binding]);
        let route = Route {
            id: 1,
            ..Route::default()
        };
        let admitted = |serving: &Serving| {
            let session = node.authenticate_line(serving, &route, None, "ENV", "pools");
            rt.block_on(session).is_ok()
        };
        let open = serving(crate::snapshot::Member::default());
        assert!(admitted(&open), "the node's own chain admits anonymous");
        let keyed = Arc::new(Chain(vec![crate::authn::Link::Keys]));
        let closed = serving(crate::snapshot::Member::default()).route_chaining(vec![(1, keyed)]);
        assert!(!admitted(&closed), "the route's chain admits only keys");
    }

    #[test]
    fn fix1_a_reload_keeps_an_in_flight_reservation_inside_the_cap() {
        let capped = || {
            serving(crate::snapshot::Member {
                name: "m".into(),
                max_requests: Some(1),
                ..crate::snapshot::Member::default()
            })
        };
        let node = Node::new(vec![capped()]);
        let old = node.servings();
        let in_flight = old[0].reserve_budget(0).expect("the one slot");
        node.swap(vec![capped()]);
        let new = node.servings();
        assert!(
            new[0].reserve_budget(0).is_none(),
            "the attempt in flight across the reload holds the only slot"
        );
        drop(in_flight);
        let last = new[0].reserve_budget(0).expect("its refund is seen");
        last.keep();
        assert!(!new[0].within_budget(0));
    }

    #[test]
    fn fix1_one_subject_cannot_fill_the_work_book_for_the_rest() {
        let book = WorkBook::default();
        for i in 0..WorkBook::MAX_RUNS / 16 {
            let opened = book.open(Some("alice"), None, None, &format!("t{i}"));
            assert!(opened.is_some(), "run {i} is within the subject's share");
        }
        assert!(book.open(Some("alice"), None, None, "over").is_none());
        assert!(book.open(Some("bob"), None, None, "t").is_some());
    }

    #[test]
    fn fix1_a_client_message_read_as_its_future_is_dropped_is_not_lost() {
        struct Once(bool);
        impl Respond for Once {
            fn emit(&mut self, _: u32, _: u32, _: &[&[u8]]) -> Result<(), String> {
                Ok(())
            }
            async fn flush(&mut self) -> Result<(), String> {
                Ok(())
            }
            async fn message(&mut self) -> Msg {
                if std::mem::replace(&mut self.0, true) {
                    return Msg::Closed;
                }
                let (flags, bytes) = (
                    t::MSG_TEXT | t::MSG_FIN,
                    busbar_plugin_sdk::secure::SecureVec::from(b"first".as_slice()),
                );
                Msg::Message { flags, bytes }
            }
            fn cut(&mut self) {}
        }
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (mut sink, got) = (Once(false), Cell::new(None));
        let cell = RefCell::new(Wrapped::new(&mut sink, None));
        let state = Cell::new(AsyncState::Idle);
        let mut out = DynOut::new(&cell, &state);
        rt.block_on(async {
            let inner = std::pin::pin!(async {
                let mut polls = 0;
                // Ready on its second poll, exactly when the message was read but not yet taken.
                let second = std::future::poll_fn(|_| {
                    polls += 1;
                    if polls > 1 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                });
                let taken = tokio::select! {
                    biased;
                    () = second => false,
                    _ = out.message() => true,
                };
                assert!(!taken);
                out.cancel_sync().await;
                got.set(Some(out.message().await));
            });
            drive_loop(&cell, &state, inner).await;
        });
        let flags = t::MSG_TEXT | t::MSG_FIN;
        let bytes = busbar_plugin_sdk::secure::SecureVec::from(b"first".as_slice());
        assert_eq!(got.into_inner(), Some(Msg::Message { flags, bytes }));
    }
}

#[cfg(test)]
#[path = "pipeline_audit_tests.rs"]
mod audit_w1_tests;

#[cfg(test)]
#[path = "breaker_parity_tests.rs"]
mod breaker_parity_tests;
