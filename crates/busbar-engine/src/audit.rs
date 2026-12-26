// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission limits (group `requests`, `concurrent`, and settled `budget`) and sealed unit records/usage
//! served by `/records`, `/usage`, and `/keys/{id}/usage`.

use crate::pipeline::AlignedAtomicUsize;
use crate::trust::now_ms;
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard};

use busbar_config::{Group, Limit, Metric, Per, RateCard};
use busbar_host::errors::quote;

mod amend;
mod body;
mod chain;
mod heads;
mod journal;
mod keyset;
mod money;
mod prices;
mod restart;

pub use amend::{hook_fields, Unconfirmed};
pub(crate) use journal::AUDIT_STORE_INSTANCE;
pub use journal::{
    audit_position, audit_position_for, for_request, has_live_peers_sync, request_audited,
    AdminRow, RequestIds, StreamPage,
};
pub(crate) use money::bucket_id;
pub use prices::{Amended, Correction};
pub use restart::stable_identity;

use crate::store::{Op, Scope};

pub(crate) use crate::lock_of as lock;

fn read<T>(held: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    held.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(held: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    held.write().unwrap_or_else(PoisonError::into_inner)
}

/// A record of `scope` under `schema` at `key` that must be absent, must hold exactly `value`, or is put.
fn absent<'a>(scope: &'a Scope, schema: &'a str, key: &'a [u8]) -> Op<'a> {
    Op::Absent { scope, schema, key }
}

fn exact<'a>(scope: &'a Scope, schema: &'a str, key: &'a [u8], value: &'a [u8]) -> Op<'a> {
    Op::Exact {
        scope,
        schema,
        key,
        value,
    }
}

fn put<'a>(scope: &'a Scope, schema: &'a str, key: &'a [u8], value: &'a [u8]) -> Op<'a> {
    Op::Put {
        scope,
        schema,
        key,
        value,
    }
}

const RECORDS_MAX: usize = 1_024;
/// The refusal a caller is given while the audit journal, the plane audit queue or billing cannot keep evidence.
const DURABILITY: &str = "durability_unavailable";
const LIMIT_DEFAULT: usize = 200;
const LIMIT_MAX: usize = 1000;
const NANOS_PER_MINOR: u128 = 10_000_000;
const MICROS: u128 = 1_000_000;
const DAY_S: u64 = 86_400;
const CHAIN_MAX: usize = busbar_config::MAX_GROUP_DEPTH;
const SCHEMA: &str = "busbar.unit_record.v1";
const ADMIN: &str = "admin";

static PLANE_NAMES: OnceLock<&'static [(&'static str, &'static str)]> = OnceLock::new();

impl_one! {
    /// Registers the distribution's plane root terms and instance names.
    pub fn register_plane_names(names: &'static [(&'static str, &'static str)]) { if !names.is_empty() { let _ = PLANE_NAMES.set(names); } }
    /// The first plane root term in the distribution's linked table.
    pub fn first_plane_term() -> Option<&'static str> { PLANE_NAMES.get()?.first().map(|&(term, _)| term) }
    /// A budget cell's requests.
    fn requests_of(cell: &money::Use, n: u128) -> u128 { n * u128::from(cell.counter == money::Counter::Requests) }
    /// The bucket `limit` of `group` counts in (a limit with no window word counts for all time).
    fn bucket_of(group: &Group, limit: &Limit) -> String { bucket_id(&group.name, limit.per.unwrap_or(Per::Total).word(), limit.member_set.as_deref().map(|s| (crate::frozen_customer_text::METRIC_LABEL_GROUP, s))) }
    fn concurrent_key(group: &Group, limit: &Limit) -> String { match &limit.member_set { Some(s) => format!("{}#{}:{s}", group.name, crate::frozen_customer_text::METRIC_LABEL_GROUP), None => group.name.clone() } }
    fn reserve_key(group: &Group, limit: &Limit) -> String { format!("{}:{}", bucket_of(group, limit), limit.unit.as_deref().unwrap_or("$")) }
    fn limit_matches(limit: &Limit, member_set: Option<&str>) -> bool { limit.member_set.as_deref().is_none_or(|s| member_set == Some(s)) }
    /// A JSON string, or `null`.
    fn opt(text: Option<&str>) -> String { text.map_or_else(|| "null".to_owned(), quote) }
    /// Zero-alloc `Cow<'static, str>` for a plane root term's instance name.
    pub fn instance_cow(term: &str) -> Cow<'static, str> { if let Some(names) = PLANE_NAMES.get() { return names.iter().find_map(|&(r, n)| (r == term).then_some(Cow::Borrowed(n))).unwrap_or_else(|| Cow::Owned(term.to_owned())); } use crate::frozen_customer_text as f; match term { t if t == f::LEGACY_TERM => Cow::Borrowed(f::LEGACY_INSTANCE), t if t == f::LEGACY_TERM_B => Cow::Borrowed(f::LEGACY_INSTANCE_B), t if t == f::LEGACY_TERM_C => Cow::Borrowed(f::LEGACY_INSTANCE_C), t if t == f::LEGACY_TERM_D => Cow::Borrowed(f::LEGACY_INSTANCE_D), _ => Cow::Owned(term.to_owned()) } }
    /// Interns common ledger class words to `&'static str` to avoid per-request `String` allocations.
    pub(crate) fn intern_class(thing: &str) -> Cow<'static, str> { match thing { "input" => Cow::Borrowed("input"), "output" => Cow::Borrowed("output"), "cache_read" => Cow::Borrowed("cache_read"), "cache_write" => Cow::Borrowed("cache_write"), "reasoning" => Cow::Borrowed("reasoning"), "audio_input" => Cow::Borrowed("audio_input"), "audio_output" => Cow::Borrowed("audio_output"), "per_request" => Cow::Borrowed("per_request"), "per_session" => Cow::Borrowed("per_session"), "requests" => Cow::Borrowed("requests"), "images" => Cow::Borrowed("images"), "characters" => Cow::Borrowed("characters"), "seconds" => Cow::Borrowed("seconds"), "input_tokens" => Cow::Borrowed("input_tokens"), "output_tokens" => Cow::Borrowed("output_tokens"), _ => Cow::Owned(thing.to_owned()) } }
    /// The instance name for the plane whose root term is `term` (the plane's key: the lane's prefix).
    pub fn instance_of(term: &str) -> &str { if let Some(names) = PLANE_NAMES.get() { return names.iter().find_map(|&(r, n)| (r == term).then_some(n)).unwrap_or(term); } use crate::frozen_customer_text as f; match term { t if t == f::LEGACY_TERM => f::LEGACY_INSTANCE, t if t == f::LEGACY_TERM_B => f::LEGACY_INSTANCE_B, t if t == f::LEGACY_TERM_C => f::LEGACY_INSTANCE_C, t if t == f::LEGACY_TERM_D => f::LEGACY_INSTANCE_D, _ => term } }
}

/// How a unit ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum End {
    /// Its answer reached the caller whole.
    #[default]
    Completed,
    /// Core refused it (the reason code: `denied`, `rate_limited`, `budget`, `no_route`).
    Refused(&'static str),
    /// It failed before any answer reached the caller.
    Failed,
    /// The caller went away with part of the answer delivered.
    CallerGone,
}

/// What an ended exchange hands the audit step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unit {
    pub request_id: u64,
    pub arrived_ms: u64,
    pub total_us: u64,
    /// The plane instance ([`instance_of`] its term).
    pub instance: Cow<'static, str>,
    /// The member the walk reached, when it walked.
    pub member: Option<Arc<str>>,
    pub provider: Option<Arc<str>>,
    /// The caller's key id and its group, when a key was presented.
    pub key: Option<String>,
    pub group: Option<String>,
    /// The core issuer and delegated client id that minted an access token, when verified through the issuer.
    pub minted_via: Option<(String, String)>,
    /// Whether the route moves money (its admission states MONEY_UNIT and charges at least one class).
    pub money: bool,
    /// Whether the route is a counted unit (MONEY_UNIT with empty D_ROUTE_CHARGES: counted as 1 request, billed nothing).
    pub counted: bool,
    /// The answer's status (0: none went out).
    pub status: u16,
    pub end: End,
    /// The body bytes made for the caller.
    pub body_bytes: u64,
    /// The plane's LEDGER rows: each class's total, in micro-units.
    pub classes: Vec<(Cow<'static, str>, u64)>,
    /// Session fee units reported via `per_session` (`fees.per_session`), never stored in `classes`.
    pub session_fees: u32,
    /// Per-request fee units reported via `per_request`, never stored in `classes`.
    pub request_fees: Option<u32>,
    /// Hook name when refused by a hook gate (`reason.hook`).
    pub hook: Option<String>,
    pub attempts: u32,
    /// Named member set admitted for the request, when applicable.
    pub named: Option<Arc<str>>,
    /// The record attributes its plane declared, as sealed: `(name, value)`.
    pub attributes: Vec<(Arc<str>, Arc<str>)>,
    /// Plane-emitted `AUDIT` / `LEDGER_UNREAD` rows: `(verdict, action, resource)`.
    pub plane_audits: Vec<(u32, String, String)>,
    /// Optional entry span name declared by the plane (`D_HEAD_SPAN` / `D_ROUTE_SPAN`).
    pub entry_span: Option<String>,
    /// Optional ingress protocol label for metrics and spans.
    pub ingress_protocol: Option<String>,
    /// Plane-declared `FK_LABEL` facts stated during the exchange (`(name, value)`).
    pub labels: Vec<(String, String)>,
}

/// Ledger usage class totals (`(interned_class_name, micro_units)`).
pub(crate) type UsageClasses = Vec<(Cow<'static, str>, u64)>;

impl Unit {
    impl_one! {
        /// The class `thing`'s total is now `micros` (the latest row stands).
        pub fn ledger(&mut self, thing: &str, micros: u64) { self.ledger_cow(intern_class(thing), micros); }
        /// Moves a pre-interned class name into the unit's ledger without reallocating.
        pub(crate) fn ledger_cow(&mut self, thing: Cow<'static, str>, micros: u64) {
            let key = thing.as_ref();
            if key == "per_session" { self.session_fees = u32::try_from(micros / 1_000_000).unwrap_or(u32::MAX); return; }
            if key == "per_request" { self.request_fees = Some(u32::try_from(micros / 1_000_000).unwrap_or(u32::MAX)); return; }
            if micros == 0 { self.classes.retain(|(class, _)| class.as_ref() != key); return; }
            match self.classes.iter_mut().find(|(class, _)| class.as_ref() == key) { Some((_, total)) => *total = micros, None => { if self.classes.capacity() == 0 { self.classes.reserve_exact(2); } self.classes.push((thing, micros)); } }
        }
    }
}

/// One sealed unit: its position, fee count, price (each class's cost and total, in nano-units; `None` when the
/// sheet does not price it), arrival rate-card era key/wall, and admitted chain position and fingerprint.
#[derive(Debug, Default)]
struct Sealed {
    seq: u64,
    unit: Unit,
    fee_count: u32,
    costs: Option<(Vec<u128>, u128)>,
    era_key: Option<[u8; 20]>,
    era_wall: u64,
    chain_seq: u64,
    chain_hash: [u8; 32],
}

/// A sum a plane declared (`D_LEDGER_SUM`): a unit named for the count of some of its classes together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitSum {
    /// The declaring plane's instance.
    pub instance: String,
    pub name: String,
    pub classes: Vec<String>,
}

/// A record attribute a plane declared (`D_FACT_KEY` with FK_CORE_SERVED or FK_CORE_NAMED): its instance, its name,
/// and whether it is the member that served the unit (else the member set the request named).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub instance: String,
    pub name: Arc<str>,
    pub served: bool,
}

/// Why Admit refused a unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub metric: Metric,
    /// Human-readable refusal naming the bucket (e.g. `group 'bob': requests per minute`).
    pub text: String,
    /// Whole seconds until the window rolls (`Retry-After`), or `None` for non-rolling windows.
    pub retry_s: Option<u64>,
    /// Group or ancestor is frozen (`enabled: false`): refused 403.
    pub disabled: bool,
    /// Money durability stall latch active (`BUSBAR-2060`): refused 503 `durability_unavailable`.
    pub stalled: bool,
    /// Unit-denominated budget exceeded (`budget: N, of: <unit>, per: <window>`): refused 402.
    pub unit_budget: bool,
    /// Monetary budget cannot price expected/recorded usage (`409 unpriced_class`).
    pub unpriced: bool,
}

type StreamRows = Vec<(u64, String, String)>;
type UsagePrices<'a> = (
    &'a prices::Book,
    Option<&'a prices::Book>,
    &'a [Arc<prices::Entry>],
    &'a [(String, RateCard)],
    &'a [Attribute],
);
type Reconciliation = (Vec<String>, Vec<String>);
type UsageWindow = (u64, Option<[u8; 20]>);

/// One plane-emitted audit row: outcome, action, resource, actor, unit id, plane instance, and logical append id.
type PlaneRow = (&'static str, String, String, String, String, String, u64);

impl_one! { fn plane_row(r: &PlaneRow) -> AdminRow<'_> { AdminRow { outcome: r.0, action: &r.1, resource: &r.2, actor: &r.3, request_id: Some(&r.4), kind: Some("plane"), instance: Some(&r.5), ..AdminRow::default() } } }

/// Two-level budget index `(bucket -> window_start -> Use -> total)` for O(1)-ish zero-alloc `use_sum`.
type UseIndex = BTreeMap<String, BTreeMap<u64, BTreeMap<money::Use, u128>>>;

/// Structured refusal for `/records` and `/records/stream` queries and cursors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordErr {
    Malformed(&'static str),
    InvalidQuery(String),
    Mismatch { cursor_node_id: String },
    Expired { oldest: String },
}

impl RecordErr {
    impl_one! {
        fn as_static_pair(&self) -> (&'static str, &'static str) { match self { Self::Mismatch { .. } => ("cursor_mismatch", "the cursor belongs to another node"), Self::Malformed(m) => ("malformed_cursor", m), Self::Expired { .. } => ("cursor_expired", "cursor is no longer retained"), Self::InvalidQuery(_) => ("invalid_query_value", "invalid records query") } }
        pub fn into_pair(self) -> (&'static str, String) { match self { Self::Expired { oldest } => ("cursor_expired", oldest), Self::Mismatch { .. } => ("cursor_mismatch", "the cursor belongs to another node".to_owned()), Self::Malformed(m) => ("malformed_cursor", m.to_owned()), Self::InvalidQuery(m) => ("invalid_query_value", m) } }
    }
}

// Canonical plane kind identifier shared with `/kinds` (lower-case alphanumerics and `_`, max 32, leading letter).
impl_one! {
    pub fn plane_kind(key: &str) -> String { let mut id: String = key.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).take(32).collect(); if !id.starts_with(|c: char| c.is_ascii_lowercase()) { id.insert(0, 'p'); id.truncate(32); } id }
}

const INTAKE_BLOCK_CAP: usize = 64;
const INTAKE_SPARE_BLOCKS: usize = 1;
/// Where new requests start to wait for the audit writer, in plane rows held in memory.
const PLANE_PACE_AT: usize = 4096;
/// Where they are refused. Every request of a full default inbound cap can pass the wait at once, one row each, and not reach it.
const PLANE_SHUT_AT: usize = PLANE_PACE_AT + crate::pipeline::INBOUND_MAX;
/// The most held: as much room again, so requests already running still leave their rows. A row past it fails its request closed.
const PLANE_ROWS_MAX: usize = PLANE_SHUT_AT + crate::pipeline::INBOUND_MAX;
/// The longest a new request waits, and how often it looks, in milliseconds.
const PLANE_PACE_MS: (u64, u64) = (2_000, 25);
/// The most rows of one journal commit.
const PLANE_COMMIT_ROWS: usize = 256;
impl_one! {
    type EraCache = (Option<(u64, [u8; 20])>, Option<(u64, String)>, u64, String);
    type MeterUnit<'a> = (&'a Sealed, &'a [(String, u64)], Option<(u64, [u8; 20])>, u64);
    type Priced = (u32, Option<(Vec<u128>, u128)>, Option<(u64, [u8; 20])>, Vec<(String, u64)>); type PriceBooks<'a> = (&'a [Group], &'a [Arc<prices::Entry>], &'a prices::Book, &'a [(String, RateCard)]); type UnitBox = Box<Unit>; type IntakeItem = (UnitBox, u64, usize, Option<Priced>, usize); type PreparedUnit = (UnitBox, u64, Priced, bool); type PlaneAudit = (Mutex<PlaneAuditQueue>, std::sync::Condvar, AtomicUsize);
    #[derive(Debug, Default)] struct IntakeBufs { detached: VecDeque<(usize, Vec<IntakeItem>)>, prepared: Vec<(PreparedUnit, usize)>, retry: VecDeque<(PreparedUnit, usize)>, meter: money::MeterBatch, spent: Vec<UnitBox> }
    /// One worker's ended units, in blocks. `boxes` are those of units already sealed, emptied: the next units queue in them.
    #[derive(Debug, Default)] struct IntakeQueue { blocks: VecDeque<Vec<IntakeItem>>, spares: Vec<Vec<IntakeItem>>, boxes: Vec<UnitBox>, refused: Refusals }
    /// Durability refusals counted instead of queued: a row for each would keep the full journal that caused them full.
    #[derive(Clone, Copy, Debug, Default)] struct Refusals { count: u64, first_ms: u64, last_ms: u64 }
    impl Refusals { fn add(&mut self, more: Self) { if self.count == 0 { self.first_ms = more.first_ms; } self.first_ms = self.first_ms.min(more.first_ms); self.last_ms = self.last_ms.max(more.last_ms); self.count = self.count.saturating_add(more.count); } }
    impl IntakeQueue { fn push(&mut self, unit: Unit, (ms, rows, priced, bytes): (u64, usize, Option<Priced>, usize)) { if self.blocks.back().is_none_or(|b| b.len() >= INTAKE_BLOCK_CAP) { let block = self.spares.pop().unwrap_or_else(|| Vec::with_capacity(INTAKE_BLOCK_CAP)); self.blocks.push_back(block); }; let unit = match self.boxes.pop() { Some(mut kept) => { *kept = unit; kept } None => Box::new(unit) }; if let Some(back) = self.blocks.back_mut() { back.push((unit, ms, rows, priced, bytes)); } } fn detach(&mut self, shard: usize, dst: &mut VecDeque<(usize, Vec<IntakeItem>)>) { while let Some(block) = self.blocks.pop_front() { if !block.is_empty() { dst.push_back((shard, block)); } else { self.recycle(block, &mut Vec::new()); } } } fn recycle(&mut self, mut block: Vec<IntakeItem>, spent: &mut Vec<UnitBox>) { block.clear(); if self.spares.len() < INTAKE_SPARE_BLOCKS && block.capacity() == INTAKE_BLOCK_CAP { self.spares.push(block); } let room = (INTAKE_SPARE_BLOCKS * INTAKE_BLOCK_CAP).saturating_sub(self.boxes.len()).min(spent.len()); self.boxes.extend(spent.drain(..room)); } }
    #[repr(align(128))] #[derive(Debug, Default)] struct IntakeShard(Mutex<IntakeQueue>);
    #[derive(Debug)] struct IntakeShards(Box<[IntakeShard]>);
    impl Default for IntakeShards { fn default() -> Self { Self((0..busbar_host::carriers::workers().max(1)).map(|_| IntakeShard::default()).collect()) } }
    struct DrainReset<'a>(&'a AtomicBool);
    impl Drop for DrainReset<'_> { fn drop(&mut self) { self.0.store(false, Ordering::Release); } }
    fn try_add_plane_slots(slots: &AtomicUsize, n: usize) -> bool { n == 0 || slots.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(n).filter(|&next| next <= PLANE_ROWS_MAX)).is_ok() }
    fn sub_plane_slots(slots: &AtomicUsize, n: usize) { if n > 0 { let _ = slots.fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| Some(cur.saturating_sub(n))); } }
    fn adjust_plane_slots(slots: &AtomicUsize, old: usize, new: usize) { if new > old { slots.fetch_add(new - old, Ordering::AcqRel); } else { sub_plane_slots(slots, old - new); } }
}

/// Queue and drain state for plane audit rows; total accounted slots (queued+pending+in-flight+reserved) live in `plane_audit.2`.
#[derive(Debug, Default)]
struct PlaneAuditQueue {
    queued: VecDeque<PlaneRow>,
    pending_intake_rows: usize,
    in_flight_rows: usize,
    active_drains: usize,
    unpersisted_overflow: usize,
    committed_rows: u64,
    drained_notify: Arc<tokio::sync::Notify>,
}

struct PlaneDrainGuard<'a> {
    queue: &'a PlaneAudit,
    rows: Vec<PlaneRow>,
    done: usize,
}

impl<'a> PlaneDrainGuard<'a> {
    impl_one! {
        /// Takes the oldest queued rows, at most `most`; `None` when none wait. What is not `done` when it drops goes back in front.
        fn take(queue: &'a PlaneAudit, most: usize) -> Option<Self> { let mut q = lock(&queue.0); let n = q.queued.len().min(most); if n == 0 { return None; } q.active_drains += 1; q.in_flight_rows += n; let rows = q.queued.drain(..n).collect(); Some(Self { queue, rows, done: 0 }) }
    }
}

impl Drop for PlaneDrainGuard<'_> {
    impl_one! { fn drop(&mut self) { let notify = { let mut q = lock(&self.queue.0); q.committed_rows = q.committed_rows.saturating_add(self.done as u64); q.in_flight_rows = q.in_flight_rows.saturating_sub(self.rows.len()); q.active_drains = q.active_drains.saturating_sub(1); let mut keep = 0usize; if self.done < self.rows.len() { let rem = &self.rows[self.done..]; keep = rem.len().min(PLANE_ROWS_MAX.saturating_sub(q.queued.len())); let drop_n = rem.len() - keep; for row in rem[..keep].iter().rev() { q.queued.push_front(row.clone()); } if drop_n > 0 { q.unpersisted_overflow = q.unpersisted_overflow.saturating_add(drop_n); busbar_host::say!(2, " WARN busbar: plane audit overflow capacity exceeded; {drop_n} row(s) unpersisted"); } } sub_plane_slots(&self.queue.2, self.rows.len().saturating_sub(keep)); Arc::clone(&q.drained_notify) }; self.queue.1.notify_all(); notify.notify_waiters(); } }
}

/// The counters the limits read.
#[derive(Debug, Default)]
struct State {
    seq: u64,
    sealed: VecDeque<Arc<Sealed>>,
    evicted_before_day: u64,
    // True while a money commit affecting evicted historical days is in flight or unresolved.
    money_committing: bool,
    // Bumped on money commit/eviction state changes so historical usage reads detect transitions.
    money_commit_epoch: u64,
    last_use_prune: u64,
    admitted: BTreeMap<(String, u64), u128>,
    admitted_exp: (u64, BTreeMap<(String, u64), u64>),
    inflight: BTreeMap<String, u128>,
    reserved: BTreeMap<(String, u64), u128>,
    // Arrival window starts pinned by live monetary-budget holds (even with zero expected_units).
    pinned_windows: BTreeMap<u64, u32>,
    chain: chain::Chain,
    amendments: amend::Amendments,
    pending: BTreeMap<money::Row, i128>,
    live_meter: BTreeMap<money::Cell, u128>,
    live_use: UseIndex,
    past: BTreeMap<money::Cell, u128>,
    budgets: UseIndex,
    /// Cached metric series handles for `seal_batch` (bounded to avoid unbounded cardinality growth).
    metric_counters: Vec<(
        String,
        String,
        String,
        &'static str,
        crate::metrics::SeriesHandle,
        u64,
    )>,
    metric_durations: Vec<(
        String,
        String,
        String,
        crate::metrics::SeriesHandle,
        Vec<f64>,
    )>,
}

/// The group tree Admit judges against: config.yaml's `groups:` and every group the admin API created, the frozen
/// ones (`enabled: false`) and the admin generation it was taken at.
#[derive(Debug, Default)]
struct Tree {
    generation: u64,
    groups: Vec<Group>,
    frozen: Vec<String>,
    has_usage_limits: bool,
}
impl_one! { fn groups_have_usage_limits(groups: &[Group]) -> bool { groups.iter().any(|g| g.limits.iter().any(|l| !matches!(l.metric, Metric::Concurrent | Metric::Requests))) } }

impl_one! {
    type ExpectedRow = (String, String, u64); type ExpectedHistory = Vec<(u64, Vec<ExpectedRow>)>; type HoldPinned = (Arc<PricingSnapshot>, Option<Arc<prices::Entry>>); type HoldMeta<'a> = (u64, Option<&'a HoldPinned>, Option<&'a [String]>); type HoldVecs<'a> = (&'a mut Vec<String>, &'a mut Vec<(String, u64, u128)>, &'a mut Vec<u64>, &'a mut Vec<(String, u64)>); type RepriceTarget<'a> = (&'a mut Vec<(String, u64, u128)>, &'a mut Vec<u64>, HoldMeta<'a>); type HoldParts<'a> = (&'a mut Vec<(String, u64, u128)>, &'a mut Vec<u64>, u64, &'a mut u128);
    // Published atomically so concurrent admissions never see torn rates/estimates/candidates.
    #[derive(Clone, Debug, Default)]
    struct PricingSnapshot { cards: Vec<(String, RateCard)>, sums: Vec<UnitSum>, attributes: Vec<Attribute>, things: Vec<(String, String)>, expected: Vec<ExpectedRow>, expected_history: ExpectedHistory, set_members: Vec<(String, String, Vec<String>)> }
    #[derive(Clone, Copy)]
    enum SheetSource<'a> { Slice(&'a [(String, RateCard)]), Map(&'a BTreeMap<String, RateCard>) }
    /// One atomic pricing update payload passed into [`Ledger::apply_pricing_snapshot`].
    pub struct PricingUpdate { pub cards: Vec<(String, RateCard)>, pub sums: Vec<UnitSum>, pub attributes: Vec<Attribute>, pub things: Vec<(String, String)>, pub expected: Vec<(String, String, u64)>, pub set_members: Vec<(String, String, Vec<String>)> }
}

impl PricingSnapshot {
    impl_one! { fn expected_at(&self, at_ms: u64) -> &[(String, String, u64)] { self.expected_history.iter().rev().find(|(from, _)| *from <= at_ms).map_or(self.expected.as_slice(), |(_, exp)| exp.as_slice()) } }
}

impl<'a> SheetSource<'a> {
    impl_one! {
        fn is_empty(self) -> bool { match self { Self::Slice(s) => s.is_empty(), Self::Map(m) => m.is_empty() } }
        fn get(self, target: &str) -> Option<&'a RateCard> { match self { Self::Slice(s) => s.iter().find(|(i, _)| i == target).map(|(_, c)| c), Self::Map(m) => m.get(target) } }
    }
}

/// The node's money and audit: the rate cards, the group limits and the sealed units.
#[derive(Default)]
pub struct Ledger {
    /// Atomic pricing generation (cards, sums, attributes, things, expected_units, set_members).
    pricing: RwLock<Arc<PricingSnapshot>>,
    /// True when any plane instance has a non-empty rate sheet (lock-free fast path for [`Ledger::unpriced`]).
    has_cards: AtomicBool,
    tree: RwLock<Tree>,
    /// This node's id (`node_<16 hex>`).
    node: u64,
    /// This boot's 128-bit nonce (`<32 hex>`), qualifying each sealed unit id.
    boot_nonce: u128,
    state: Mutex<State>,
    /// The admin audit chain.
    journal: journal::Journal,
    /// This boot's audit keys, bound once at boot ([`Ledger::notarize`]).
    notary: OnceLock<chain::Notary>,
    /// One stamp at a time.
    stamping: Mutex<()>,
    /// The node's journal, when its store keeps one: the chain's lines, stamps and certificate are committed there.
    wal: OnceLock<Arc<crate::journal::Journal>>,
    /// Set once the data plane drained: the notary stamps the final page, commits it and stops stamping.
    finishing: AtomicBool,
    active_instances: RwLock<Option<Vec<String>>>,
    drained: Mutex<Option<std::sync::mpsc::Receiver<Result<(), String>>>>,
    intake: IntakeShards,
    plane_audit: Arc<PlaneAudit>,
    // Written by every request, so each has its cache line to itself, apart from the flags every request only reads.
    intake_len: AlignedAtomicUsize,
    // Serialized journal bytes still in intake, including detached blocks.
    intake_bytes: AlignedAtomicUsize,
    // Holds reserve frames until completion has queued its evidence (or the hold is abandoned).
    active_journal: AlignedAtomicUsize,
    intake_draining: AtomicBool,
    intake_drain: Mutex<IntakeBufs>,
    notary_live: AtomicBool,
    records_discard: AtomicBool,
    audit_headless: AtomicBool,
    // The uncommitted audit journal is near its bound: Admit refuses work until a commit makes room.
    journal_full: AtomicBool,
    // Uncommitted rows and bytes of a durable chain, including the writer's in-flight batch.
    chain_rows: AtomicUsize,
    chain_bytes: AtomicUsize,
    // Refusals counted on the intake shards and not yet in a chained row.
    refused: AtomicU64,
    // Non-durability refusals dropped by `rowless` past `HELD_MOST.0`.
    rowless_dropped: AtomicU64,
    rates_dirty: AtomicBool,
    latch: money::Latch,
    money_terminal: AtomicBool,
    prices: RwLock<Arc<prices::Book>>,
    prices_error: RwLock<Option<String>>,
    rated: Mutex<Option<(Vec<u8>, String)>>,
    staged: Mutex<Vec<Arc<prices::Entry>>>,
    // Highest monetary-admission arrival timestamp (ms) so same-ms reloads never retroactively reprice it.
    last_admit_ms: AtomicU64,
    audit_sink: arc_swap::ArcSwapOption<crate::export::AuditSink>,
    exports: arc_swap::ArcSwapOption<crate::export::ExportHub>,
    has_logs: AtomicBool,
    has_traces: AtomicBool,
    entries: ([u8; 8], std::sync::atomic::AtomicU32),
    records_notify: tokio::sync::Notify,
    intake_notify: tokio::sync::Notify,
    intake_woken: AtomicBool,
    plane_notify: tokio::sync::Notify,
}

impl_one! {
    /// A unit's place under its groups' `concurrent` limits, given back when dropped.
    #[derive(Debug)]
    pub struct Hold<'l> { ledger: &'l Ledger, held: Vec<String>, reserved: Vec<(String, u64, u128)>, pinned: Vec<u64>, admit_sec: u64, floor: u128, attached: bool, pricing: Option<(Arc<PricingSnapshot>, Option<Arc<prices::Entry>>)>, charges: Option<Vec<String>>, admitted: Vec<(String, u64)>, plane_reserved: usize, journal_reserved: bool }
}

impl Hold<'_> {
    impl_one! {
        /// Completes member-set-scoped admission onto an existing early hold once the canonical set resolves.
        pub fn admit_member_set(&mut self, group: Option<&str>, member_set: &str, money: bool) -> Result<(), Refused> { self.admit_member_set_for(group, None, member_set, money) }
        pub(crate) fn admit_member_set_for(&mut self, group: Option<&str>, instance: Option<&str>, member_set: &str, money: bool) -> Result<(), Refused> { self.ledger.admit_scoped_into((&mut self.held, &mut self.reserved, &mut self.pinned, &mut self.admitted), (self.admit_sec, self.pricing.as_ref(), self.charges.as_deref()), (group, instance, Some(member_set)), (None, None, money, None, false)) }
        /// Atomically acquires newly applicable member-set limits and reprices monetary reservations under one lock.
        pub(crate) fn admit_scoped_and_reprice(&mut self, scope: (Option<&str>, Option<&str>, Option<&str>), candidates: Option<&[&str]>, arrived_ms: Option<u64>, (money, defer_est): (bool, bool)) -> Result<(), Refused> { self.ledger.admit_scoped_into((&mut self.held, &mut self.reserved, &mut self.pinned, &mut self.admitted), (self.admit_sec, self.pricing.as_ref(), self.charges.as_deref()), scope, (candidates, arrived_ms, money, Some(self.floor), defer_est)) }
        /// Reprices and adjusts monetary reservations before dispatching to a fallback member set.
        pub fn reprice_for_fallback(&mut self, scope: (Option<&str>, Option<&str>, Option<&str>), fb_set: &str, fb_candidates: Option<&[&str]>, arrived_ms: Option<u64>, money: bool) -> Result<(), Refused> { self.ledger.reprice_reserved_into((&mut self.reserved, &mut self.pinned, (self.admit_sec, self.pricing.as_ref(), self.charges.as_deref())), scope, (Some(fb_set), fb_candidates), (arrived_ms, money, self.floor)).map(|_| ()) }
        /// Reprices an existing early hold once the direct member or eligible candidates resolve.
        pub(crate) fn reprice_for_candidates(&mut self, scope: (Option<&str>, Option<&str>, Option<&str>), candidates: &[&str], arrived_ms: Option<u64>, money: bool) -> Result<(), Refused> { self.ledger.reprice_reserved_into((&mut self.reserved, &mut self.pinned, (self.admit_sec, self.pricing.as_ref(), self.charges.as_deref())), scope, (None, Some(candidates)), (arrived_ms, money, self.floor)).map(|_| ()) }
        /// Tops up an existing hold for an additional channel attachment without releasing existing reservations, returning the pre-top-up monetary floor.
        pub(crate) fn top_up_candidates(&mut self, scope: (Option<&str>, Option<&str>, Option<&str>), candidates: &[&str], arrived_ms: Option<u64>, money: bool) -> Result<u128, Refused> { let prev = self.floor.max(self.reserved.iter().filter(|(k, _, _)| k.ends_with(":$")).map(|(_, _, a)| *a).max().unwrap_or(0)); self.ledger.reprice_reserved_into((&mut self.reserved, &mut self.pinned, (self.admit_sec, self.pricing.as_ref(), self.charges.as_deref())), scope, (None, Some(candidates)), (arrived_ms, money, prev)).map(|_| prev) }
        pub(crate) fn lock_floor(&mut self) { self.attached = true; self.floor = self.floor.max(self.reserved.iter().filter(|(k, _, _)| k.ends_with(":$")).map(|(_, _, a)| *a).max().unwrap_or(0)); }
        pub(crate) fn is_locked(&self) -> bool { self.attached || self.floor > 0 }
        pub(crate) fn restore_floor(&mut self, to: u128) { let cap = self.floor.max(to); let mut state = self.ledger.state(); for (k, s, a) in &mut self.reserved { if k.ends_with(":$") && *a > cap { win_sub(&mut state.reserved, k, *s, *a - cap); *a = cap; } } }
        /// Refunds request-count admissions when a hook gate vetoes the unit before money moves.
        pub fn refund(&mut self) { if self.admitted.is_empty() { return; } let mut state = self.ledger.state(); for (key, start) in self.admitted.drain(..) { win_sub(&mut state.admitted, &key, start, 1); } }
        /// Monotonically raises this hold's reserved spend to `unit`'s accrued unsealed total and reports hard budget exhaustion.
        pub fn budget_dried(&mut self, group: Option<&str>, unit: &Unit) -> bool { self.ledger.budget_dried_into(group, unit, Some((&mut self.reserved, &mut self.pinned, self.admit_sec, &mut self.floor))) }
        /// Transfers the initial plane-audit reservation slot out of this hold so the producer consumes it for its first row.
        pub(crate) fn take_plane_reserved(&mut self) -> usize { std::mem::take(&mut self.plane_reserved) }
        /// Converts a borrowed hold into an owned hold for a spawned long-lived session.
        pub fn into_owned(mut self, ledger: Arc<Ledger>) -> OwnedHold { OwnedHold { ledger, held: std::mem::take(&mut self.held), reserved: std::mem::take(&mut self.reserved), pinned: std::mem::take(&mut self.pinned), admit_sec: self.admit_sec, floor: self.floor, #[cfg(feature = "dtls")] pricing: self.pricing.take(), #[cfg(feature = "dtls")] charges: self.charges.take(), #[cfg(feature = "dtls")] admitted: std::mem::take(&mut self.admitted), plane_reserved: std::mem::take(&mut self.plane_reserved), extra_plane_slots: 0, journal_reserved: std::mem::take(&mut self.journal_reserved) } }
    }
}

impl_one! {
    /// Owned form of [`Hold`] for detached/media sessions that outlive their HTTP request.
    #[derive(Debug)]
    pub struct OwnedHold { ledger: Arc<Ledger>, held: Vec<String>, reserved: Vec<(String, u64, u128)>, pinned: Vec<u64>, admit_sec: u64, floor: u128, #[cfg(feature = "dtls")] pricing: Option<(Arc<PricingSnapshot>, Option<Arc<prices::Entry>>)>, #[cfg(feature = "dtls")] charges: Option<Vec<String>>, #[cfg(feature = "dtls")] admitted: Vec<(String, u64)>, plane_reserved: usize, extra_plane_slots: usize, journal_reserved: bool }
}

impl OwnedHold {
    impl_one! {
        /// Monotonically raises this owned hold's reserved spend to `unit`'s accrued unsealed total and reports hard budget exhaustion.
        pub fn budget_dried(&mut self, group: Option<&str>, unit: &Unit) -> bool { self.ledger.budget_dried_into(group, unit, Some((&mut self.reserved, &mut self.pinned, self.admit_sec, &mut self.floor))) }
        #[cfg(feature = "dtls")]
        pub(crate) fn add_plane_slots(&mut self, unused: usize, used: usize) { self.plane_reserved = self.plane_reserved.saturating_add(unused); self.extra_plane_slots = self.extra_plane_slots.saturating_add(used); }
        #[cfg(feature = "dtls")]
        pub(crate) fn take_plane_slots(&mut self) -> (usize, usize) { (std::mem::take(&mut self.plane_reserved), std::mem::take(&mut self.extra_plane_slots)) }
        #[cfg(feature = "dtls")]
        pub(crate) fn refund(&mut self) { if self.admitted.is_empty() { return; } let mut state = self.ledger.state(); for (key, start) in self.admitted.drain(..) { win_sub(&mut state.admitted, &key, start, 1); } }
        /// Reprices an owned hold before deferred forwarding dispatches to a concrete member.
        #[cfg(feature = "dtls")]
        pub(crate) fn reprice_for_candidates(&mut self, scope: (Option<&str>, Option<&str>, Option<&str>), candidates: &[&str], arrived_ms: Option<u64>, money: bool) -> Result<(), Refused> { self.ledger.reprice_reserved_into((&mut self.reserved, &mut self.pinned, (self.admit_sec, self.pricing.as_ref(), self.charges.as_deref())), scope, (None, Some(candidates)), (arrived_ms, money, self.floor)).map(|_| ()) }
    }
}

impl Drop for OwnedHold {
    impl_one! { fn drop(&mut self) { release_hold(&self.ledger, &self.held, &self.reserved, &self.pinned, self.plane_reserved.saturating_add(self.extra_plane_slots)); if self.journal_reserved { self.ledger.active_journal.fetch_sub(1, Ordering::AcqRel); } } }
}

impl_one! {
    fn release_hold(ledger: &Ledger, held: &[String], reserved: &[(String, u64, u128)], pinned: &[u64], plane_reserved: usize) { sub_plane_slots(&ledger.plane_audit.2, plane_reserved); if held.is_empty() && reserved.is_empty() && pinned.is_empty() { return; } let mut state = ledger.state(); for key in held { if let Some(count) = state.inflight.get_mut(key) { *count = count.saturating_sub(1); } } for (key, start, micros) in reserved { win_sub(&mut state.reserved, key, *start, *micros); } for &start in pinned { if let Some(c) = state.pinned_windows.get_mut(&start) { *c = c.saturating_sub(1); if *c == 0 { state.pinned_windows.remove(&start); } } } }
    fn is_fee_counter(c: &money::Counter) -> bool { matches!(c, money::Counter::Unit(u) if u == money::FEE_UNIT || u == money::SESSION_FEE_UNIT) }
    fn effective_win_now(arrived_ms: Option<u64>, wall_now: u64) -> u64 { arrived_ms.filter(|&t| t != 0).map_or(wall_now, |t| t / 1000) }
}

impl Drop for Hold<'_> {
    impl_one! { fn drop(&mut self) { release_hold(self.ledger, &self.held, &self.reserved, &self.pinned, self.plane_reserved); if self.journal_reserved { self.ledger.active_journal.fetch_sub(1, Ordering::AcqRel); } } }
}

fn next_trace_id() -> u64 {
    static SEED: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        busbar_crypto::random::<8>().map_or(0x9e37_79b9_7f4a_7c15, u64::from_le_bytes)
    });
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    (*SEED ^ seq.wrapping_mul(0x517c_c1b7_2722_0a95)).max(1)
}

fn emit_one_span(
    hub: &crate::export::ExportHub,
    ids: (u64, u64, Option<u64>),
    name: &str,
    is_forward: bool,
    (start_us, duration_us): (u64, u64),
    (set_name, req_id, extra_attrs): (&str, &str, &[(String, String)]),
) {
    let (trace_id, span_id, parent_span_id) = ids;
    let start_ns = start_us.saturating_mul(1_000);
    let busy_ns = duration_us.saturating_mul(1_000);
    let end_ns = start_ns.saturating_add(busy_ns);
    let parent_kv = parent_span_id
        .map(|p| format!(r#","parent_span_id":"{p:016x}""#))
        .unwrap_or_default();
    let (name_q, set_q, req_q) = (quote(name), quote(set_name), quote(req_id));
    let set_label = crate::frozen_customer_text::METRIC_LABEL_GROUP;
    let mut attrs = format!(
        r#"{{"key":"code.file.path","value":"crates/busbar-engine/src/exchange.rs"}},{{"key":"code.module.name","value":"busbar_engine::exchange"}},{{"key":"code.line.number","value":1}},{{"key":"thread.id","value":1}},{{"key":"busbar.target","value":"busbar_engine::exchange"}},{{"key":"busbar.busy_ns","value":{busy_ns}}},{{"key":"busbar.idle_ns","value":0}}"#
    );
    let head = format!(
        r#""trace_id":"{trace_id:016x}","span_id":"{span_id:016x}"{parent_kv},"name":{name_q}"#
    );
    // Entry spans carry only metadata; `forward` spans include set, request, and label attributes.
    let plain_tail = if is_forward {
        let _ = write!(
            attrs,
            r#",{{"key":"busbar.{set_label}","value":{set_q}}},{{"key":"busbar.request_id","value":{req_q}}}"#
        );
        for (k, v) in extra_attrs {
            if !matches!(k.as_str(), "request_id" | "target" | "busy_ns" | "idle_ns")
                && k != set_label
            {
                let _ = write!(
                    attrs,
                    r#",{{"key":{},"value":{}}}"#,
                    quote(&format!("busbar.{k}")),
                    quote(v)
                );
            }
        }
        format!(r#","{set_label}":{set_q},"request_id":{req_q}"#)
    } else {
        String::new()
    };
    let plain = format!(r#"{{{head},"start":{start_us},"duration_us":{duration_us}{plain_tail}}}"#);
    let full = format!(
        r#"{{{head},"start":{start_us},"duration_us":{duration_us},"span":{{{head},"start_ns":{start_ns},"end_ns":{end_ns},"attributes":[{attrs}],"events":[],"status":{{"code":"unset","message":""}}}}}}"#
    );
    hub.emit_trace(plain.as_bytes(), full.as_bytes());
}

fn emit_unit_traces(hub: &crate::export::ExportHub, unit: &Unit) {
    let trace_id = next_trace_id();
    let timing = (unit.arrived_ms.saturating_mul(1_000).max(1), unit.total_us);
    let set_name = unit.named.as_deref().unwrap_or("none");
    let req_id = format!(
        "r_{:016x}",
        if unit.request_id != 0 {
            unit.request_id
        } else {
            trace_id
        }
    );
    let parent_id = unit.entry_span.as_deref().map(|entry_name| {
        let entry_id = next_trace_id();
        emit_one_span(
            hub,
            (trace_id, entry_id, None),
            entry_name,
            false,
            timing,
            (set_name, &req_id, &[]),
        );
        entry_id
    });
    if unit.attempts > 0 {
        emit_one_span(
            hub,
            (trace_id, next_trace_id(), parent_id),
            "forward",
            true,
            timing,
            (set_name, &req_id, &unit.labels),
        );
    }
}

impl_one! {
    fn win_get(map: &BTreeMap<(String, u64), u128>, key: &str, start: u64) -> u128 { map.get(&(key.to_owned(), start)).copied().unwrap_or(0) }
    fn win_add(map: &mut BTreeMap<(String, u64), u128>, key: &str, start: u64, delta: u128) { let slot = map.entry((key.to_owned(), start)).or_insert(0); *slot = slot.saturating_add(delta); }
    fn win_sub(map: &mut BTreeMap<(String, u64), u128>, key: &str, start: u64, delta: u128) { let k = (key.to_owned(), start); if let Some(held) = map.get_mut(&k) { *held = held.saturating_sub(delta); if *held == 0 { map.remove(&k); } } }
}

impl Ledger {
    /// The ledger of a node whose planes price by `cards` (instance, sheet) and whose groups are `groups`.
    pub fn new(cards: Vec<(String, RateCard)>, groups: Vec<Group>) -> Self {
        let node = busbar_crypto::random::<8>().map_or(0, u64::from_le_bytes);
        let boot_nonce = busbar_crypto::random::<16>().map_or(0, u128::from_be_bytes);
        let has_cards = cards.iter().any(|(_, sheet)| !sheet.lanes.is_empty());
        Self {
            pricing: RwLock::new(Arc::new(PricingSnapshot {
                cards,
                ..PricingSnapshot::default()
            })),
            has_cards: AtomicBool::new(has_cards),
            tree: RwLock::new(Tree {
                has_usage_limits: groups_have_usage_limits(&groups),
                groups,
                ..Tree::default()
            }),
            node,
            boot_nonce,
            entries: (
                busbar_crypto::random::<8>().unwrap_or_default(),
                std::sync::atomic::AtomicU32::new(0),
            ),
            ..Self::default()
        }
    }

    impl_one! {
        /// Attaches or clears the `STREAM_AUDIT` exporter sink (`ExportHub`).
        pub fn set_audit_sink(&self, sink: Option<Arc<crate::export::AuditSink>>) { self.audit_sink.store(sink); }
        /// Attaches or clears the telemetry [`crate::export::ExportHub`] (`STREAM_LOGS` / `STREAM_TRACES`).
        pub fn set_exports(&self, hub: Option<Arc<crate::export::ExportHub>>) { self.has_logs.store(hub.as_deref().is_some_and(crate::export::ExportHub::has_logs), Ordering::Release); self.has_traces.store(hub.as_deref().is_some_and(crate::export::ExportHub::has_traces), Ordering::Release); self.exports.store(hub); }
        /// True when at least one `STREAM_TRACES` exporter is currently attached.
        pub(crate) fn has_traces(&self) -> bool { self.has_traces.load(Ordering::Relaxed) }
        /// Sets the node's audit chain name (configured `node.id`, default `"admin"`).
        pub fn set_chain_name(&self, name: &str) { self.journal.set_chain_name(name); }
        /// This node's numeric audit identity (`u64`).
        pub fn node_num(&self) -> u64 { self.node }
        /// Hydrates and persists the admin/node audit journal in `store`.
        pub fn attach_journal_store(&self, store: Arc<crate::store::CoreStore>) -> Result<(), String> { self.journal.attach_store(store) }
        fn state(&self) -> MutexGuard<'_, State> { lock(&self.state) }
        fn tree(&self) -> RwLockReadGuard<'_, Tree> { read(&self.tree) }
        /// Updates active plane instances so removed instances project `kind: null`.
        pub fn set_instances(&self, instances: Vec<String>) { *write(&self.active_instances) = Some(instances); }
        fn kind_for_instance(&self, instance: &str) -> Option<String> { if instance == ADMIN { return Some(plane_kind(instance)); } match read(&self.active_instances).as_deref() { Some(active) => active.iter().any(|i| i == instance).then(|| plane_kind(instance)), None => Some(plane_kind(instance)) } }
        /// Returns `(effective_from_ms, version_id)` for the rate era active at `at_ms`.
        pub fn era(&self, at_ms: u64) -> Option<(u64, String)> { Self::entry_at(&lock(&self.staged), &read(&self.prices), at_ms).map(|e| (e.from, format!("{}{}", prices::VERSION_PREFIX, prices::id(&e.key)))) }
        /// The budget windows current at `now` (seconds), including a 60s rollover grace window and any arrival windows held or pinned by live holds.
        fn budget_windows(&self, now: u64) -> Vec<u64> { let tree = self.tree(); let mut w = budget_windows(&tree.groups, now); for s in budget_windows(&tree.groups, now.saturating_sub(60)) { if !w.contains(&s) { w.push(s); } } let st = self.state(); for &s in st.reserved.keys().map(|(_, s)| s).chain(st.pinned_windows.keys()) { if !w.contains(&s) { w.push(s); } } w }
        fn has_total_limit(&self) -> bool { self.tree().groups.iter().flat_map(|g| &g.limits).any(|l| l.metric != Metric::Concurrent && l.per == Some(Per::Total)) }
        /// The held chain line at `seq` as the exporter reads it, for a gap's resend
        /// ([`crate::export::ExportHub::replay_audit`]).
        pub fn audit_event(&self, seq: u64) -> Option<crate::export::AuditEvent> { self.state().chain.event(seq, self.boot_nonce.to_be_bytes()) }
    }

    impl_one! {
        fn pricing_snap(&self) -> Arc<PricingSnapshot> { Arc::clone(&read(&self.pricing)) }
        fn update_pricing(&self, f: impl FnOnce(&mut PricingSnapshot)) { let mut guard = write(&self.pricing); let mut next = (**guard).clone(); f(&mut next); let has_cards = next.cards.iter().any(|(_, sheet)| !sheet.lanes.is_empty()); *guard = Arc::new(next); self.has_cards.store(has_cards, Ordering::Release); }
        /// Publishes a pricing generation atomically alongside historical rate staging at one shared timestamp.
        pub fn apply_pricing_snapshot(&self, update: PricingUpdate, resolved: &[u8], actor: &str) { let has_cards = update.cards.iter().any(|(_, sheet)| !sheet.lanes.is_empty()); let mut guard = write(&self.pricing); let at_ms = now_ms().max(self.last_admit_ms.load(Ordering::Acquire).saturating_add(1)); let mut history = guard.expected_history.clone(); if history.is_empty() && !guard.expected.is_empty() { history.push((0, guard.expected.clone())); }; if history.last().is_none_or(|(_, prev)| prev != &update.expected) { history.push((at_ms, update.expected.clone())); } *guard = Arc::new(PricingSnapshot { cards: update.cards, sums: update.sums, attributes: update.attributes, things: update.things, expected: update.expected, expected_history: history, set_members: update.set_members }); self.has_cards.store(has_cards, Ordering::Release); self.rated_at(resolved, actor, at_ms); }
        /// Units sealed from now on are priced on `cards` and counted by `sums` (boot, an apply or a reload); the sealed units keep their prices.
        pub fn recard(&self, cards: Vec<(String, RateCard)>, sums: Vec<UnitSum>, attributes: Vec<Attribute>) { self.update_pricing(|s| { s.cards = cards; s.sums = sums; s.attributes = attributes; }); }
    }

    impl_one! {
        /// The ledger things (`instance`, class) the opened planes state (D_LEDGER).
        pub fn declare(&self, things: Vec<(String, String)>) { self.update_pricing(|s| s.things = things); }
        /// The per-call unit estimates (`expected_units`) configured across planes.
        pub fn set_expected(&self, expected: Vec<(String, u64)>) { self.update_pricing(|s| s.expected = expected.into_iter().map(|(c, n)| (String::new(), c, n)).collect()); }
        /// The per-call unit estimates (`(instance, class, count)`) configured per plane.
        pub fn set_plane_expected(&self, expected: Vec<(String, String, u64)>) { self.update_pricing(|s| s.expected = expected); }
        /// Registers candidate member names per `member_set` for scoped monetary budget reservations.
        pub fn set_member_sets(&self, sets: Vec<(String, Vec<String>)>) { self.update_pricing(|s| s.set_members = sets.into_iter().map(|(k, v)| (String::new(), k, v)).collect()); }
        /// Registers candidate member names per `(instance, member_set)` for scoped monetary budget reservations.
        pub fn set_plane_member_sets(&self, sets: Vec<(String, String, Vec<String>)>) { self.update_pricing(|s| s.set_members = sets); }
    }

    impl_one! {
        /// Records resolved rate cards (`Settled::rate_card_bytes`) resolved by `actor` into price history.
        pub fn rated(&self, resolved: &[u8], actor: &str) { self.rated_at(resolved, actor, now_ms()); }
        fn rated_at(&self, resolved: &[u8], actor: &str, at_ms: u64) { let Some(sheet) = prices::stored_sheet(resolved) else { let msg = "corrupt resolved rate card: failed to serialize historical sheet"; self.note_prices_error(msg); crate::pipeline::warn(msg); return; }; let mut staged = lock(&self.staged); let book = read(&self.prices); if book.generation.is_none() { drop((book, staged)); *lock(&self.rated) = Some((sheet, actor.to_owned())); self.rates_dirty.store(true, Ordering::Release); return; } self.stage_locked(&mut staged, &book, sheet, actor, at_ms); }
    }

    /// Serves `GET /ledger/rate-history` pagination over the stored price history.
    pub async fn price_history_page(
        &self,
        store: &crate::store::CoreStore,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<String, &'static str> {
        let after = cursor
            .map(|c| prices::after(c).ok_or("invalid_cursor"))
            .transpose()?;
        let book = prices::read(store).await.map_err(|_| "store_unavailable")?;
        Ok(book.page(after.as_deref(), limit, book.generation))
    }

    /// Applies `correction` (`POST /ledger/amend-rate-history`) over the sole live entry covering its window.
    pub async fn amend_prices(
        &self,
        store: &crate::store::CoreStore,
        correction: &prices::Correction,
        actor: &str,
    ) -> Result<prices::Amended, &'static str> {
        let book = prices::read(store).await.map_err(|_| "store_unavailable")?;
        let key = self.entry_key(&book);
        let entry = {
            let snap = self.pricing_snap();
            let declared = |p: &str, c: &str| {
                snap.things.iter().any(|(a, t)| a == p && t == c)
                    || snap.sums.iter().any(|s| s.instance == p && s.name == c)
            };
            prices::correct(
                &book,
                &declared,
                correction,
                (key, self.node, actor, now_ms()),
            )?
        };
        if !prices::append(store, &book, &entry)
            .await
            .map_err(|_| "store_unavailable")?
        {
            return Err("stale_base");
        }
        self.reprice(store).await;
        let seq = read(&self.prices)
            .entries
            .iter()
            .position(|e| e.key == key)
            .unwrap_or(book.entries.len());
        Ok(prices::Amended {
            seq: u64::try_from(seq).unwrap_or(u64::MAX),
            amended_at_ms: entry.appended_at,
            reason_sha256_hex: body::hex(&busbar_crypto::sha256(correction.reason.as_bytes())),
        })
    }

    impl_one! {
        // Monotonically publishes newer price-book generations so stale reads never regress history.
        fn publish_prices(&self, fresh: Arc<prices::Book>) { let mut guard = write(&self.prices); let newer = match (guard.generation, fresh.generation) { (Some(old), Some(new)) => new >= old, (None, _) => true, (Some(_), None) => fresh.entries.len() >= guard.entries.len() }; if newer { *guard = fresh; } }
        pub(super) fn note_prices_error(&self, why: &str) { if why.contains("corrupt") { *write(&self.prices_error) = Some(why.to_owned()); } }
        pub(super) fn clear_prices_error(&self) { *write(&self.prices_error) = None; }
        fn check_prices_ok(&self) -> Result<(), (&'static str, String)> { match read(&self.prices_error).as_ref() { Some(why) => Err(("price_history_corrupt", why.clone())), None => Ok(()) } }
        pub(super) fn has_pending_rates(&self) -> bool { self.rates_dirty.load(Ordering::Acquire) || lock(&self.rated).is_some() || !lock(&self.staged).is_empty() }
    }

    /// The price history read again from the store; returns `true` when refreshed.
    async fn reprice(&self, store: &crate::store::CoreStore) -> bool {
        let prev = Arc::clone(&read(&self.prices));
        match prices::read_cached(store, Some(&prev)).await {
            Ok(book) => {
                self.clear_prices_error();
                self.publish_prices(book);
                true
            }
            Err(why) => {
                self.note_prices_error(&why);
                crate::pipeline::warn(&why);
                false
            }
        }
    }

    impl_one! { fn entry_key(&self, book: &prices::Book) -> [u8; 20] { let counter = self.entries.1.fetch_add(1, Ordering::Relaxed); prices::next_key(book, self.entries.0, counter, now_ms()) } }

    // Prepares, authorizes, and activates all staged rate entries until every staged entry is durably active.
    async fn record_rates(&self, store: &crate::store::CoreStore) -> Result<(), String> {
        if !self.has_pending_rates() {
            return Ok(());
        }
        let due = lock(&self.rated).take();
        if let Some((sheet, actor)) = due {
            let book = Arc::clone(&read(&self.prices));
            self.stage(&book, sheet, &actor);
        }
        loop {
            let front = {
                let mut staged = lock(&self.staged);
                let book = read(&self.prices);
                while staged.first().is_some_and(|e| book.has_key(e.key)) {
                    staged.remove(0);
                }
                let Some(front) = staged.first().cloned() else {
                    let rated = lock(&self.rated);
                    if rated.is_none() {
                        self.rates_dirty.store(false, Ordering::Release);
                        return Ok(());
                    }
                    return Err("new rate sheet arrived during activation".to_owned());
                };
                front
            };
            let book = Arc::clone(&read(&self.prices));
            let activated = prices::activate(store, &book, &front).await;
            let refreshed = self.reprice(store).await;
            let mut staged = lock(&self.staged);
            let book = read(&self.prices);
            match activated {
                Ok(true) => {
                    if refreshed && book.has_key(front.key) {
                        if staged.first().is_some_and(|e| e.key == front.key) {
                            staged.remove(0);
                        }
                    } else {
                        self.rates_dirty.store(true, Ordering::Release);
                        return Err(
                            "activated rate card not yet visible in refreshed history".to_owned()
                        );
                    }
                }
                Ok(false) => {
                    if book.has_key(front.key) {
                        if staged.first().is_some_and(|e| e.key == front.key) {
                            staged.remove(0);
                        }
                    } else if refreshed {
                        if let Some(first) = staged.first_mut() {
                            prices::rebase(Arc::make_mut(first), &book);
                        }
                        self.rates_dirty.store(true, Ordering::Release);
                        return Err("rate card history moved; rebased for retry".to_owned());
                    } else {
                        self.rates_dirty.store(true, Ordering::Release);
                        return Err("rate card history refresh failed after conflict".to_owned());
                    }
                }
                Err(why) => {
                    crate::pipeline::warn(&why);
                    self.rates_dirty.store(true, Ordering::Release);
                    return Err(why);
                }
            }
        }
    }

    impl_one! {
        /// Stages `sheet` (resolved by `actor`) as the next active price-history era for newly sealed units.
        fn stage(&self, book: &prices::Book, sheet: Vec<u8>, actor: &str) { self.stage_locked(&mut lock(&self.staged), book, sheet, actor, now_ms()); }
        fn stage_locked(&self, staged: &mut Vec<Arc<prices::Entry>>, book: &prices::Book, sheet: Vec<u8>, actor: &str, at_ms: u64) { let key = self.entry_key(book); let after = staged.last().map(|last| { let mut b = prices::Book::default(); b.entries.push(Arc::clone(last)); b.generation = book.generation; b }); if let Some(entry) = prices::change(after.as_ref().unwrap_or(book), &sheet, key, self.node, actor, at_ms) { staged.push(Arc::new(entry)); self.rates_dirty.store(true, Ordering::Release); } }
    }

    impl_one! {
        pub fn generation(&self) -> u64 { self.tree().generation }
        pub fn govern(&self, generation: u64, groups: Vec<Group>, frozen: Vec<String>) { let has_usage_limits = groups_have_usage_limits(&groups); *write(&self.tree) = Tree { generation, groups, frozen, has_usage_limits }; }
        pub(super) fn has_pending_money(&self) -> bool { !self.state().pending.is_empty() }
        pub(super) fn log_pending_unbilled(&self) { for (cell, delta) in &self.state().pending { crate::pipeline::warn(&format!("BUSBAR-8036: node_{:016x}'s pending money cell {cell:?} (delta {delta}) is unbilled", self.node)); } }
        pub(crate) fn try_reserve_plane_row(&self) -> Result<bool, ()> { if !self.notary_live.load(Ordering::Acquire) || !self.journal_has_store() { return Ok(false); } try_add_plane_slots(&self.plane_audit.2, 1).then_some(true).ok_or(()) }
        /// Whether so many plane rows wait that a new request should wait too. At `PLANE_SHUT_AT` it should not: admission refuses it at once.
        pub(crate) fn plane_rows_crowded(&self) -> bool { (PLANE_PACE_AT..PLANE_SHUT_AT).contains(&self.plane_audit.2.load(Ordering::Acquire)) && self.notary_live.load(Ordering::Acquire) && self.journal_has_store() }
        /// Holds a request that has reserved nothing yet until the writer has made room, for a bounded time.
        pub(crate) async fn pace_plane_rows(&self) { let (most, look) = (std::time::Duration::from_millis(PLANE_PACE_MS.0), std::time::Duration::from_millis(PLANE_PACE_MS.1)); let (began, drained) = (std::time::Instant::now(), Arc::clone(&lock(&self.plane_audit.0).drained_notify)); while self.plane_rows_crowded() && began.elapsed() < most { let _ = busbar_host::carriers::within(look, drained.notified()).await; } }
        pub(crate) fn release_plane_slots(&self, n: usize) { sub_plane_slots(&self.plane_audit.2, n); }
        pub(crate) fn record_plane_audit_overflow(&self, n: usize) { if n > 0 { let mut q = lock(&self.plane_audit.0); q.unpersisted_overflow = q.unpersisted_overflow.saturating_add(n); } }
        fn queued_journal(&self) -> usize { self.intake_len.load(Ordering::Acquire).saturating_add(self.chain_rows.load(Ordering::Acquire)) }
        fn uncommitted(&self) -> usize { self.active_journal.load(Ordering::Acquire).saturating_add(self.queued_journal()) }
        // Read active reservations before intake, and intake before the chain: transfers publish the destination before releasing the source.
        fn reserve_journal(&self) -> bool { self.active_journal.fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| active.checked_add(1).filter(|&next| next.saturating_add(self.queued_journal()) <= chain::HELD_MOST.0 / 8 * 7)).is_ok() }
        // An eighth of the bound is kept for what is already admitted.
        fn journal_shut(&self) -> bool { self.journal_full.load(Ordering::Acquire) || self.uncommitted() >= chain::HELD_MOST.0 / 8 * 7 || self.intake_bytes.load(Ordering::Acquire).saturating_add(self.chain_bytes.load(Ordering::Acquire)) >= chain::HELD_MOST.1 / 8 * 7 }
        pub fn money_unavailable(&self) -> bool { self.money_terminal.load(Ordering::Acquire) || self.latch.is_stalled() }
        pub fn admit(&self, group: Option<&str>, money: bool) -> Result<Hold<'_>, Refused> { self.admit_with_slots(group, None, None, money, 0) }
        pub fn admit_for(&self, group: Option<&str>, member_set: Option<&str>, money: bool) -> Result<Hold<'_>, Refused> { self.admit_with_slots(group, None, member_set, money, 0) }
        pub fn admit_on(&self, group: Option<&str>, instance: &str, member_set: Option<&str>, money: bool) -> Result<Hold<'_>, Refused> { self.admit_with_slots(group, Some(instance), member_set, money, 0) }
        // Atomically verifies no rates are pending activation and extracts pending money cells under `staged` -> `state`.
        fn take_pending_if_rates_durable(&self, now0: u64, today0: u64, windows0: &[u64], writer_has_pending: bool, writer_has_meter_before: impl FnOnce(u64) -> bool) -> Result<Option<BTreeMap<money::Row, i128>>, bool> { let staged = lock(&self.staged); let rates_pending = !staged.is_empty() || self.rates_dirty.load(Ordering::Acquire) || lock(&self.rated).is_some(); let mut state = self.state(); if now0 >= state.last_use_prune.saturating_add(60) { let mut keep = windows0.to_vec(); for &s in state.reserved.keys().map(|(_, s)| s).chain(state.pinned_windows.keys()) { if !keep.contains(&s) { keep.push(s); } } chain::prune_live_use(&mut state.live_use, &keep, &keep, now0); state.last_use_prune = now0; } let pending_any = writer_has_pending || !state.pending.is_empty(); if rates_pending { return Err(pending_any); } let taken = std::mem::take(&mut state.pending); if !taken.is_empty() { self.latch.take(); } let has_write = writer_has_pending || !taken.is_empty(); if !has_write && state.evicted_before_day >= today0 { return Ok(None); } let ev = state.evicted_before_day; if has_write && (writer_has_meter_before(ev) || taken.keys().any(|r| matches!(r, money::Row::Meter(c) if c.day < ev))) { state.money_committing = true; state.money_commit_epoch = state.money_commit_epoch.wrapping_add(1); } Ok(Some(taken)) }
    }

    impl_one! {
        /// Returns whether `unit`'s cumulative spend (at arrival-time pricing) plus settled and reserved live spend hit any hard budget on `group`.
        pub fn budget_dried(&self, group: Option<&str>, unit: &Unit) -> bool { self.budget_dried_into(group, unit, None) }
        fn budget_dried_into(&self, group: Option<&str>, unit: &Unit, mut hold: Option<HoldParts<'_>>) -> bool { if !unit.money || group.is_none() { return false; } else if self.check_prices_ok().is_err() { return true; } let tree = self.tree(); if !tree.has_usage_limits { return false; } let groups = chain(&tree.groups, group); let has_money = groups.iter().any(|g| g.limits.iter().any(|l| l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, unit.named.as_deref()))); if !has_money || (hold.is_none() && !groups.iter().any(|g| g.limits.iter().any(|l| !l.finish_on_exhaustion && l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, unit.named.as_deref())))) { return false; } let snap_g = read(&self.pricing); let (staged, book, mut state) = (lock(&self.staged), read(&self.prices), self.state()); let snap = Arc::clone(&snap_g); drop(snap_g); let now_ms_v = now_ms(); let price_ms = if unit.arrived_ms != 0 { unit.arrived_ms } else { now_ms_v }; let win_now = price_ms / 1000; let arrival_entry = Self::entry_at(&staged, &book, price_ms); let sheet = match arrival_entry { Some(entry) => entry.rate_sheet(&unit.instance), None => snap.cards.iter().find(|(i, _)| i.as_str() == unit.instance.as_ref()).map(|(_, s)| s) }; let invalid_fee = sheet.is_some_and(|s| s.invalid_fees); let costs = price_with_sheet(sheet, unit).1.or_else(|| { let s = sheet?; if s.invalid_fees { return None; } let lane = unit.member.as_deref().and_then(|m| s.lane(m))?; let mut filtered = unit.clone(); filtered.classes.retain(|(c, _)| lane.iter().any(|(k, _)| k.as_str() == c.as_ref())); price_with_sheet(Some(s), &filtered).1 }); let has_usage = unit.classes.iter().any(|(_, m)| *m > 0) || unit.session_fees > 0 || unit.request_fees.unwrap_or(0) > 0; let unit_total = match costs { Some((_, t)) => t, None if !has_usage && !invalid_fee => 0, None => return true }; let mut dried = false; for g in &groups { for limit in &g.limits { if !limit_matches(limit, unit.named.as_deref()) || limit.metric != Metric::Budget || limit.unit.is_some() { continue; } let (bucket, rkey) = (bucket_of(g, limit), reserve_key(g, limit)); let (start, already) = if let Some((h_res, h_pin, admit_sec, h_floor)) = hold.as_mut() { let start = h_res.iter().find(|(k, _, _)| k == &rkey).map(|(_, s, _)| *s).or_else(|| (*admit_sec != 0).then(|| bounds(limit.per, *admit_sec).map_or(0, |(s, _)| s)).filter(|s| *s == 0 || h_pin.contains(s))).unwrap_or_else(|| bounds(limit.per, win_now).map_or(0, |(s, _)| s)); if unit_total > 0 { if start != 0 && !h_pin.contains(&start) { *state.pinned_windows.entry(start).or_insert(0) += 1; h_pin.push(start); } **h_floor = (**h_floor).max(unit_total); if let Some(entry) = h_res.iter_mut().find(|(k, s, _)| k == &rkey && *s == start) { if unit_total > entry.2 { win_add(&mut state.reserved, &rkey, start, unit_total - entry.2); entry.2 = unit_total; } (start, entry.2) } else { win_add(&mut state.reserved, &rkey, start, unit_total); h_res.push((rkey.clone(), start, unit_total)); (start, unit_total) } } else { (start, h_res.iter().find(|(k, s, _)| k == &rkey && *s == start).map_or(0, |(_, _, a)| *a)) } } else { (bounds(limit.per, win_now).map_or(0, |(s, _)| s), 0) }; if !limit.finish_on_exhaustion { let Ok(spent) = try_use_sum_priced(&state, &bucket, start, true, &book, &staged, &snap.cards, (true, true)) else { return true; }; let others = win_get(&state.reserved, &rkey, start).saturating_sub(already); if spent.saturating_add(others).saturating_add(unit_total) >= limit.amount * NANOS_PER_MINOR { dried = true; } } } } dried }
        pub(crate) fn admit_with_slots(&self, group: Option<&str>, instance: Option<&str>, member_set: Option<&str>, money: bool, already_reserved: usize) -> Result<Hold<'_>, Refused> { self.admit_with_candidates((group, instance, member_set), None, None, money, already_reserved) }
    /// Admit: the unit of a key in `group` on a route that moves money (`money`) or not is refused when the group or
    /// an ancestor is frozen, and held to every limit of the group and its ancestors; admitted, it is counted and
    /// holds its `concurrent` places until the hold drops.
    pub(crate) fn admit_with_candidates(&self, scope: (Option<&str>, Option<&str>, Option<&str>), candidates_override: Option<&[&str]>, arrived_ms: Option<u64>, money: bool, already_reserved: usize) -> Result<Hold<'_>, Refused> { self.admit_core(scope, candidates_override, arrived_ms, (money, false), None, already_reserved) }
    pub(crate) fn admit_for_route(&self, scope: (Option<&str>, Option<&str>, Option<&str>), candidates_override: Option<&[&str]>, arrived_ms: Option<u64>, opts: (bool, bool), charges: Option<&[String]>, already_reserved: usize) -> Result<Hold<'_>, Refused> { self.admit_core(scope, candidates_override, arrived_ms, opts, charges, already_reserved) }
    fn admit_core( &self, (group, instance, member_set): (Option<&str>, Option<&str>, Option<&str>), candidates_override: Option<&[&str]>, arrived_ms: Option<u64>, (money, defer_est): (bool, bool), charges: Option<&[String]>, already_reserved: usize, ) -> Result<Hold<'_>, Refused> { let mut hold = Hold { ledger: self, held: Vec::new(), reserved: Vec::new(), pinned: Vec::new(), admit_sec: 0, floor: 0, attached: false, pricing: None, charges: None, admitted: Vec::new(), plane_reserved: 0, journal_reserved: false, }; let fail = |metric, text, disabled, stalled, unpriced| { Err(Refused { metric, text, retry_s: None, disabled, stalled, unit_budget: false, unpriced, }) }; if money { if self.money_terminal.load(Ordering::Acquire) { return fail(Metric::Budget, "money writer stopped; billing durability unavailable".into(), false, true, false); }
            if self.latch.is_stalled() { return fail(Metric::Budget, "money has not been committed within the stall limit".into(), false, true, false); } }
        if already_reserved == 0 && self.plane_audit.2.load(Ordering::Acquire) >= PLANE_SHUT_AT && self.notary_live.load(Ordering::Acquire) && self.journal_has_store() { return fail( Metric::Requests, "plane audit evidence queue is at capacity; durability unavailable".into(), false, true, false, ); }
        let reserve = self.notary_live.load(Ordering::Acquire) && self.wal.get().is_some(); if self.journal_shut() || (reserve && !self.reserve_journal()) { return fail(Metric::Requests, "audit journal is at capacity; durability unavailable".into(), false, true, false); } hold.journal_reserved = reserve; if group.is_none() { return Ok(hold); } hold.charges = charges.map(<[String]>::to_vec); let tree = self.tree(); let groups = chain(&tree.groups, group); if let Some(missing) = group.filter(|_| groups.is_empty()) { return fail( Metric::Budget, format!("Your quota configuration is incomplete (group '{missing}' is not configured). Please contact your administrator."), false, false, false, ); }
            if let Some(g) = groups.iter().find(|g| tree.frozen.contains(&g.name)) { return fail( Metric::Requests, format!("Your API key does not currently have access to this resource (group '{}' is disabled).", g.name), true, false, false, ); }
            if groups.iter().all(|g| g.limits.is_empty()) { return Ok(hold); } let snap_g = read(&self.pricing); let (staged, book, mut state) = ( money.then(|| lock(&self.staged)), money.then(|| read(&self.prices)), self.state(), ); if money { let ts = arrived_ms.filter(|&t| t != 0).map_or_else(now_ms, |t| t.min(now_ms())); self.last_admit_ms.fetch_max(ts, Ordering::AcqRel); }; let snap = Arc::clone(&snap_g); drop(snap_g); let chain = groups; let wall_now = now_ms() / 1000; let now = effective_win_now(arrived_ms, wall_now); hold.admit_sec = now;
        let has_money_budget = money && chain.iter().any(|g| g.limits.iter().any(|l| l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, member_set))); let arrival_entry = if money { arrived_ms.filter(|&t| t != 0).and_then(|t| Self::entry_at(staged.as_deref()?, book.as_deref()?, t)) } else { None }; hold.pricing = Some((Arc::clone(&snap), arrival_entry.cloned())); let active_expected = if arrival_entry.is_some() { arrived_ms.filter(|&t| t != 0).map_or(snap.expected.as_slice(), |t| snap.expected_at(t)) } else { snap.expected.as_slice() }; let estimate_of = |word: &str| -> u128 { active_expected .iter() .filter(|(inst, class, _)| { charges.is_none_or(|a| a.iter().any(|n| n == class)) && instance.is_none_or(|i| inst.is_empty() || inst == i) && (class == word || snap.sums .iter() .any(|s| (inst.is_empty() || s.instance == *inst) && s.name == word && s.classes.iter().any(|c| c == class))) }) .map(|(_, _, n)| u128::from(*n) * MICROS) .sum() }; let money_est = if has_money_budget { let active_cards = arrival_entry.map_or(SheetSource::Slice(&snap.cards), |e| SheetSource::Map(&e.cards)); if defer_est { instance.and_then(|t| active_cards.get(t)).map_or(Ok(0), |s| if s.invalid_fees { Err(format!("rate card for `{}` has invalid authored fees", instance.unwrap_or(""))) } else { Ok(s.fee_minor.saturating_mul(NANOS_PER_MINOR)) }) } else { let candidates: Option<Vec<&str>> = if let Some(ov) = candidates_override { Some(ov.to_vec()) } else { member_set.and_then(|ms| snap.set_members.iter().find(|(inst, s, _)| s == ms && instance.is_none_or(|i| inst.is_empty() || inst == i)).map(|(_, _, v)| v.iter().map(String::as_str).collect())) }; money_estimate_of(active_cards, instance, active_expected, candidates.as_deref(), charges) } } else { Ok(0) }; let over_cap = |used: u128, held: u128, est: u128, cap: u128| { let base = used.saturating_add(held); if est > 0 { base.saturating_add(est) > cap } else { base >= cap } }; for g in &chain {
            for limit in g.limits.iter().filter(|l| limit_matches(l, member_set)) { let start = bounds(limit.per, now).map_or(0, |(s, _)| s); let bucket = bucket_of(g, limit); let rkey = reserve_key(g, limit); let over = match limit.metric { Metric::Concurrent => { let ck = concurrent_key(g, limit); state.inflight.get(&ck).copied().unwrap_or(0) >= limit.amount } Metric::Requests => {
                        // This process's admissions, and every other node's committed requests of the window.
                        win_get(&state.admitted, &bucket, start) + use_sum(&state, &bucket, start, false, &requests_of) >= limit.amount } Metric::Budget if limit.unit.is_some() => { let word = limit.word(); let used = use_sum(&state, &bucket, start, true, &|c, n| { units_in(&snap.sums, c, n, word) }); over_cap( used, win_get(&state.reserved, &rkey, start), estimate_of(word), limit.amount * MICROS, ) } Metric::Budget if money => { if let Err((_, why)) = self.check_prices_ok() { return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false, true, false); } let empty = prices::Book::default();
                        let spent = match try_use_sum_priced( &state, &bucket, start, true, book.as_deref().map(Arc::as_ref).unwrap_or(&empty), staged.as_deref().map_or(&[], Vec::as_slice), &snap.cards, (true, true), ) { Ok(v) => v, Err((code, why)) => { return fail( Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false, code == "price_history_corrupt", code == "unpriced_class", ); } }; let held = win_get(&state.reserved, &rkey, start); if spent.saturating_add(held) >= limit.amount * NANOS_PER_MINOR { true } else { let est = match &money_est { Ok(v) => *v, Err(why) => return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false, false, true) }; over_cap(spent, held, est, limit.amount * NANOS_PER_MINOR) } }
                    // Admitted work may cross the cap; subsequent admissions fail once the window reaches it.
                    Metric::Tokens | Metric::Unit => { let word = limit.word(); use_sum(&state, &bucket, start, true, &|c, n| { units_in(&snap.sums, c, n, word) }) >= limit.amount * MICROS } Metric::Budget => false, }; if over { return Err(refused(g, limit, wall_now)); } } } if (state.admitted.len() > 256 || state.admitted_exp.1.len() > 256) && wall_now >= state.admitted_exp.0.saturating_add(60) { let st = &mut *state; st.admitted_exp.0 = wall_now; let (adm, exp, pin) = (&mut st.admitted, &mut st.admitted_exp.1, &st.pinned_windows); adm.retain(|k, _| k.1 == 0 || pin.contains_key(&k.1) || exp.get(k).is_none_or(|&e| e.saturating_add(60) >= wall_now)); exp.retain(|k, _| adm.contains_key(k)); } for g in &chain { for limit in g.limits.iter().filter(|l| limit_matches(l, member_set)) { let (start, end) = bounds(limit.per, now).unwrap_or((0, 0)); if limit.metric == Metric::Requests { let bucket = bucket_of(g, limit); if !hold.admitted.iter().any(|(k, s)| k == &bucket && *s == start) { win_add(&mut state.admitted, &bucket, start, 1); if end != 0 { state.admitted_exp.1.insert((bucket.clone(), start), end); } hold.admitted.push((bucket, start)); }
                } else if limit.metric == Metric::Budget { if money && limit.unit.is_none() && start != 0 && !hold.pinned.contains(&start) { *state.pinned_windows.entry(start).or_insert(0) += 1; hold.pinned.push(start); } let est = limit .unit .as_deref() .map_or(if money { money_est.as_ref().copied().unwrap_or(0) } else { 0 }, estimate_of); if est > 0 { let rkey = reserve_key(g, limit); if !hold.reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) { win_add(&mut state.reserved, &rkey, start, est); hold.reserved.push((rkey, start, est)); } } } else if limit.metric == Metric::Concurrent { let ck = concurrent_key(g, limit); if !hold.held.contains(&ck) { *state.inflight.entry(ck.clone()).or_insert(0) += 1; hold.held.push(ck); } } } }; for g in &chain { for limit in g.limits.iter().filter(|l| l.metric != Metric::Concurrent) { if let Some((start, _)) = bounds(limit.per, now) { if start != 0 && !hold.pinned.contains(&start) { *state.pinned_windows.entry(start).or_insert(0) += 1; hold.pinned.push(start); } } } }; drop(state); Ok(hold) }
    // Atomically checks and accrues newly scoped `member_set` limits and optional monetary repricing under one lock.
    fn admit_scoped_into(&self, (hold_held, hold_reserved, hold_pinned, hold_admitted): HoldVecs<'_>, (admit_sec, hold_pricing, charges): HoldMeta<'_>, (group, instance, member_set): (Option<&str>, Option<&str>, Option<&str>), (candidates_override, arrived_ms, money, reprice_floor, defer_est): (Option<&[&str]>, Option<u64>, bool, Option<u128>, bool)) -> Result<(), Refused> { let Some(gname) = group else { return Ok(()); }; let fail = |metric, text, stalled, unpriced| Err(Refused { metric, text, retry_s: None, disabled: false, stalled, unit_budget: false, unpriced }); let tree = self.tree(); let groups = chain(&tree.groups, Some(gname)); let has_scoped = member_set.is_some_and(|ms| groups.iter().any(|g| g.limits.iter().any(|l| l.member_set.as_deref() == Some(ms)))); let do_reprice = reprice_floor.is_some() && money && !defer_est && candidates_override.is_some() && groups.iter().any(|g| g.limits.iter().any(|l| l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, member_set))); if !has_scoped && !do_reprice { return Ok(()); }
            let snap_g = read(&self.pricing); let (staged, book, mut state) = (money.then(|| lock(&self.staged)), money.then(|| read(&self.prices)), self.state()); if money { let ts = arrived_ms.filter(|&t| t != 0).map_or_else(now_ms, |t| t.min(now_ms())); self.last_admit_ms.fetch_max(ts, Ordering::AcqRel); }; let snap = Arc::clone(&snap_g); drop(snap_g); let chain = groups; let wall_now = now_ms() / 1000; let eff_now = effective_win_now(arrived_ms, wall_now); let pre_pinned = hold_pinned.clone(); let win_bounds = |per| (admit_sec != 0).then(|| bounds(per, admit_sec).unwrap_or((0, 0))).filter(|(s, _)| *s == 0 || pre_pinned.contains(s)).unwrap_or_else(|| bounds(per, eff_now).unwrap_or((0, 0)));
        let has_scoped_money = money && member_set.is_some_and(|ms| chain.iter().any(|g| g.limits.iter().any(|l| l.metric == Metric::Budget && l.unit.is_none() && l.member_set.as_deref() == Some(ms)))); let do_reprice = reprice_floor.is_some() && money && !defer_est && candidates_override.is_some() && chain.iter().any(|g| g.limits.iter().any(|l| l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, member_set))); let (base_snap, arrival_entry) = match hold_pricing { Some((p, e)) => (p, e.as_ref()), None => (&snap, if has_scoped_money || do_reprice { arrived_ms.filter(|&t| t != 0).and_then(|t| Self::entry_at(staged.as_deref()?, book.as_deref()?, t)) } else { None }) }; let active_expected = if arrival_entry.is_some() { arrived_ms.filter(|&t| t != 0).map_or(base_snap.expected.as_slice(), |t| base_snap.expected_at(t)) } else { base_snap.expected.as_slice() }; let estimate_of = |word: &str| -> u128 { active_expected.iter().filter(|(inst, class, _)| charges.is_none_or(|a| a.iter().any(|n| n == class)) && instance.is_none_or(|i| inst.is_empty() || inst == i) && (class == word || base_snap.sums.iter().any(|s| (inst.is_empty() || s.instance == *inst) && s.name == word && s.classes.iter().any(|c| c == class)))).map(|(_, _, n)| u128::from(*n) * MICROS).sum() }; let money_est = if (has_scoped_money && !defer_est) || do_reprice { let candidates: Option<Vec<&str>> = if let Some(ov) = candidates_override { Some(ov.to_vec()) } else { member_set.and_then(|ms| snap.set_members.iter().find(|(inst, s, _)| s == ms && instance.is_none_or(|i| inst.is_empty() || inst == i)).map(|(_, _, v)| v.iter().map(String::as_str).collect())) }; let active_cards = arrival_entry.map_or(SheetSource::Slice(&base_snap.cards), |e| SheetSource::Map(&e.cards)); money_estimate_of(active_cards, instance, active_expected, candidates.as_deref(), charges) } else { Ok(0) }; let over_cap = |used: u128, held: u128, est: u128, cap: u128| { let base = used.saturating_add(held); if est > 0 { base.saturating_add(est) > cap } else { base >= cap } }; let empty = prices::Book::default(); if let Some(ms) = member_set { for g in &chain { for limit in g.limits.iter().filter(|l| l.member_set.as_deref() == Some(ms)) { let (start, _) = win_bounds(limit.per); let (bucket, rkey) = (bucket_of(g, limit), reserve_key(g, limit)); let over = match limit.metric { Metric::Concurrent => { let ck = concurrent_key(g, limit); !hold_held.contains(&ck) && state.inflight.get(&ck).copied().unwrap_or(0) >= limit.amount } Metric::Requests => !hold_admitted.iter().any(|(k, s)| k == &bucket && *s == start) && win_get(&state.admitted, &bucket, start) + use_sum(&state, &bucket, start, false, &requests_of) >= limit.amount,
                    Metric::Budget if limit.unit.is_some() => !hold_reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) && over_cap(use_sum(&state, &bucket, start, true, &|c, n| units_in(&snap.sums, c, n, limit.word())), win_get(&state.reserved, &rkey, start), estimate_of(limit.word()), limit.amount * MICROS), Metric::Budget if money => { if hold_reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) { false } else { if let Err((_, why)) = self.check_prices_ok() { return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), true, false); } let spent = match try_use_sum_priced(&state, &bucket, start, true, book.as_deref().map(Arc::as_ref).unwrap_or(&empty), staged.as_deref().map_or(&[], Vec::as_slice), &snap.cards, (true, true)) { Ok(v) => v, Err((code, why)) => return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), code == "price_history_corrupt", code == "unpriced_class"), }; let held = win_get(&state.reserved, &rkey, start); if spent.saturating_add(held) >= limit.amount * NANOS_PER_MINOR { true } else { let est = match &money_est { Ok(v) => *v, Err(why) => return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false, true) }; over_cap(spent, held, est, limit.amount * NANOS_PER_MINOR) } } } Metric::Tokens | Metric::Unit => use_sum(&state, &bucket, start, true, &|c, n| units_in(&snap.sums, c, n, limit.word())) >= limit.amount * MICROS, Metric::Budget => false, };
                if over { return Err(refused(g, limit, wall_now)); } } } }; let mut plan: Vec<(String, u64, u128)> = Vec::new(); let mut reprice_est = 0u128; if do_reprice { if let Err((_, why)) = self.check_prices_ok() { return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), true, false); }; let raw = match &money_est { Ok(v) => *v, Err(why) => return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false, true) }; reprice_est = raw.max(reprice_floor.unwrap_or(0)); for g in &chain { for limit in g.limits.iter().filter(|l| l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, member_set)) { if member_set.is_some() && limit.member_set.as_deref() == member_set && !hold_reserved.iter().any(|(k, _, _)| k == &reserve_key(g, limit)) { continue; } let (bucket, rkey) = (bucket_of(g, limit), reserve_key(g, limit)); let start = hold_reserved.iter().find(|(k, _, _)| k == &rkey).map(|(_, s, _)| *s).unwrap_or_else(|| win_bounds(limit.per).0); let already = hold_reserved.iter().find(|(k, s, _)| k == &rkey && *s == start).map_or(0, |(_, _, a)| *a); let spent = match try_use_sum_priced(&state, &bucket, start, true, book.as_deref().map(Arc::as_ref).unwrap_or(&empty), staged.as_deref().map_or(&[], Vec::as_slice), &snap.cards, (true, true)) { Ok(v) => v, Err((code, why)) => return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), code == "price_history_corrupt", code == "unpriced_class") }; let others = win_get(&state.reserved, &rkey, start).saturating_sub(already); let base = spent.saturating_add(others); let cap = limit.amount * NANOS_PER_MINOR; let over = if reprice_est > already { base.saturating_add(reprice_est) > cap } else if !limit.finish_on_exhaustion { if reprice_est > 0 { base.saturating_add(reprice_est) > cap } else { base >= cap } } else { false }; if over { return Err(refused(g, limit, wall_now)); }; if !plan.iter().any(|(k, s, _)| k == &rkey && *s == start) { plan.push((rkey, start, already)); } } } }; if let Some(ms) = member_set { for g in &chain { for limit in g.limits.iter().filter(|l| l.member_set.as_deref() == Some(ms)) { let (start, end) = win_bounds(limit.per); if limit.metric == Metric::Requests { let bucket = bucket_of(g, limit); if !hold_admitted.iter().any(|(k, s)| k == &bucket && *s == start) { win_add(&mut state.admitted, &bucket, start, 1); if end != 0 { state.admitted_exp.1.insert((bucket.clone(), start), end); } hold_admitted.push((bucket, start)); } } else if limit.metric == Metric::Budget { if money && limit.unit.is_none() && start != 0 && !hold_pinned.contains(&start) { *state.pinned_windows.entry(start).or_insert(0) += 1; hold_pinned.push(start); } let est = limit.unit.as_deref().map_or(if money { money_est.as_ref().copied().unwrap_or(0) } else { 0 }, estimate_of); if est > 0 { let rkey = reserve_key(g, limit);
                        if !hold_reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) { win_add(&mut state.reserved, &rkey, start, est); hold_reserved.push((rkey, start, est)); } } } else if limit.metric == Metric::Concurrent { let ck = concurrent_key(g, limit); if !hold_held.contains(&ck) { *state.inflight.entry(ck.clone()).or_insert(0) += 1; hold_held.push(ck); } } } } }; for (rkey, start, already) in plan { if start != 0 && !hold_pinned.contains(&start) { *state.pinned_windows.entry(start).or_insert(0) += 1; hold_pinned.push(start); }; if reprice_est > already { win_add(&mut state.reserved, &rkey, start, reprice_est - already); if let Some(entry) = hold_reserved.iter_mut().find(|(k, s, _)| k == &rkey && *s == start) { entry.2 = reprice_est; } else { hold_reserved.push((rkey, start, reprice_est)); } } else if reprice_est < already { win_sub(&mut state.reserved, &rkey, start, already - reprice_est); if let Some(entry) = hold_reserved.iter_mut().find(|(k, s, _)| k == &rkey && *s == start) { entry.2 = reprice_est; } } } Ok(()) }
    /// Reprices and adjusts monetary reservations for fallback/resolved candidates against `original_set`'s limits at arrival-time pricing, never shrinking below `floor`.
    fn reprice_reserved_into(&self, (hold_reserved, hold_pinned, (admit_sec, hold_pricing, charges)): RepriceTarget<'_>, (group, instance, original_set): (Option<&str>, Option<&str>, Option<&str>), (fb_set, candidates_override): (Option<&str>, Option<&[&str]>), (arrived_ms, money, floor): (Option<u64>, bool, u128)) -> Result<u128, Refused> { let Some(gname) = group.filter(|_| money) else { return Ok(0); }; let fail = |text, stalled, unpriced| Err(Refused { metric: Metric::Budget, text, retry_s: None, disabled: false, stalled, unit_budget: false, unpriced }); let tree = self.tree(); let groups = chain(&tree.groups, Some(gname)); let has_money = groups.iter().any(|g| g.limits.iter().any(|l| l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, original_set))); if !has_money { return Ok(0); } let snap_g = read(&self.pricing); let (staged, book, mut state) = (lock(&self.staged), read(&self.prices), self.state()); let snap = Arc::clone(&snap_g); drop(snap_g); if let Err((_, why)) = self.check_prices_ok() { return fail(format!("cannot establish monetary budget spend: {why}"), true, false); } let candidates: Option<Vec<&str>> = if let Some(ov) = candidates_override { Some(ov.to_vec()) } else { fb_set.and_then(|ms| snap.set_members.iter().find(|(inst, s, _)| s == ms && instance.is_none_or(|i| inst.is_empty() || inst == i)).map(|(_, _, v)| v.iter().map(String::as_str).collect())) }; let (base_snap, arrival_entry) = match hold_pricing { Some((p, e)) => (p, e.as_ref()), None => (&snap, arrived_ms.filter(|&t| t != 0).and_then(|t| Self::entry_at(&staged, &book, t))) }; let active_cards = arrival_entry.map_or(SheetSource::Slice(&base_snap.cards), |e| SheetSource::Map(&e.cards)); let active_expected = if arrival_entry.is_some() { arrived_ms.filter(|&t| t != 0).map_or(base_snap.expected.as_slice(), |t| base_snap.expected_at(t)) } else { base_snap.expected.as_slice() }; let raw_est = match money_estimate_of(active_cards, instance, active_expected, candidates.as_deref(), charges) { Ok(v) => v, Err(why) => return fail(format!("cannot establish monetary budget spend: {why}"), false, true) }; let new_est = raw_est.max(floor); let chain = chain(&tree.groups, Some(gname)); let wall_now = now_ms() / 1000; let eff_now = effective_win_now(arrived_ms, wall_now); let mut plan: Vec<(String, u64, u128)> = Vec::new(); for g in &chain { for limit in g.limits.iter().filter(|l| l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, original_set)) { let (bucket, rkey) = (bucket_of(g, limit), reserve_key(g, limit)); let start = hold_reserved.iter().find(|(k, _, _)| k == &rkey).map(|(_, s, _)| *s).or_else(|| (admit_sec != 0).then(|| bounds(limit.per, admit_sec).map_or(0, |(s, _)| s)).filter(|s| *s == 0 || hold_pinned.contains(s))).unwrap_or_else(|| bounds(limit.per, eff_now).map_or(0, |(s, _)| s)); let already = hold_reserved.iter().find(|(k, s, _)| k == &rkey && *s == start).map_or(0, |(_, _, a)| *a); let spent = match try_use_sum_priced(&state, &bucket, start, true, &book, &staged, &snap.cards, (true, true)) { Ok(v) => v, Err((code, why)) => return fail(format!("cannot establish monetary budget spend: {why}"), code == "price_history_corrupt", code == "unpriced_class") }; let others = win_get(&state.reserved, &rkey, start).saturating_sub(already); let base = spent.saturating_add(others); let cap = limit.amount * NANOS_PER_MINOR; let over = if new_est > already { base.saturating_add(new_est) > cap } else if !limit.finish_on_exhaustion { if new_est > 0 { base.saturating_add(new_est) > cap } else { base >= cap } } else { false }; if over { return Err(refused(g, limit, wall_now)); }; if !plan.iter().any(|(k, s, _)| k == &rkey && *s == start) { plan.push((rkey, start, already)); } } } for (rkey, start, already) in plan { if start != 0 && !hold_pinned.contains(&start) { *state.pinned_windows.entry(start).or_insert(0) += 1; hold_pinned.push(start); }; if new_est > already { win_add(&mut state.reserved, &rkey, start, new_est - already); if let Some(entry) = hold_reserved.iter_mut().find(|(k, s, _)| k == &rkey && *s == start) { entry.2 = new_est; } else { hold_reserved.push((rkey, start, new_est)); } } else if new_est < already { win_sub(&mut state.reserved, &rkey, start, already - new_est); if let Some(entry) = hold_reserved.iter_mut().find(|(k, s, _)| k == &rkey && *s == start) { entry.2 = new_est; } } } Ok(new_est) }
        /// `GET /groups/{name}/usage`: returns `Ok(None)` when absent, `Err(...)` when rate cards cannot price usage or price history is corrupt.
        pub fn try_group_usage(&self, name: &str) -> Result<Option<String>, (&'static str, String)> { self.check_prices_ok()?; self.flush_intake(); let now = now_ms() / 1000; let snap = self.pricing_snap(); let tree = self.tree(); let Some(group) = tree.groups.iter().find(|g| g.name == name) else { return Ok(None); }; let mut scopes: Vec<(Per, Option<String>)> = Vec::new(); for limit in group.limits.iter().filter(|l| l.metric != Metric::Concurrent) { let key = (limit.per.unwrap_or(Per::Total), limit.member_set.clone()); if !scopes.contains(&key) { scopes.push(key); } } let enabled = !tree.frozen.iter().any(|frozen| frozen == name); let mut out = format!(r#"{{"group":{},"enabled":{enabled},"buckets":["#, quote(name)); let (staged, book, state) = (lock(&self.staged), read(&self.prices), self.state()); for (n, (window, member_set)) in scopes.into_iter().enumerate() { let start = bounds(Some(window), now).map_or(0, |(s, _)| s); let bucket = bucket_id(name, window.word(), member_set.as_deref().map(|s| (crate::frozen_customer_text::METRIC_LABEL_GROUP, s))); let cap_of = |metric: Metric| group.limits.iter().filter(|l| l.metric == metric && l.unit.is_none() && l.per.unwrap_or(Per::Total) == window && l.member_set == member_set).map(|l| l.amount).min(); let spent = try_use_sum_priced(&state, &bucket, start, true, &book, &staged, &snap.cards, (cap_of(Metric::Budget).is_some(), false))?; let requests = u64::try_from(use_sum(&state, &bucket, start, true, &requests_of)).unwrap_or(u64::MAX); let cents = spent / NANOS_PER_MINOR; let _ = write!(out, r#"{}{{"window":{},"requests":{requests},"units":"#, if n == 0 { "" } else { "," }, quote(window.word())); units(&mut out, &snap.sums, |unit| use_sum(&state, &bucket, start, true, &|c, n| units_in(&snap.sums, c, n, unit))); let _ = write!(out, r#","spend_cents":{cents}"#); if let Some(ref ms) = member_set { let _ = write!(out, r#","member_set":{}"#, quote(ms)); } let req_cap = cap_of(Metric::Requests); if let Some(cap) = req_cap { let _ = write!(out, r#","requests_cap":{cap}"#); } out.push_str(r#","unit_caps":["#); let mut ucaps: Vec<(&str, u128)> = Vec::new(); for l in group.limits.iter().filter(|l| l.per.unwrap_or(Per::Total) == window && l.member_set == member_set && (matches!(l.metric, Metric::Tokens | Metric::Unit) || (l.metric == Metric::Budget && l.unit.is_some()))) { let w = l.word(); if let Some(e) = ucaps.iter_mut().find(|(u, _)| *u == w) { e.1 = e.1.min(l.amount); } else { ucaps.push((w, l.amount)); } } for (i, (w, cap)) in ucaps.into_iter().enumerate() { let comma = if i == 0 { "" } else { "," }; let _ = write!(out, r#"{comma}{{"unit":{},"cap":{cap}}}"#, quote(w)); } out.push(']'); if let Some(cap) = cap_of(Metric::Budget) { let _ = write!(out, r#","budget_cap":{cap},"budget_remaining_cents":{}"#, cap.saturating_sub(cents)); } out.push('}'); } drop((state, book, staged, snap)); let _ = write!(out, r#"],"as_of":{now}}}"#); Ok(Some(out)) }
    }

    impl_one! {
        /// `GET /groups/{name}/usage` (compatibility wrapper for tests).
        pub fn group_usage(&self, name: &str) -> Option<String> { self.try_group_usage(name).ok().flatten() }
        pub fn unpriced(&self, instance: &str, name: &str) -> bool { self.has_cards.load(Ordering::Acquire) && self.pricing_snap().cards.iter().find(|(i, _)| i == instance).is_some_and(|(_, s)| !s.lanes.is_empty() && s.lane(name).is_none()) }
        /// Whether `unit`'s usage so far is priced past `nanos` nano-units; usage without a price costs nothing.
        pub(crate) fn spent_past(&self, unit: &Unit, nanos: u128) -> bool { price_with(&self.pricing_snap().cards, unit).1.is_some_and(|(_, total)| total > nanos) }
        /// What a call of one of `candidates` on `instance` is expected to cost, in nano-units: its plane's `expected_units` at the dearest rate, 0 when none is priced.
        pub(crate) fn expected_cost(&self, instance: &str, candidates: &[&str], charges: Option<&[String]>) -> u128 { let snap = self.pricing_snap(); money_estimate_of(SheetSource::Slice(&snap.cards), Some(instance), snap.expected_at(now_ms()), Some(candidates), charges).unwrap_or(0) }
        pub fn seal_admin(&self, status: u16) { self.seal(Unit { arrived_ms: now_ms(), instance: Cow::Borrowed(ADMIN), status, ..Unit::default() }); }
        pub fn record_position_checked(&self, cursor: &str) -> Result<u64, RecordErr> { let bad = || RecordErr::Malformed("the cursor is malformed"); let (node, next) = cursor.strip_prefix("rc1.").and_then(|c| c.split_once('.')).ok_or_else(bad)?; let node = u64::from_str_radix(node, 16).map_err(|_| bad())?; let next = next.parse().map_err(|_| bad())?; if node != self.node { return Err(RecordErr::Mismatch { cursor_node_id: format!("node_{node:016x}") }); } Ok(next) }
        pub fn record_position(&self, cursor: &str) -> Result<u64, (&'static str, &'static str)> { self.record_position_checked(cursor).map_err(|e| e.as_static_pair()) }
        pub fn records_check(&self, from: Option<u64>) -> Result<u64, (&'static str, String)> { self.flush_intake(); let oldest = self.state().sealed.front().map_or(1, |s| s.seq); if let Some(pos) = from { if pos < oldest { return Err(("cursor_expired", format!("rc1.{:016x}.{oldest}", self.node))); } return Ok(pos); } Ok(oldest) }
        pub fn validate_records_stream_query(&self, query: &str) -> Result<(usize, Option<u64>, Option<u64>), RecordErr> { self.parse_records_query(query, false).map(|(limit, cur, f)| (limit, cur, f.from_ms)) }
        pub fn validate_records_query(&self, query: &str, allow_wait: bool) -> Result<usize, (&'static str, &'static str)> { self.parse_records_query(query, allow_wait).map(|(limit, _, _)| limit).map_err(|e| e.as_static_pair()) }
        fn seek_from_ms(sealed: &VecDeque<Arc<Sealed>>, from_ms: Option<u64>) -> u64 { let Some(t) = from_ms else { return sealed.front().map_or(1, |s| s.seq); }; sealed.iter().find(|s| s.unit.arrived_ms >= t).map(|s| s.seq).unwrap_or_else(|| sealed.back().map_or(1, |s| s.seq + 1)) }
        pub fn records_stream_start(&self, asked: Option<u64>, from_ms: Option<u64>) -> Result<u64, RecordErr> { self.flush_intake(); let state = self.state(); if let Some(pos) = asked { if let Some(front) = state.sealed.front() { if pos < front.seq { return Err(RecordErr::Expired { oldest: format!("rc1.{:016x}.{}", self.node, front.seq) }); } } return Ok(pos); } Ok(Self::seek_from_ms(&state.sealed, from_ms)) }
        pub fn records_from(&self, query: &str, from: u64, max: usize) -> Result<StreamRows, (&'static str, String)> { self.records_from_scanned(query, from, max).map(|(_, rows)| rows).map_err(RecordErr::into_pair) }
    }

    #[cfg(test)]
    fn price(&self, unit: &Unit) -> (u32, Option<(Vec<u128>, u128)>) {
        price_with(&self.pricing_snap().cards, unit)
    }

    fn parse_records_query<'a>(
        &self,
        query: &'a str,
        allow_wait: bool,
    ) -> Result<(usize, Option<u64>, RecordFilters<'a>), RecordErr> {
        let (mut f, mut limit, mut cursor, mut wait_seen, mut attrs) = (
            RecordFilters::default(),
            None,
            None,
            false,
            Vec::<&'a str>::new(),
        );
        let invalid = |text: &str| RecordErr::InvalidQuery(text.to_owned());
        let bad_num = || invalid("a numeric query parameter is not an integer in its range");
        let dup = |n: &str| RecordErr::InvalidQuery(format!("duplicate `{n}`"));
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, raw) = pair
                .split_once('=')
                .ok_or_else(|| invalid("malformed query parameter"))?;
            let decoded = String::from_utf8_lossy(&busbar_plugin_sdk::codec::percent_decode_lossy(
                raw.as_bytes(),
                true,
            ))
            .into_owned();
            match name {
                "limit" if limit.is_none() => {
                    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(bad_num());
                    }
                    limit = Some(raw.parse::<usize>().unwrap_or(LIMIT_MAX).min(LIMIT_MAX));
                }
                "cursor" if cursor.is_none() => {
                    cursor = Some(self.record_position_checked(&decoded)?)
                }
                "from_ms" if f.from_ms.is_none() => {
                    f.from_ms = Some(raw.parse::<u64>().map_err(|_| bad_num())?)
                }
                "to_ms" if f.to_ms.is_none() => {
                    f.to_ms = Some(raw.parse::<u64>().map_err(|_| bad_num())?)
                }
                "wait" if allow_wait && !wait_seen => {
                    wait_seen = true;
                    raw.parse::<u64>()
                        .ok()
                        .filter(|&w| w <= 30)
                        .ok_or_else(bad_num)?;
                }
                "limit" | "cursor" | "from_ms" | "to_ms" | "wait"
                    if name != "wait" || allow_wait =>
                {
                    return Err(dup(name))
                }
                _ => {
                    match name {
                        "key" | "instance" | "group" | "target" | "outcome" | "kind"
                        | "provider" | "reason" | "unit" => {}
                        _ => {
                            let attr = name
                                .strip_prefix("attr.")
                                .filter(|a| !a.is_empty())
                                .ok_or_else(|| invalid("an unknown query parameter"))?;
                            attrs.push(attr);
                        }
                    }
                    if f.exact.iter().any(|(k, _)| *k == name) {
                        return Err(dup(name));
                    }
                    f.exact.push((name, decoded));
                }
            }
        }
        if !attrs.is_empty() {
            let exact = |name| {
                f.exact
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.as_str())
            };
            let (want_kind, want_inst) = (exact("kind"), exact("instance"));
            let snap = self.pricing_snap();
            let declared = &snap.attributes;
            if attrs.iter().any(|&attr| {
                !declared.iter().any(|a| {
                    a.name.as_ref() == attr
                        && want_kind.is_none_or(|k| plane_kind(&a.instance) == k)
                        && want_inst.is_none_or(|i| a.instance == i)
                })
            }) {
                return Err(invalid(
                    "an attribute filter names a fact no plane declares its records carry",
                ));
            }
        }
        Ok((limit.unwrap_or(LIMIT_DEFAULT), cursor, f))
    }

    impl_one! {
        fn record_admits(&self, f: &RecordFilters<'_>, sealed: &Sealed) -> bool { let unit = &sealed.unit; if f.to_ms.is_some_and(|to_ms| unit.arrived_ms >= to_ms) { return false; } f.exact.iter().all(|(name, want)| { let want = want.as_str(); if let Some(attr) = name.strip_prefix("attr.") { return unit.attributes.iter().any(|(n, v)| n.as_ref() == attr && v.as_ref() == want); } match *name { "key" => unit.key.as_deref() == Some(want), "group" => unit.group.as_deref() == Some(want), "provider" => unit.provider.as_deref() == Some(want), "outcome" => outcome(unit.end) == want, "target" => target(unit).as_deref() == Some(want), "reason" => record_reason(unit.end) == Some(want), "kind" => self.kind_for_instance(&unit.instance).as_deref() == Some(want), "unit" => format!("node_{:016x}.{:032x}.{}", self.node, self.boot_nonce, unit.request_id) == want, _ => unit.instance.as_ref() == want } }) }
        pub fn records_from_scanned(&self, query: &str, from: u64, max: usize) -> Result<StreamPage, RecordErr> { let (_, _, f) = self.parse_records_query(query, false)?; self.flush_intake(); let (staged, book, state) = (lock(&self.staged), read(&self.prices), self.state()); if let Some(front) = state.sealed.front() { if from < front.seq { return Err(RecordErr::Expired { oldest: format!("rc1.{:016x}.{}", self.node, front.seq) }); } } let (mut last_scanned, mut out) = (from, Vec::new()); for sealed in state.sealed.iter().filter(|s| s.seq >= from) { if out.len() >= max { break; } let next = sealed.seq + 1; last_scanned = next; if self.record_admits(&f, sealed) { let mut text = String::new(); self.record(&mut text, sealed, &book, &staged); out.push((next, format!("rc1.{:016x}.{next}", self.node), text)); } } Ok((last_scanned, out)) }
        pub(super) fn plane_rows_drained(&self) -> bool { let q = lock(&self.plane_audit.0); q.queued.is_empty() && q.pending_intake_rows == 0 && q.active_drains == 0 && q.in_flight_rows == 0 && q.unpersisted_overflow == 0 }
    }

    impl_one! {
        fn intake_shard(&self) -> &Mutex<IntakeQueue> { static NEXT: AtomicUsize = AtomicUsize::new(0); thread_local! { static IDX: usize = NEXT.fetch_add(1, Ordering::Relaxed); } &self.intake.0[IDX.with(|&i| i) % self.intake.0.len()].0 }
    }

    impl_one! {
        pub(super) fn notify_intake(&self) { if !self.intake_woken.swap(true, Ordering::AcqRel) { self.intake_notify.notify_one(); } }
        /// Synchronous readers drain every block; background tasks yield between bounded blocks.
        pub(super) fn flush_intake(&self) { self.flush_intake_blocks_limit(usize::MAX, usize::MAX); }
        pub(super) async fn flush_intake_async(&self) { const BG_YIELD_UNITS: usize = 16; let mut left = self.intake_len.load(Ordering::Acquire); loop { let sealed = if self.intake_len.load(Ordering::Acquire) < INTAKE_BLOCK_CAP { let mut turn = 0; while turn < INTAKE_BLOCK_CAP && left > 0 { let queued = self.intake_len.load(Ordering::Acquire); let limit = if queued < INTAKE_BLOCK_CAP { BG_YIELD_UNITS.min(INTAKE_BLOCK_CAP - turn) } else { usize::MAX }; let n = self.flush_intake_blocks_limit(1, limit); turn += n; left = left.saturating_sub(n); if n == 0 { break; }; if queued < INTAKE_BLOCK_CAP && self.intake_len.load(Ordering::Acquire) < INTAKE_BLOCK_CAP { std::thread::yield_now(); }; if limit == usize::MAX { break; } } turn } else { let n = self.flush_intake_blocks(1); left = left.saturating_sub(n); n }; if left == 0 || sealed == 0 { break; } tokio::task::yield_now().await; } }
        fn flush_intake_blocks(&self, max_blocks: usize) -> usize { self.flush_intake_blocks_limit(max_blocks, usize::MAX) }
        fn flush_intake_blocks_limit(&self, max_blocks: usize, max_units: usize) -> usize {
            if self.intake_len.load(Ordering::Acquire) == 0 && !self.intake_draining.load(Ordering::Acquire) && self.refused.load(Ordering::Acquire) == 0 { return 0; }
            let mut bufs = lock(&self.intake_drain); self.intake_draining.store(true, Ordering::Release); let _reset = DrainReset(&self.intake_draining);
            let IntakeBufs { detached, prepared, retry, meter, spent } = &mut *bufs;
            let mut total = 0;
            if !retry.is_empty() { let mut still_unlinked = Vec::new(); let (done_count, done_bytes) = self.seal_prepared(retry.drain(..), meter, &mut still_unlinked, &mut Vec::new()); retry.extend(still_unlinked); if done_count > 0 { self.intake_bytes.fetch_sub(done_bytes, Ordering::AcqRel); self.intake_len.fetch_sub(done_count, Ordering::AcqRel); total += done_count; } }
            if detached.is_empty() || max_blocks == usize::MAX { for (idx, shard) in self.intake.0.iter().enumerate() { lock(&shard.0).detach(idx, detached); } }
            let take = detached.len().min(max_blocks);
            for _ in 0..take { let Some((idx, mut block)) = detached.pop_front() else { break; }; let n = block.len().min(max_units); let mut unlinked = Vec::new(); let (done_count, done_bytes) = self.seal_block(block.drain(..n), prepared, meter, &mut unlinked, spent); retry.extend(unlinked); if done_bytes > 0 { self.intake_bytes.fetch_sub(done_bytes, Ordering::AcqRel); }; if done_count > 0 { self.intake_len.fetch_sub(done_count, Ordering::AcqRel); } total += done_count; if !block.is_empty() { detached.push_front((idx, block)); } else { lock(&self.intake.0[idx].0).recycle(block, spent); spent.clear(); } }
            if detached.is_empty() && detached.capacity() > 64 { detached.shrink_to(16); }; if prepared.capacity() > INTAKE_BLOCK_CAP { prepared.shrink_to(INTAKE_BLOCK_CAP); }
            self.seal_refusals(); total
        }
    }

    /// The notary's drain: the queued units sealed, then plane audit rows journaled off the request path.
    #[cfg(test)]
    pub(super) async fn drain_intake(&self) {
        for _ in 0..16 {
            let (ok, count) = self.drain_intake_step().await;
            if !ok || count == 0 || lock(&self.plane_audit.0).queued.is_empty() {
                break;
            }
        }
    }

    impl_one! {
        pub(super) fn has_plane_rows(&self) -> bool { self.plane_audit.2.load(Ordering::Acquire) != 0 }
        /// Returns `(ok, persisted_count)`: `ok` is `true` when the batch succeeded (or queue was empty).
        pub(super) async fn drain_intake_step(&self) -> (bool, usize) { self.flush_intake(); self.drain_plane_queued_step().await }
        pub(super) async fn drain_plane_step(&self) -> (bool, usize) { let empty = lock(&self.plane_audit.0).queued.is_empty(); if empty { self.flush_intake_blocks(1); } self.drain_plane_queued_step().await }
        /// The writer commits what is queued, and what joins the queue meanwhile. It owns the rows it takes, so a dropped caller loses and repeats none.
        async fn drain_plane_queued_step(&self) -> (bool, usize) { if lock(&self.plane_audit.0).queued.is_empty() { return (true, 0); } let (done, err) = self.journal.drain_plane_rows(&self.plane_audit).await; if let Some(why) = &err { busbar_host::say!(2, " WARN busbar: plane audit persist deferred: {why}"); } (err.is_none(), done) }
        pub(super) async fn drain_plane_rows_async(&self) -> Result<(), String> { loop { self.flush_intake(); let (has_queued, notify) = { let q = lock(&self.plane_audit.0); (!q.queued.is_empty(), Arc::clone(&q.drained_notify)) }; if has_queued { let (ok, _) = self.drain_intake_step().await; if !ok { return Err("plane audit drain failed".to_owned()); } continue; } let notified = notify.notified(); tokio::pin!(notified); notified.as_mut().enable(); { let q = lock(&self.plane_audit.0); if !q.queued.is_empty() { continue; }; if q.active_drains == 0 { return Ok(()); } } notified.await; } }
        pub(super) fn try_drain_plane_rows(&self) -> Result<(), String> { self.flush_intake(); loop { if let Some(mut guard) = PlaneDrainGuard::take(&self.plane_audit, PLANE_COMMIT_ROWS) { while guard.done < guard.rows.len() { let row = &guard.rows[guard.done]; self.try_admin_op(&plane_row(row), Some(row.6))?; guard.done += 1; } continue; } let mut q = lock(&self.plane_audit.0); if q.active_drains == 0 { return Ok(()); } while q.active_drains > 0 { q = self.plane_audit.1.wait(q).unwrap_or_else(std::sync::PoisonError::into_inner); } } }
    }

    impl_one! {
        /// Sends the chain's tip line to the `STREAM_AUDIT` exporter, when one is attached.
        fn export_tip(&self, chain: &chain::Chain) { let sink = self.audit_sink.load(); let Some(sink) = sink.as_deref() else { return; }; if let Some(ev) = chain.event(chain.seq, self.boot_nonce.to_be_bytes()) { sink.send(ev); } }
    }

    fn entry_at<'a>(
        staged: &'a [Arc<prices::Entry>],
        book: &'a prices::Book,
        at_ms: u64,
    ) -> Option<&'a Arc<prices::Entry>> {
        staged
            .iter()
            .rev()
            .find(|e| !e.voided && e.from <= at_ms && e.until.is_none_or(|u| at_ms < u))
            .or_else(|| book.at_arc(at_ms))
    }

    impl_one! {
        fn flush_meter_batch(&self, state: &mut State, batch: &mut money::MeterBatch, store: bool) { let had = !batch.meters.is_empty() || !batch.uses.is_empty(); let first_ms = batch.first_ms.take(); for (c, d) in batch.meters.drain(..) { let live = state.live_meter.entry(c.clone()).or_default(); *live = live.saturating_add(d.unsigned_abs()); if store { let slot = state.pending.entry(money::Row::Meter(c)).or_default(); *slot = slot.saturating_add(d); } } for (c, sd, ld) in batch.uses.drain(..) { if ld > 0 { let live = state.live_use.entry(c.bucket.clone()).or_default().entry(c.window).or_default().entry(c.clone()).or_default(); *live = live.saturating_add(ld); }; if store { let slot = state.pending.entry(money::Row::Use(c)).or_default(); *slot = slot.saturating_add(sd); } } if store && had && first_ms.is_some() { self.latch.stamp(money::mono_ms()); } }
        fn meter_batch_add(&self, state: &mut State, batch: &mut money::MeterBatch, era_cache: &mut EraCache, (sealed, buckets, era, chained_ms): MeterUnit<'_>, (store, count_use): (bool, bool)) { if era != era_cache.0 { era_cache.0 = era; era_cache.1 = Self::era_ref(era); era_cache.2 = u64::MAX; era_cache.3.clear(); } let (from_ms, ver) = era_cache.1.as_ref().map_or((0, ""), |(f, v)| (*f, v.as_str())); let era_at = if !buckets.is_empty() && !ver.is_empty() { let d = (sealed.unit.arrived_ms / 1000) / DAY_S * DAY_S; if d != era_cache.2 { era_cache.2 = d; era_cache.3.clear(); let _ = write!(era_cache.3, "{d}@{ver}"); } era_cache.3.as_str() } else { "" }; batch.add_unit(sealed, buckets, (from_ms, ver, era_at), chained_ms, count_use); if batch.should_flush() { self.flush_meter_batch(state, batch, store); } }
        fn record_money_rows(&self, state: &mut State, cells: Vec<(money::Cell, i128)>, uses: Vec<(money::Use, i128)>, unit_day: u64, era: &Option<(u64, String)>, (store, count_use): (bool, bool)) { for (mut c, d) in cells { if let Some((from, version)) = era { (c.priced_from_ms, c.version) = (*from, version.clone()); } let live = state.live_meter.entry(c.clone()).or_default(); *live = live.saturating_add(d.unsigned_abs()); if store { let slot = state.pending.entry(money::Row::Meter(c)).or_default(); *slot = slot.saturating_add(d); self.latch.stamp(money::mono_ms()); } } for (mut c, d) in uses { if c.counter != money::Counter::Requests { if let Some((_, version)) = era { c.era = format!("{unit_day}@{version}"); } }; if count_use { let live = state.live_use.entry(c.bucket.clone()).or_default().entry(c.window).or_default().entry(c.clone()).or_default(); *live = live.saturating_add(d.unsigned_abs()); }; if store { let slot = state.pending.entry(money::Row::Use(c)).or_default(); *slot = slot.saturating_add(d); self.latch.stamp(money::mono_ms()); } } }
        /// Atomically checks billing availability, invokes `claim` to take one-time `RunUsage` ownership, and meters its rows under the ledger state lock.
        pub(crate) fn try_admit_and_meter_run(&self, claim: impl FnOnce() -> Option<(Unit, UsageClasses)>) -> Result<(), ()> { let (tree, staged, book, mut state) = (self.tree(), lock(&self.staged), read(&self.prices), self.state()); if self.money_unavailable() { return Err(()); } let Some((unit, classes)) = claim() else { return Ok(()); }; let cells = money::run_cells_of(&unit, &classes); let buckets = budget_buckets(&tree.groups, unit.group.as_deref(), unit.key.as_deref(), unit.named.as_deref(), unit.arrived_ms / 1000); let uses = money::run_uses_of(&unit, &classes, &buckets); if cells.is_empty() && uses.is_empty() { return Ok(()); } let linked_ms = now_ms(); let price_ms = if unit.arrived_ms != 0 { unit.arrived_ms } else { linked_ms }; let unit_day = (unit.arrived_ms / 1000) / DAY_S * DAY_S; let era = Self::entry_at(&staged, &book, price_ms).map(|e| (e.from, format!("{}{}", prices::VERSION_PREFIX, prices::id(&e.key)))); self.record_money_rows(&mut state, cells, uses, unit_day, &era, (self.latch.live(), true)); Ok(()) }
        fn era_ref(era: Option<(u64, [u8; 20])>) -> Option<(u64, String)> { era.map(|(from, key)| (from, format!("{}{}", prices::VERSION_PREFIX, prices::id(&key)))) }
        /// Prices `unit` at its one arrival-time entry and names the budget buckets it counts in.
        fn price_unit(unit: &mut Unit, linked_ms: u64, (groups, staged, book, cards): PriceBooks<'_>) -> Priced { let price_ms = if unit.arrived_ms != 0 { unit.arrived_ms } else { linked_ms }; let entry = Self::entry_at(staged, book, price_ms); let era = entry.map(|e| (e.from, e.key)); let (fee_count, costs) = seal_arrival_price(unit, entry.map(Arc::as_ref), cards); let buckets = if unit.key.is_some() || unit.group.is_some() { budget_buckets(groups, unit.group.as_deref(), unit.key.as_deref(), unit.named.as_deref(), unit.arrived_ms / 1000) } else { Vec::new() }; (fee_count, costs, era, buckets) }
        /// Counts a usage-limited unit in `live_use` as it ends, so admission reads it before the notary seals it; `seal_batch` reuses the returned price and never counts it again.
        fn count_live(&self, unit: &mut Unit, linked_ms: u64) -> Option<Priced> { let tree = self.tree(); if !tree.has_usage_limits { return None; } let limited = chain(&tree.groups, unit.group.as_deref()).iter().any(|g| g.limits.iter().any(|l| !matches!(l.metric, Metric::Concurrent | Metric::Requests) && limit_matches(l, unit.named.as_deref()))); if !limited { return None; } let snap = self.pricing_snap(); let (staged, book) = (lock(&self.staged), read(&self.prices)); let priced = Self::price_unit(unit, linked_ms, (&tree.groups, &staged, &book, &snap.cards)); drop((book, staged, tree, snap)); let unit_day = unit.arrived_ms / 1000 / DAY_S * DAY_S; let sealed = Sealed { unit: std::mem::take(unit), fee_count: priced.0, ..Sealed::default() }; let uses = money::uses_of(&sealed, &priced.3); *unit = sealed.unit; self.record_money_rows(&mut self.state(), Vec::new(), uses, unit_day, &Self::era_ref(priced.2), (false, true)); Some(priced) }
    }

    /// Prices, links, meters, and records one bounded block of ended units under a single `state` lock acquisition.
    fn seal_block(
        &self,
        batch: std::vec::Drain<'_, IntakeItem>,
        prepared: &mut Vec<(PreparedUnit, usize)>,
        meter: &mut money::MeterBatch,
        unlinked: &mut Vec<(PreparedUnit, usize)>,
        spent: &mut Vec<UnitBox>,
    ) -> (usize, usize) {
        let snap = self.pricing_snap();
        let (tree, staged, prices_book) = (self.tree(), lock(&self.staged), read(&self.prices));
        let books: PriceBooks<'_> = (&tree.groups, &staged, &prices_book, &snap.cards);
        let declared = &snap.attributes;
        prepared.clear();
        prepared.reserve(batch.len());
        let (keep_records, hub) = (
            !self.records_discard.load(Ordering::Relaxed),
            self.exports.load(),
        );
        let (has_logs, has_traces) = (
            hub.as_deref()
                .is_some_and(crate::export::ExportHub::has_logs),
            hub.as_deref()
                .is_some_and(crate::export::ExportHub::has_traces),
        );
        let need_attrs = keep_records || has_logs || has_traces;
        let (mut accounted_intake, mut has_plane_audits) = (0usize, false);
        for (mut unit, linked_ms, accounted, queued, bytes) in batch {
            accounted_intake += accounted;
            has_plane_audits |= !unit.plane_audits.is_empty();
            if need_attrs {
                for attribute in declared
                    .iter()
                    .filter(|a| a.instance.as_str() == unit.instance.as_ref())
                {
                    let value = if attribute.served {
                        unit.member.as_ref()
                    } else {
                        unit.named.as_ref().or(unit.member.as_ref())
                    };
                    if let Some(value) = value.filter(|v| !v.is_empty()) {
                        unit.attributes
                            .push((Arc::clone(&attribute.name), Arc::clone(value)));
                    }
                }
            }
            let counted = queued.is_some();
            let priced = queued.unwrap_or_else(|| Self::price_unit(&mut unit, linked_ms, books));
            prepared.push(((unit, linked_ms, priced, counted), bytes));
        }
        drop((prices_book, staged, tree, snap));
        // Queue plane-emitted audit evidence before the sealed record; skip the pass when none exist.
        if has_plane_audits || accounted_intake > 0 {
            let mut rows = Vec::new();
            for ((unit, ..), _) in prepared
                .iter()
                .filter(|((u, ..), _)| !u.plane_audits.is_empty())
            {
                let unit_id = format!(
                    "node_{:016x}.{:032x}.{}",
                    self.node, self.boot_nonce, unit.request_id
                );
                let actor = unit.key.as_deref().unwrap_or("anonymous");
                for (verdict, action, resource) in &unit.plane_audits {
                    let outcome = match *verdict {
                        busbar_plugin_sdk::plane::AUDIT_APPLIED => "applied",
                        busbar_plugin_sdk::plane::AUDIT_DEGRADED => "degraded",
                        _ => "rejected",
                    };
                    let (who, id, at) = (
                        actor.to_owned(),
                        unit_id.clone(),
                        unit.instance.as_ref().to_owned(),
                    );
                    rows.push((
                        outcome,
                        action.clone(),
                        resource.clone(),
                        who,
                        id,
                        at,
                        self.next_audit_op_id(),
                    ));
                }
            }
            let mut intake_released = false;
            if self.notary_live.load(Ordering::Acquire)
                && self.journal_has_store()
                && !rows.is_empty()
            {
                let overflow = {
                    let mut q = lock(&self.plane_audit.0);
                    q.pending_intake_rows = q.pending_intake_rows.saturating_sub(accounted_intake);
                    intake_released = true;
                    adjust_plane_slots(&self.plane_audit.2, accounted_intake, rows.len());
                    let room = PLANE_ROWS_MAX
                        .saturating_sub(q.queued.len().saturating_add(q.in_flight_rows));
                    if rows.len() <= room {
                        q.queued.extend(rows.drain(..));
                        None
                    } else {
                        let overflow = rows.split_off(room);
                        q.queued.extend(rows.drain(..));
                        q.active_drains += 1;
                        q.in_flight_rows += overflow.len();
                        Some(overflow)
                    }
                };
                self.plane_notify.notify_one();
                if let Some(taken) = overflow {
                    let mut guard = PlaneDrainGuard {
                        queue: &self.plane_audit,
                        rows: taken,
                        done: 0,
                    };
                    while guard.done < guard.rows.len() {
                        let row = &guard.rows[guard.done];
                        if self.try_admin_op(&plane_row(row), Some(row.6)).is_err() {
                            break;
                        }
                        guard.done += 1;
                    }
                }
            }
            rows.iter()
                .for_each(|row| self.admin_typed(&plane_row(row)));
            if !intake_released && accounted_intake > 0 {
                let mut q = lock(&self.plane_audit.0);
                q.pending_intake_rows = q.pending_intake_rows.saturating_sub(accounted_intake);
                sub_plane_slots(&self.plane_audit.2, accounted_intake);
            }
        }
        self.seal_prepared(prepared.drain(..), meter, unlinked, spent)
    }

    fn seal_prepared(
        &self,
        items: impl IntoIterator<Item = (PreparedUnit, usize)>,
        meter: &mut money::MeterBatch,
        unlinked: &mut Vec<(PreparedUnit, usize)>,
        spent: &mut Vec<UnitBox>,
    ) -> (usize, usize) {
        let (keep_records, hub) = (
            !self.records_discard.load(Ordering::Relaxed),
            self.exports.load(),
        );
        let (has_logs, has_traces) = (
            hub.as_deref()
                .is_some_and(crate::export::ExportHub::has_logs),
            hub.as_deref()
                .is_some_and(crate::export::ExportHub::has_traces),
        );
        let store = self.latch.live();
        let reg = crate::metrics::registry();
        let record_metrics = !reg.is_off();
        let mut emitted = Vec::new();
        let mut era_cache = (None, None, u64::MAX, String::new());
        let (mut done_count, mut done_bytes) = (0usize, 0usize);
        let mut state = self.state();
        for ((mut kept, chained_ms, priced, counted), bytes) in items {
            let (fee_count, costs, era, buckets) = priced;
            let mut sealed = Sealed {
                unit: std::mem::take(&mut *kept),
                fee_count,
                costs,
                ..Sealed::default()
            };
            let metered = sealed.unit.key.is_some() || !buckets.is_empty();
            let chain_link = if metered && state.chain.durable {
                state.chain.try_link_unit(&sealed, self.node, chained_ms)
            } else {
                state.chain.link_unit(&sealed, self.node, chained_ms)
            };
            if chain_link.is_none() && metered && state.chain.durable {
                *kept = sealed.unit;
                unlinked.push((
                    (
                        kept,
                        chained_ms,
                        (fee_count, sealed.costs, era, buckets),
                        counted,
                    ),
                    bytes,
                ));
                continue;
            }
            spent.push(kept);
            done_count += 1;
            done_bytes += bytes;
            if metered {
                self.meter_batch_add(
                    &mut state,
                    meter,
                    &mut era_cache,
                    (&sealed, &buckets, era, chained_ms),
                    (store, !counted),
                );
            }
            if record_metrics && sealed.unit.instance != ADMIN {
                let outcome = match sealed.unit.end {
                    End::Completed => "ok",
                    End::Refused(_) => "refused",
                    End::Failed | End::CallerGone => "error",
                };
                let (plane, ingress, set_name) = (
                    sealed.unit.instance.as_ref(),
                    sealed.unit.ingress_protocol.as_deref().unwrap_or("http"),
                    sealed.unit.named.as_deref().unwrap_or("none"),
                );
                let labels = [
                    ("plane", plane),
                    ("ingress_protocol", ingress),
                    (crate::frozen_customer_text::METRIC_LABEL_GROUP, set_name),
                    ("outcome", outcome),
                ];
                if let Some(e) = state
                    .metric_counters
                    .iter_mut()
                    .find(|e| e.0 == plane && e.1 == ingress && e.2 == set_name && e.3 == outcome)
                {
                    e.5 += 1;
                } else if let Some(h) = reg.handle(
                    busbar_plugin_sdk::export::FAMILY_COUNTER,
                    "busbar_plane_requests_total",
                    &labels,
                ) {
                    if state.metric_counters.len() < 256 {
                        state.metric_counters.push((
                            plane.into(),
                            ingress.into(),
                            set_name.into(),
                            outcome,
                            h,
                            1,
                        ));
                    } else {
                        h.count_add(1);
                    }
                }
                let dur_s = (sealed.unit.total_us as f64) / 1_000_000.0;
                if let Some(e) = state
                    .metric_durations
                    .iter_mut()
                    .find(|e| e.0 == plane && e.1 == ingress && e.2 == set_name)
                {
                    e.4.push(dur_s);
                } else if let Some(h) = reg.handle(
                    busbar_plugin_sdk::export::FAMILY_SUMMARY,
                    "busbar_plane_request_duration_seconds",
                    &labels[..3],
                ) {
                    if state.metric_durations.len() < 256 {
                        state.metric_durations.push((
                            plane.into(),
                            ingress.into(),
                            set_name.into(),
                            h,
                            vec![dur_s],
                        ));
                    } else {
                        h.observe_batch(&[dur_s], std::time::Instant::now(), reg.width());
                    }
                }
            }
            if let Some((chain_seq, chain_hash)) = chain_link {
                self.export_tip(&state.chain);
                state.seq += 1;
                sealed.seq = state.seq;
                sealed.era_key = era.map(|(_, key)| key);
                sealed.era_wall = if sealed.unit.arrived_ms != 0 {
                    sealed.unit.arrived_ms
                } else {
                    era.map_or(chained_ms, |(from, _)| from)
                };
                sealed.chain_seq = chain_seq;
                sealed.chain_hash = chain_hash;
                let emit = (has_logs || has_traces) && sealed.unit.instance != ADMIN;
                if keep_records || emit {
                    let sealed = Arc::new(sealed);
                    if emit {
                        emitted.push(Arc::clone(&sealed));
                    }
                    if keep_records {
                        if state.sealed.len() >= RECORDS_MAX {
                            state.sealed.pop_front();
                        }
                        state.sealed.push_back(sealed);
                    }
                }
            }
        }
        self.flush_meter_batch(&mut state, meter, store);
        if record_metrics {
            for (_, _, _, _, h, n) in &mut state.metric_counters {
                if *n > 0 {
                    h.count_add(std::mem::take(n));
                }
            }
            let now = std::time::Instant::now();
            let width = reg.width();
            for (_, _, _, h, durs) in &mut state.metric_durations {
                if !durs.is_empty() {
                    h.observe_batch(durs, now, width);
                    durs.clear();
                }
            }
        }
        self.note_room(&state.chain);
        drop(state);
        if let Some(hub) = hub.as_deref().filter(|_| !emitted.is_empty()) {
            if has_logs {
                let (staged, book) = (lock(&self.staged).clone(), Arc::clone(&read(&self.prices)));
                let mut line = String::with_capacity(832);
                // Rendered off the ledger and pricing locks: the correlation id written first, then the record (its opening brace cut).
                for sealed in &emitted {
                    line.clear();
                    let _ = write!(
                        line,
                        r#"{{"correlation_id":"r_{:016x}","#,
                        sealed.unit.request_id
                    );
                    let at = line.len();
                    self.record(&mut line, sealed, &book, &staged);
                    if line.as_bytes().get(at) == Some(&b'{') {
                        line.remove(at);
                        hub.emit_stream(
                            busbar_plugin_sdk::export::STREAM_LOGS,
                            line.as_bytes().to_vec(),
                        );
                    }
                    if has_traces {
                        emit_unit_traces(hub, &sealed.unit);
                    }
                }
            } else if has_traces {
                emitted.iter().for_each(|s| emit_unit_traces(hub, &s.unit));
            }
        }
        self.records_notify.notify_waiters();
        (done_count, done_bytes)
    }

    impl_one! {
        /// Discards in-memory `/records` ring retention when no admin listener or audit reader exists.
        pub fn set_records_discard(&self, discard: bool) { self.records_discard.store(discard, Ordering::Release); }
        /// Disables per-request audit sealing in headless deployments with no admin, durable store, exports, groups, or rate cards.
        pub fn set_audit_headless(&self, headless: bool) { self.audit_headless.store(headless, Ordering::Release); }
        /// True when any group limits are configured in the group tree.
        #[must_use]
        pub fn has_groups(&self) -> bool { !read(&self.tree).groups.is_empty() }
        /// True when any plane rate sheet has priced lanes.
        #[must_use]
        pub fn has_cards(&self) -> bool { self.has_cards.load(Ordering::Acquire) }
        fn seal_one(&self, unit: Unit, linked_ms: u64) { let bytes = chain::unit_bytes(&unit); let (mut single, mut prepared, mut meter, mut unlinked) = (vec![(Box::new(unit), linked_ms, 0, None, bytes)], Vec::with_capacity(1), money::MeterBatch::default(), Vec::new()); self.seal_block(single.drain(..), &mut prepared, &mut meter, &mut unlinked, &mut Vec::new()); if !unlinked.is_empty() { let add_count = unlinked.len(); let add_bytes: usize = unlinked.iter().map(|(_, b)| *b).sum(); lock(&self.intake_drain).retry.extend(unlinked); self.intake_bytes.fetch_add(add_bytes, Ordering::AcqRel); self.intake_len.fetch_add(add_count, Ordering::AcqRel); self.notify_intake(); } }
        // The writer's one chained row for the refusals counted since its last, once the journal has room: how many (its quantity), the first and last time (`wall_ms`, `total_us`) and the reason (its class).
        fn seal_refusals(&self) { if self.refused.load(Ordering::Acquire) == 0 || self.journal_shut() { return; } let mut all = Refusals::default(); for shard in &self.intake.0 { let told = std::mem::take(&mut lock(&shard.0).refused); if told.count > 0 { all.add(told); } } self.refused.fetch_sub(all.count, Ordering::AcqRel); if all.count == 0 { return; } let unit = Unit { arrived_ms: all.first_ms, total_us: all.last_ms.saturating_sub(all.first_ms).saturating_mul(1000), status: 503, end: End::Refused(DURABILITY), classes: vec![(Cow::Borrowed(DURABILITY), all.count.saturating_mul(1_000_000))], ..Unit::default() }; let mut state = self.state(); if state.chain.link_unit(&Sealed { unit, ..Sealed::default() }, self.node, all.last_ms).is_some() { self.export_tip(&state.chain); } else { self.count_refusals(all); } self.note_room(&state.chain); }
        fn count_refusals(&self, more: Refusals) { let mut shard = lock(self.intake_shard()); shard.refused.add(more); self.refused.fetch_add(more.count, Ordering::AcqRel); }
        // A refusal that did no work and gets no row of its own: counted when the journal's own state caused it, dropped (as the chain drops lines) past the hard bound.
        fn rowless(&self, unit: &Unit, sealed_ms: u64) -> bool { if unit.attempts != 0 || !unit.classes.is_empty() || !unit.plane_audits.is_empty() || !matches!(unit.end, End::Refused(_)) { return false; }; if unit.end == End::Refused(DURABILITY) { self.count_refusals(Refusals { count: 1, first_ms: if unit.arrived_ms != 0 { unit.arrived_ms } else { sealed_ms }, last_ms: sealed_ms }); } else if self.uncommitted() >= chain::HELD_MOST.0 && self.notary_live.load(Ordering::Acquire) { self.rowless_dropped.fetch_add(1, Ordering::Relaxed); crate::metrics::count("busbar_audit_pending_dropped_total", &[], 1); } else { return false; }; if unit.instance != ADMIN { crate::metrics::count("busbar_plane_requests_total", &[("plane", unit.instance.as_ref()), ("ingress_protocol", unit.ingress_protocol.as_deref().unwrap_or("http")), (crate::frozen_customer_text::METRIC_LABEL_GROUP, unit.named.as_deref().unwrap_or("none")), ("outcome", "refused")], 1); } true }
        /// Audit (step 10): the unit is priced and sealed.
        pub fn seal(&self, unit: Unit) { self.seal_with_slots(unit, 0); }
        /// Audit (step 10) transferring `held_slots` pre-reserved plane-audit slots atomically into intake.
        pub(crate) fn seal_with_slots(&self, mut unit: Unit, held_slots: usize) { if self.audit_headless.load(Ordering::Relaxed) { self.release_plane_slots(held_slots); return; } let sealed_ms = if unit.arrived_ms != 0 { unit.arrived_ms.saturating_add(unit.total_us / 1000) } else { now_ms() }; let rowless = self.rowless(&unit, sealed_ms); if rowless { self.release_plane_slots(held_slots); return; }; if !self.notary_live.load(Ordering::Acquire) { self.release_plane_slots(held_slots); self.seal_one(unit, sealed_ms); return; } let needed = if self.journal_has_store() { unit.plane_audits.len() } else { 0 }; let accounted = if needed == 0 { self.release_plane_slots(held_slots); Some(0) } else if needed <= held_slots { self.release_plane_slots(held_slots - needed); lock(&self.plane_audit.0).pending_intake_rows += needed; Some(needed) } else if try_add_plane_slots(&self.plane_audit.2, needed - held_slots) { lock(&self.plane_audit.0).pending_intake_rows += needed; Some(needed) } else { self.release_plane_slots(held_slots); None }; let Some(accounted) = accounted else { self.seal_one(unit, sealed_ms); return; }; let priced = self.count_live(&mut unit, sealed_ms); let bytes = chain::unit_bytes(&unit); let next_len = { let mut q = lock(self.intake_shard()); q.push(unit, (sealed_ms, accounted, priced, bytes)); self.intake_bytes.fetch_add(bytes, Ordering::AcqRel); self.intake_len.fetch_add(1, Ordering::AcqRel) + 1 }; if accounted > 0 { self.plane_notify.notify_one(); }
            if next_len.is_multiple_of(INTAKE_BLOCK_CAP) || (accounted > 0 && next_len == 64) { self.notify_intake(); } }
    }

    /// `GET /records?wait=<1..=30>`: waits up to `wait_secs` for a matching sealed record to appear.
    pub async fn records_wait_checked(
        &self,
        query: &str,
        wait_secs: u64,
    ) -> Result<String, RecordErr> {
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs.min(30));
        loop {
            let notified = self.records_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (page, count) = self.records_page(query)?;
            if count > 0 || tokio::time::Instant::now() >= deadline {
                return Ok(page);
            }
            let slice = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(std::time::Duration::from_millis(200));
            let _ = tokio::time::timeout(slice, notified).await;
        }
    }

    pub async fn records_wait(
        &self,
        query: &str,
        wait_secs: u64,
    ) -> Result<String, (&'static str, &'static str)> {
        self.records_wait_checked(query, wait_secs)
            .await
            .map_err(|e| e.as_static_pair())
    }

    impl_one! {
        pub fn records_checked(&self, query: &str) -> Result<String, RecordErr> { self.records_page(query).map(|(page, _)| page) }
        pub fn records(&self, query: &str) -> Result<String, (&'static str, &'static str)> { self.records_checked(query).map_err(|e| e.as_static_pair()) }
    }

    fn records_page(&self, query: &str) -> Result<(String, usize), RecordErr> {
        let (limit, cursor, f) = self.parse_records_query(query, true)?;
        self.flush_intake();
        let (staged, book, state) = (lock(&self.staged), read(&self.prices), self.state());
        let from = match cursor {
            Some(pos) => {
                if let Some(front) = state.sealed.front() {
                    if pos < front.seq {
                        return Err(RecordErr::Expired {
                            oldest: format!("rc1.{:016x}.{}", self.node, front.seq),
                        });
                    }
                }
                pos
            }
            None => Self::seek_from_ms(&state.sealed, f.from_ms),
        };
        let mut items = String::new();
        let (mut count, mut next, mut complete) = (0usize, from, true);
        for sealed in state.sealed.iter().filter(|s| s.seq >= from) {
            if count >= limit {
                complete = false;
                break;
            }
            next = sealed.seq + 1;
            if self.record_admits(&f, sealed) {
                if count > 0 {
                    items.push(',');
                }
                self.record(&mut items, sealed, &book, &staged);
                count += 1;
            }
        }
        drop((state, book, staged));
        let dep_id = opt(busbar_host::deployment_id().as_deref());
        let page = format!(
            r#"{{"source":{{"deployment_id":{dep_id},"node_id":"node_{:016x}","process_boot_nonce":"{:032x}"}},"items":[{items}],"next_cursor":"rc1.{:016x}.{next}","complete":{complete}}}"#,
            self.node, self.boot_nonce, self.node
        );
        Ok((page, count))
    }

    /// Builds the `UnitRecord` JSON body (without trailing `"hash"` / closing brace).
    fn record_body(
        &self,
        sealed: &Sealed,
        chain_seq: u64,
        fee_count: u32,
        spend_total: Option<u128>,
        rate_ver: Option<&str>,
        priced_by: Option<&str>,
        is_priced: bool,
    ) -> String {
        let unit = &sealed.unit;
        let mut body = String::with_capacity(768);
        let minted = match &unit.minted_via {
            Some((issuer, client)) => format!(
                r#"{{"issuer":{},"client":{}}}"#,
                quote(issuer),
                quote(client)
            ),
            None => "null".to_owned(),
        };
        let (op_cls, cat) = if unit.instance == ADMIN {
            ("admin", "admin")
        } else {
            ("data", "plane")
        };
        let _ = write!(
            body,
            r#"{{"schema":"{SCHEMA}","seq":"{}","unit":"node_{:016x}.{:032x}.{}","unit_key":"{}","arrived_at_ms":{},"arrived_at_precision":"ms","op_class":"{op_cls}","category":"{cat}","kind":{},"instance":{},"target":{},"provider":{},"group":{},"key":{},"minted_via":{minted},"delegate":null,"user":null,"labels":{{}},"attributes":{},"outcome":"{}","finish":"{}","reason":"#,
            chain_seq,
            self.node,
            self.boot_nonce,
            unit.request_id,
            unit.request_id,
            unit.arrived_ms,
            opt(self.kind_for_instance(&unit.instance).as_deref()),
            quote(&unit.instance),
            opt(target(unit).as_deref()),
            opt(unit.provider.as_deref()),
            opt(unit.group.as_deref()),
            opt(unit.key.as_deref()),
            attributes(unit),
            outcome(unit.end),
            finish(unit.end),
        );
        let (state, reason) = delivery(unit);
        match unit.end {
            End::Completed => body.push_str("null"),
            End::Refused(code) => {
                let hook = unit
                    .hook
                    .as_deref()
                    .map_or_else(String::new, |h| format!(r#","hook":{}"#, quote(h)));
                let _ = write!(
                    body,
                    r#"{{"stage":"admit","code":"{code}","class":"policy"{hook}}}"#
                );
            }
            End::Failed => {
                body.push_str(r#"{"stage":null,"code":"upstream_failed","class":"upstream"}"#)
            }
            End::CallerGone => {
                body.push_str(r#"{"stage":null,"code":"caller_gone","class":"client"}"#)
            }
        }
        let nz = |n: u64| {
            if n == 0 {
                "null".to_owned()
            } else {
                n.to_string()
            }
        };
        let _ = write!(
            body,
            r#","status":{},"delivery":{{"state":"{state}","reason":{},"body_bytes":{}}},"timing":{{"ttft_us":null,"total_us":{},"queue_us":null}},"attempts":[],"attempts_total":{},"usage":{{"classes":{{"#,
            nz(u64::from(unit.status)),
            opt(reason),
            unit.body_bytes,
            nz(unit.total_us),
            unit.attempts,
        );
        let classes: BTreeMap<&str, u64> =
            unit.classes.iter().map(|(c, m)| (c.as_ref(), *m)).collect();
        for (n, (class, micros)) in classes.into_iter().enumerate() {
            let _ = write!(
                body,
                r#"{}{}:""#,
                if n == 0 { "" } else { "," },
                quote(class),
            );
            write_decimal(&mut body, u128::from(micros), MICROS);
            body.push('"');
        }
        let _ = write!(body, r#"}},"fee_count":{fee_count}}},"spend_micros":"#);
        match spend_total {
            Some(t) => {
                body.push('"');
                write_decimal(&mut body, t, 1000);
                body.push('"');
            }
            None => body.push_str("null"),
        }
        let _ = write!(
            body,
            r#","rate_card_version":{},"priced_by":{},"priced":{is_priced}"#,
            opt(rate_ver),
            opt(priced_by),
        );
        body
    }

    impl_one! {
        fn record(&self, out: &mut String, sealed: &Sealed, book: &prices::Book, staged: &[Arc<prices::Entry>]) { let unit = &sealed.unit; let era_key = unit.money.then_some(sealed.era_key).flatten(); let sealed_rate_ver = era_key.as_ref().map(|k| body::hex(k)); let fallback = || (sealed.fee_count, sealed.costs.as_ref().map(|(_, t)| *t), sealed_rate_ver.as_ref().filter(|_| sealed.costs.is_some()).cloned(), sealed.costs.is_some()); let (fee_count, spend_total, priced_by, is_priced) = if let Some(key) = era_key { let ver = format!("{}{}", prices::VERSION_PREFIX, prices::id(&key)); match lookup_sheet(book, staged, &ver, sealed.era_wall, &unit.instance) { SheetLookup::Sheet(sheet, key) => { let (_, costs) = price_with_sheet(Some(sheet), unit); (sealed.fee_count, costs.as_ref().map(|(_, t)| *t), costs.as_ref().map(|_| body::hex(&key)), costs.is_some()) } SheetLookup::UnpricedPlane(_) => (sealed.fee_count, None, None, false), SheetLookup::NoHistory => fallback() } } else { fallback() }; let body = self.record_body(sealed, sealed.chain_seq, fee_count, spend_total, sealed_rate_ver.as_deref(), priced_by.as_deref(), is_priced); let _ = write!(out, r#"{body},"hash":"{}"}}"#, body::hex(&sealed.chain_hash)); }
    }

    impl_one! {
        pub fn usage(&self, name_of: &dyn Fn(&str) -> Option<String>) -> String { self.flush_intake(); let now = now_ms() / 1000; let start = now / DAY_S * DAY_S; let cells = { let state = self.state(); meter_cells(&state).filter(|(cell, _)| cell.day == start).map(|(cell, n)| (cell.clone(), n)).collect::<Vec<_>>() }; let snap = self.pricing_snap(); let (staged, book) = (lock(&self.staged), read(&self.prices)); self.render_usage((now, start), &cells, (&book, None, &staged, &snap.cards, &snap.attributes), name_of).unwrap_or_default() }
    }

    /// `GET /usage?window=...&as_of=...`: validates `window` / `as_of`, reloads evicted days from
    /// `store` when needed, and aggregates off the `state` lock.
    pub async fn usage_query(
        &self,
        store: Option<&crate::store::CoreStore>,
        query: &str,
        name_of: &dyn Fn(&str) -> Option<String>,
    ) -> Result<String, (&'static str, String)> {
        self.flush_intake();
        let now = now_ms() / 1000;
        let current_day = now / DAY_S * DAY_S;
        let (start, as_of) =
            parse_usage_query(query, current_day).map_err(|(r, m)| (r, m.to_owned()))?;
        // Refresh rate-card book from Store on explicit historical queries; fail 503 on Store error.
        let bounded_books = if let Some(key) = as_of {
            let full = if let Some(store) = store {
                let prev = Arc::clone(&read(&self.prices));
                match prices::read_cached(store, Some(&prev)).await {
                    Ok(book) => {
                        self.clear_prices_error();
                        book
                    }
                    Err(why) => {
                        self.note_prices_error(&why);
                        return Err((
                            if why.contains("corrupt") {
                                "price_history_corrupt"
                            } else {
                                "store_unavailable"
                            },
                            why,
                        ));
                    }
                }
            } else {
                self.check_prices_ok()?;
                Arc::clone(&read(&self.prices))
            };
            let bounded = full.at_boundary(key).ok_or_else(|| {
                (
                    "invalid_query_value",
                    "as_of: unknown rate-card history key".to_owned(),
                )
            })?;
            if store.is_some() {
                self.publish_prices(Arc::clone(&full));
            }
            Some((Arc::new(bounded), full))
        } else {
            self.check_prices_ok()?;
            None
        };
        let mut cells: Option<Vec<(money::Cell, u128)>> = None;
        for _ in 0..4 {
            let (epoch0, committing0, has_own, evicted_before, snap) = {
                let state = self.state();
                let has_own = state.live_meter.keys().any(|c| c.day == start);
                let mut snap: Vec<(money::Cell, u128)> = state
                    .live_meter
                    .iter()
                    .filter(|(c, _)| c.day == start)
                    .map(|(c, n)| (c.clone(), *n))
                    .collect();
                if start == current_day {
                    snap.extend(
                        state
                            .past
                            .iter()
                            .filter(|(c, _)| c.day == start)
                            .map(|(c, n)| (c.clone(), *n)),
                    );
                }
                (
                    state.money_commit_epoch,
                    state.money_committing,
                    has_own,
                    state.evicted_before_day,
                    snap,
                )
            };
            if start < current_day {
                if let Some(store) = store {
                    // Refuse ambiguous snapshots during unresolved evicted commits and retry on epoch changes.
                    let own = if has_own && start >= evicted_before {
                        self.node
                    } else {
                        0
                    };
                    if own == 0 && committing0 {
                        busbar_host::carriers::sleep(std::time::Duration::from_millis(25)).await;
                        continue;
                    }
                    let stored = money::hydrate_day(store, start, own).await.map_err(|_| {
                        (
                            "store_unavailable",
                            "failed to load historical metering day".to_owned(),
                        )
                    })?;
                    {
                        let state = self.state();
                        if state.money_commit_epoch != epoch0
                            || (own == 0 && state.money_committing)
                        {
                            continue;
                        }
                    }
                    let mut merged: BTreeMap<money::Cell, u128> = stored;
                    for (c, n) in snap {
                        let slot = merged.entry(c).or_default();
                        *slot = slot.saturating_add(n);
                    }
                    cells = Some(merged.into_iter().collect());
                    break;
                }
            }
            cells = Some(snap);
            break;
        }
        let Some(cells) = cells else {
            return Err((
                "store_unavailable",
                "historical metering commit in progress; retry".to_owned(),
            ));
        };
        let (book, full_book, staged) = {
            let st = lock(&self.staged);
            let cur = Arc::clone(&read(&self.prices));
            match bounded_books {
                Some((book, full)) => {
                    let latest = if cur.generation >= full.generation {
                        cur
                    } else {
                        full
                    };
                    (book, Some(latest), st.clone())
                }
                None => (cur, None, st.clone()),
            }
        };
        let render = |full_book, staged: &[Arc<prices::Entry>], snap: &PricingSnapshot| {
            self.render_usage(
                (now, start),
                &cells,
                (&book, full_book, staged, &snap.cards, &snap.attributes),
                name_of,
            )
        };
        let rendered = render(full_book.as_deref(), &staged, &self.pricing_snap());
        if let (Err(("price_history_corrupt", _)), Some(prev_full), Some(st_store)) =
            (&rendered, full_book.as_ref(), store)
        {
            if let Ok(refreshed) = prices::read_cached(st_store, Some(prev_full)).await {
                if refreshed.generation != prev_full.generation {
                    self.clear_prices_error();
                    self.publish_prices(Arc::clone(&refreshed));
                    let snap = self.pricing_snap();
                    let staged = lock(&self.staged).clone();
                    return render(Some(&refreshed), &staged, &snap);
                }
            }
        }
        rendered
    }

    fn render_usage(
        &self,
        (now, start): (u64, u64),
        cells: &[(money::Cell, u128)],
        (book, full_book, staged, cards, declared): UsagePrices<'_>,
        name_of: &dyn Fn(&str) -> Option<String>,
    ) -> Result<String, (&'static str, String)> {
        let mut total = Tally::default();
        let mut members: BTreeMap<(String, String, String), Tally> = BTreeMap::new();
        let mut keys: BTreeMap<String, Tally> = BTreeMap::new();
        let mut max_key: Option<[u8; 20]> = None;
        for (cell, n) in cells {
            let n = *n;
            let (instance, member, provider) = cell.member();
            // Resolve at the cell's own pricing instant (`priced_from_ms`), never collapsing to midnight.
            let wall = cell.day.saturating_mul(1000).max(cell.priced_from_ms);
            let cost =
                price_usage_cell(book, full_book, staged, cards, cell, wall, n, &mut max_key)?;
            total.add_cell_scaled(cell, n, cost);
            // Suppress zero-cost phantom rows on the empty-member fee lane while keeping positive fee attribution.
            if !member.is_empty() || cost != (0, 0) || !is_fee_counter(&cell.counter) {
                let at = (instance.to_owned(), member.to_owned(), provider.to_owned());
                members
                    .entry(at)
                    .or_default()
                    .add_cell_scaled(cell, n, cost);
            }
            keys.entry(cell.key_id.clone())
                .or_default()
                .add_cell_scaled(cell, n, cost);
        }
        let rate_ver = max_key.map_or_else(|| "null".to_owned(), |k| quote(&body::hex(&k)));
        let mut out = format!(
            r#"{{"window":{{"start":{start},"end":{}}},"as_of":{now},"currency":"USD","rate_card_version":{rate_ver},"total":"#,
            start + DAY_S
        );
        total.write(&mut out);
        out.push_str(r#","by_member":["#);
        for (n, ((instance, member, provider), tally)) in members.iter().enumerate() {
            let _ = write!(
                out,
                r#"{}{{"member":{},"provider":{},"attributes":{{"#,
                if n == 0 { "" } else { "," },
                quote(member),
                quote(provider)
            );
            if !member.is_empty() {
                let served = declared
                    .iter()
                    .filter(|a| a.served && a.instance == *instance);
                for (at, attribute) in served.enumerate() {
                    let comma = if at == 0 { "" } else { "," };
                    let _ = write!(out, "{comma}{}:{}", quote(&attribute.name), quote(member));
                }
            }
            out.push_str("},");
            tally.write_members(&mut out);
            out.push('}');
        }
        let mut sorted_keys: Vec<_> = keys.into_iter().collect();
        if sorted_keys.len() > 1000 {
            sorted_keys
                .sort_by(|(ka, ta), (kb, tb)| tb.spend.cmp(&ta.spend).then_with(|| ka.cmp(kb)));
        }
        let truncated = sorted_keys.len() > 1000;
        let tail = if truncated {
            sorted_keys.split_off(1000)
        } else {
            Vec::new()
        };
        out.push_str(r#"],"by_key":["#);
        for (n, (key, tally)) in sorted_keys.iter().enumerate() {
            let _ = write!(
                out,
                r#"{}{{"id":{},"name":{},"#,
                if n == 0 { "" } else { "," },
                quote(key),
                opt(name_of(key).as_deref())
            );
            tally.write_members(&mut out);
            out.push('}');
        }
        out.push_str(r#"],"by_key_truncated":"#);
        out.push_str(if truncated { "true" } else { "false" });
        if truncated {
            let mut others = Tally::default();
            for (_, tally) in tail {
                others.merge(&tally);
            }
            out.push_str(r#","others":"#);
            others.write(&mut out);
        }
        out.push('}');
        Ok(out)
    }

    impl_one! {
        pub fn try_key_usage(&self, id: &str, group: Option<&str>) -> Result<String, (&'static str, String)> { self.check_prices_ok()?; self.flush_intake(); let snap = self.pricing_snap(); let (staged, book, state) = (lock(&self.staged), read(&self.prices), self.state()); let spend = try_use_sum_priced(&state, id, 0, true, &book, &staged, &snap.cards, (false, false))?; drop((book, staged)); let requests = use_sum(&state, id, 0, true, &requests_of); let mut out = format!(r#"{{"id":{},"budget_period":"total","window_start":0,"as_of":{},"group":{},"spend_cents":{},"units":"#, quote(id), now_ms() / 1000, opt(group), spend / NANOS_PER_MINOR); units(&mut out, &snap.sums, |unit| use_sum(&state, id, 0, true, &|c, n| units_in(&snap.sums, c, n, unit))); drop((state, snap)); let _ = write!(out, r#","requests":{requests},"rate_headroom":null}}"#); Ok(out) }
        pub fn key_usage(&self, id: &str, group: Option<&str>) -> String { self.try_key_usage(id, group).unwrap_or_default() }
        pub fn try_ledger_totals(&self) -> Result<String, (&'static str, String)> { self.check_prices_ok()?; let (rows, refused) = self.reconciliation_and_totals()?; Ok(format!(r#"{{"rows":[{}],"refused":[{}]}}"#, rows.join(","), refused.join(","))) }
        pub fn try_ledger_reconciliation(&self) -> Result<String, (&'static str, String)> { self.check_prices_ok()?; let (_, refused) = self.reconciliation_and_totals()?; Ok(format!(r#"{{"holds":{},"discrepancies":[],"refused":[{}]}}"#, refused.is_empty(), refused.join(","))) }
        pub fn ledger_totals(&self) -> String { match self.reconciliation_and_totals() { Ok((rows, refused)) => format!(r#"{{"rows":[{}],"refused":[{}]}}"#, rows.join(","), refused.join(",")), Err((_, why)) => format!(r#"{{"rows":[],"refused":[{{"bucket":"","dimension":"nano-units","scope":"total","day":0,"lane":"","refusal":{}}}]}}"#, quote(&why)) } }
        pub fn ledger_reconciliation(&self) -> String { match self.reconciliation_and_totals() { Ok((_, refused)) => format!(r#"{{"holds":{},"discrepancies":[],"refused":[{}]}}"#, refused.is_empty(), refused.join(",")), Err((_, why)) => format!(r#"{{"holds":false,"discrepancies":[],"refused":[{{"bucket":"","dimension":"nano-units","scope":"total","day":0,"lane":"","refusal":{}}}]}}"#, quote(&why)) } }
    }

    impl_one! {
        pub(super) fn reconciliation_and_totals(&self) -> Result<Reconciliation, (&'static str, String)> { self.flush_intake(); let snap = self.pricing_snap(); let (staged, book, state) = (lock(&self.staged), read(&self.prices), self.state()); let cards = &snap.cards; if let Some(why) = read(&self.prices_error).as_ref() { return Err(("price_history_corrupt", why.clone())); } let mut buckets: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new(); for (b, wins) in state.budgets.iter().chain(state.live_use.iter()) { if !b.starts_with("group:") && wins.contains_key(&0) { buckets.insert(b.as_str()); } } let (mut rows, mut refused) = (Vec::new(), Vec::new()); for bucket in buckets { let (mut nanos, mut rem, mut fees, mut bad) = (0u128, 0u128, 0u64, std::collections::BTreeSet::<(&str, String)>::new()); let iter = state.budgets.get(bucket).and_then(|w| w.get(&0)).into_iter().flatten().chain(state.live_use.get(bucket).and_then(|w| w.get(&0)).into_iter().flatten()); for (c, &n) in iter { match &c.counter { money::Counter::Requests => {} money::Counter::Billable => { fees = fees.saturating_add(u64::try_from(n).unwrap_or(u64::MAX)); let (i, m) = c.member(); match use_sheet(&book, &staged, cards, c, i) { Ok(Some(s)) => match try_price_scaled(s, i, m, &c.counter, n, false) { Ok(sc) => add_scaled(&mut nanos, &mut rem, sc), Err((_, why)) => { bad.insert((m, why)); } } Ok(None) if n > 0 && i.is_empty() => match billable_fee(&book, &staged, cards, c, false) { Ok(fee) => add_scaled(&mut nanos, &mut rem, (n.saturating_mul(fee).saturating_mul(NANOS_PER_MINOR), 0)), Err((_, why)) => { bad.insert((m, why)); } } Ok(None) => {} Err(("price_history_corrupt", why)) => return Err(("price_history_corrupt", why)), Err((_, why)) => { bad.insert((m, why)); } } } money::Counter::Unit(cls) if c.member().1.is_empty() && matches!(cls.as_str(), "per_request" | "per_session") => { fees = fees.saturating_add(u64::try_from(n / MICROS).unwrap_or(u64::MAX)); let (i, m) = c.member(); match use_sheet(&book, &staged, cards, c, i) { Ok(Some(s)) => match try_price_scaled(s, i, m, &c.counter, n, false) { Ok(sc) => add_scaled(&mut nanos, &mut rem, sc), Err((_, why)) => { bad.insert((m, why)); } } Ok(None) => {} Err(("price_history_corrupt", why)) => return Err(("price_history_corrupt", why)), Err((_, why)) => { bad.insert((m, why)); } } } money::Counter::Unit(_) => { let (instance, member) = c.member(); if let Err((_, why)) = check_memberless(instance, member, &c.counter, n) { bad.insert((member, why)); } else { match use_sheet(&book, &staged, cards, c, instance) { Ok(Some(sheet)) => match try_price_scaled(sheet, instance, member, &c.counter, n, false) { Ok(sc) => add_scaled(&mut nanos, &mut rem, sc), Err((_, why)) => { bad.insert((member, why)); } }, Ok(None) => {} Err(("price_history_corrupt", why)) => return Err(("price_history_corrupt", why)), Err((_, why)) => { bad.insert((member, why)); } } } } } } if !bad.is_empty() { for (lane, why) in bad { refused.push(format!(r#"{{"bucket":{},"dimension":"nano-units","scope":"total","day":0,"lane":{},"refusal":{}}}"#, quote(bucket), quote(lane), quote(&why))); } } else { let micros = nanos / 1000; if micros > 0 || nanos > 0 || fees > 0 { let pn = micros.saturating_mul(1000); rows.push(format!(r#"{{"bucket":{},"day":0,"lane":"","provider":"","priced_nanos":"{pn}","priced_micros":"{micros}","fee_count":{fees}}}"#, quote(bucket))); } } } Ok((rows, refused)) }
    }
}

enum SheetLookup<'a> {
    Sheet(&'a RateCard, [u8; 20]),
    UnpricedPlane([u8; 20]),
    NoHistory,
}

fn lookup_sheet<'a>(
    book: &'a prices::Book,
    staged: &'a [Arc<prices::Entry>],
    version: &str,
    wall: u64,
    instance: &str,
) -> SheetLookup<'a> {
    if let Some((sheet, key)) = book.resolve_ref(version, wall, instance) {
        return match sheet {
            Some(s) => SheetLookup::Sheet(s, key),
            None => SheetLookup::UnpricedPlane(key),
        };
    }
    if let Some(wanted) = version.strip_prefix(prices::VERSION_PREFIX) {
        if let Some(entry) = staged.iter().find(|e| e.id == wanted) {
            return match entry.rate_sheet(instance) {
                Some(s) => SheetLookup::Sheet(s, entry.key),
                None => SheetLookup::UnpricedPlane(entry.key),
            };
        }
    }
    SheetLookup::NoHistory
}

impl_one! {
    fn seal_arrival_price(unit: &mut Unit, arrival_entry: Option<&prices::Entry>, cards: &[(String, RateCard)]) -> (u32, Option<(Vec<u128>, u128)>) { if !unit.money { return (0, Some((vec![0; unit.classes.len()], 0))); } else if let Some(entry) = arrival_entry { return match entry.rate_sheet(&unit.instance) { Some(sheet) => { let (req_fee, fc, cs) = price_with_req_sheet(Some(sheet), unit); unit.request_fees = Some(req_fee); (fc, cs) } None => { let req_fee = unit.request_fees.unwrap_or(0); unit.request_fees = Some(req_fee); (req_fee.saturating_add(unit.session_fees), None) } }; } let (req_fee, fc, cs) = price_with_req(cards, unit); unit.request_fees = Some(req_fee); (fc, cs) }
    fn price_usage_cell(book: &prices::Book, full_book: Option<&prices::Book>, staged: &[Arc<prices::Entry>], cards: &[(String, RateCard)], cell: &money::Cell, wall: u64, n: u128, max_key: &mut Option<[u8; 20]>) -> Result<(u128, u128), (&'static str, String)> { let (instance, member, _) = cell.member(); check_memberless(instance, member, &cell.counter, n)?; let bounded = full_book.is_some(); let mut bump = |k: [u8; 20]| *max_key = Some(max_key.map_or(k, |p| p.max(k))); let unpriced = |msg: String| if n > 0 && !matches!(cell.counter, money::Counter::Requests) { Err(("unpriced_class", msg)) } else { Ok((0, 0)) }; let known_beyond = full_book.is_some_and(|fb| fb.has_version(&cell.version) || cell.version.strip_prefix(prices::VERSION_PREFIX).is_some_and(|w| staged.iter().any(|e| e.id == w))); match lookup_sheet(book, if bounded { &[] } else { staged }, &cell.version, wall, instance) { SheetLookup::Sheet(sheet, k) => { bump(k); try_price_scaled(sheet, instance, member, &cell.counter, n, false) } SheetLookup::UnpricedPlane(k) => { bump(k); if bounded { unpriced(format!("historical rate card at as_of has no sheet for `{instance}`")) } else { Ok((0, 0)) } } SheetLookup::NoHistory if cell.version.starts_with(prices::VERSION_PREFIX) && !known_beyond => Err(("price_history_corrupt", format!("missing historical rate card `{}`", cell.version))), SheetLookup::NoHistory if bounded => match book.resolve_at_ref(wall, instance) { Some((Some(sheet), k)) => { bump(k); try_price_scaled(sheet, instance, member, &cell.counter, n, false) } Some((None, k)) => { bump(k); unpriced(format!("historical rate card at as_of has no sheet for `{instance}`")) } None => unpriced(format!("historical rate card at as_of has no entry for `{instance}`")) }, SheetLookup::NoHistory => try_price_cards_scaled(cards, instance, member, &cell.counter, n) } }
    fn price_with_req_sheet(sheet: Option<&RateCard>, unit: &Unit) -> (u32, u32, Option<(Vec<u128>, u128)>) { if !unit.money { return (0, 0, Some((vec![0; unit.classes.len()], 0))); } let req_fee = unit.request_fees.unwrap_or_else(|| u32::from((matches!(unit.end, End::Completed | End::CallerGone) || (matches!(unit.end, End::Refused(_)) && unit.attempts > 0)) && unit.status < 400 && sheet.is_some_and(|s| s.fee_minor > 0))); let sess_fee = unit.session_fees; let fee_count = req_fee.saturating_add(sess_fee); let fee = |n: u32, m: u128| u128::from(n).saturating_mul(m).saturating_mul(NANOS_PER_MINOR); let fee_total = sheet.map_or(0, |c| fee(req_fee, c.fee_minor).saturating_add(fee(sess_fee, c.session_fee_minor))); let Some(s) = sheet else { return (req_fee, fee_count, None); }; if s.invalid_fees { return (req_fee, fee_count, None); } let has_nonzero = unit.classes.iter().any(|(_, m)| *m > 0); let Some(lane) = unit.member.as_deref().and_then(|m| s.lane(m)) else { return (req_fee, fee_count, (!has_nonzero).then(|| (vec![0; unit.classes.len()], fee_total))); }; let (mut costs, mut total, mut rem) = (Vec::with_capacity(unit.classes.len()), fee_total, 0u128); for (c, m) in &unit.classes { if *m == 0 { costs.push(0); continue; } let Some(&(_, rate)) = lane.iter().find(|(k, _)| k.as_str() == c.as_ref()) else { return (req_fee, fee_count, None); }; let n = u128::from(*m); let (q, rp) = ((n / MICROS).saturating_mul(rate), (n % MICROS).saturating_mul(rate)); let sc = (q.saturating_add(rp / MICROS), rp % MICROS); costs.push(sc.0); add_scaled(&mut total, &mut rem, sc); } (req_fee, fee_count, Some((costs, total))) }
    fn price_with_req(cards: &[(String, RateCard)], unit: &Unit) -> (u32, u32, Option<(Vec<u128>, u128)>) { let sheet = cards.iter().find(|(i, _)| i.as_str() == unit.instance.as_ref()).map(|(_, s)| s); price_with_req_sheet(sheet, unit) }
    fn price_with_sheet(sheet: Option<&RateCard>, unit: &Unit) -> (u32, Option<(Vec<u128>, u128)>) { let (_, fc, costs) = price_with_req_sheet(sheet, unit); (fc, costs) }
    fn price_with(cards: &[(String, RateCard)], unit: &Unit) -> (u32, Option<(Vec<u128>, u128)>) { let (_, fc, costs) = price_with_req(cards, unit); (fc, costs) }
}

/// One row of `/usage`: requests, spend (with fixed-point remainder over `MICROS`) and each class's count and cost.
#[derive(Debug, Default)]
struct Tally {
    requests: u64,
    spend: u128,
    spend_rem: u128,
    classes: BTreeMap<String, (u128, u128, u128)>,
}

impl Tally {
    impl_one! {
        fn add_cell_scaled(&mut self, cell: &money::Cell, n: u128, cost: (u128, u128)) { add_scaled(&mut self.spend, &mut self.spend_rem, cost); match &cell.counter { money::Counter::Requests => self.requests = self.requests.saturating_add(u64::try_from(n).unwrap_or(u64::MAX)), money::Counter::Billable => {} money::Counter::Unit(_) if cell.member().1.is_empty() => {} money::Counter::Unit(class) => { let row = self.classes.entry(class.clone()).or_insert((0, 0, 0)); row.0 = row.0.saturating_add(n); add_scaled(&mut row.1, &mut row.2, cost); } } }
        fn write(&self, out: &mut String) { out.push('{'); self.write_members(out); out.push('}'); }
        fn write_members(&self, out: &mut String) { let _ = write!(out, r#""requests":{},"spend_micros":{},"classes":{{"#, self.requests, self.spend / 1000); for (n, (class, (count, cost, _))) in self.classes.iter().enumerate() { let _ = write!(out, r#"{}{}:{{"count":"#, if n == 0 { "" } else { "," }, quote(class)); write_decimal(out, *count, MICROS); let _ = write!(out, r#","cost":{}}}"#, cost / 1000); } out.push('}'); }
        fn merge(&mut self, other: &Self) { self.requests = self.requests.saturating_add(other.requests); add_scaled(&mut self.spend, &mut self.spend_rem, (other.spend, other.spend_rem)); for (class, (count, cost, rem)) in &other.classes { let row = self.classes.entry(class.clone()).or_insert((0, 0, 0)); row.0 = row.0.saturating_add(*count); add_scaled(&mut row.1, &mut row.2, (*cost, *rem)); } }
    }
}

#[derive(Default)]
struct RecordFilters<'a> {
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    exact: Vec<(&'a str, String)>,
}

impl_one! {
    fn record_reason(end: End) -> Option<&'static str> { match end { End::Completed => None, End::Refused(c) => Some(c), End::Failed => Some("upstream_failed"), End::CallerGone => Some("caller_gone") } }
    fn parse_usage_query(query: &str, current_day: u64) -> Result<UsageWindow, (&'static str, &'static str)> { let (mut window, mut as_of) = (None, None); for part in query.split('&').filter(|p| !p.is_empty()) { let Some((k, v)) = part.split_once('=') else { return Err(("invalid_query_value", "malformed query parameter")); }; match k { "window" => { if window.is_some() { return Err(("invalid_query_value", "duplicate `window` parameter")); } window = Some(v.parse::<u64>().ok().filter(|&w| w % DAY_S == 0 && w <= current_day).ok_or(("invalid_query_value", "window must be a past or current UTC-day start epoch"))?); } "as_of" => { if as_of.is_some() { return Err(("invalid_query_value", "duplicate `as_of` parameter")); } as_of = Some(prices::parse_key(v).ok_or(("invalid_query_value", "as_of must be a 40-hex-digit rate-card entry key"))?); } _ => return Err(("invalid_query_value", "unknown query parameter")) } } Ok((window.unwrap_or(current_day), as_of)) }
}

/// `group` and its ancestors in `groups`, nearest first.
fn chain<'g>(groups: &'g [Group], group: Option<&str>) -> Vec<&'g Group> {
    let mut out: Vec<&Group> = Vec::new();
    let mut at = group;
    while let Some(name) = at {
        let Some(found) = groups.iter().find(|g| g.name == name) else {
            break;
        };
        if out.len() >= CHAIN_MAX || out.iter().any(|g| g.name == found.name) {
            break;
        }
        out.push(found);
        at = found.parent.as_deref();
    }
    out
}

fn use_sum(
    state: &State,
    group: &str,
    start: u64,
    live: bool,
    value: &dyn Fn(&money::Use, u128) -> u128,
) -> u128 {
    let mut sum = 0u128;
    if let Some(cells) = state.budgets.get(group).and_then(|w| w.get(&start)) {
        for (c, n) in cells {
            sum = sum.saturating_add(value(c, *n));
        }
    }
    if live {
        if let Some(cells) = state.live_use.get(group).and_then(|w| w.get(&start)) {
            for (c, n) in cells {
                sum = sum.saturating_add(value(c, *n));
            }
        }
    }
    sum
}

impl_one! {
    fn meter_cells(state: &State) -> impl Iterator<Item = (&money::Cell, u128)> { state.past.iter().chain(state.live_meter.iter()).map(|(cell, n)| (cell, *n)) }
}

impl_one! {
    /// Estimates worst-case monetary spend in nanos from `fee_minor` + expected fee units (`per_request`/`per_session`) + max lane cost for applicable plane `expected_units`; refuses missing plane sheet or missing candidate lane even without positive expected usage.
    fn money_estimate_of(cards: SheetSource<'_>, instance: Option<&str>, expected: &[(String, String, u64)], candidates: Option<&[&str]>, charges: Option<&[String]>) -> Result<u128, String> { if charges.is_some_and(<[String]>::is_empty) { return Ok(0); }; let allowed_cls = |c: &str| charges.is_none_or(|a| a.iter().any(|n| n == c)); let price_lane = |inst: &str, m: &str, rates: &[(String, u128)], exp: &[(&str, u64)]| -> Result<u128, String> { let mut lane_est = 0u128; for &(cls, n) in exp { let Some(&(_, r)) = rates.iter().find(|(rc, _)| rc == cls) else { return Err(format!("rate card for `{inst}` lane `{m}` has no price for expected class `{cls}`")); }; lane_est = lane_est.saturating_add(u128::from(n).saturating_mul(r)); } Ok(lane_est) }; let est_sheet = |inst: &str, s: &RateCard, exp: &[(&str, u64)]| -> Result<u128, String> { if s.invalid_fees { return Err(format!("rate card for `{inst}` has invalid authored fees")); }; let req_mult = exp.iter().find(|(c, _)| *c == "per_request").map_or(1u64, |(_, n)| (*n).max(1)); let sess_mult = exp.iter().find(|(c, _)| *c == "per_session").map_or(0u64, |(_, n)| *n); let fee = u128::from(req_mult).saturating_mul(s.fee_minor).saturating_mul(NANOS_PER_MINOR).saturating_add(u128::from(sess_mult).saturating_mul(s.session_fee_minor).saturating_mul(NANOS_PER_MINOR)); let lane_exp: Vec<(&str, u64)> = exp.iter().copied().filter(|(c, _)| !matches!(*c, "per_request" | "per_session")).collect(); let (mut matched, mut lane_max) = (0usize, 0u128); if let Some(ms) = candidates { if lane_exp.is_empty() && s.lanes.is_empty() { return Ok(fee); } for &m in ms { let Some(rates) = s.lane(m) else { return Err(format!("rate card for `{inst}` has no lane for candidate `{m}`")); }; matched += 1; if !lane_exp.is_empty() { lane_max = lane_max.max(price_lane(inst, m, rates, &lane_exp)?); } } if matched == 0 && !lane_exp.is_empty() { return Err(format!("rate card for `{inst}` has no priceable candidate lane")); } return Ok(fee.saturating_add(lane_max)); }; if lane_exp.is_empty() { return Ok(fee); } for (m, rates) in &s.lanes { matched += 1; lane_max = lane_max.max(price_lane(inst, m, rates, &lane_exp)?); } if matched == 0 { return Err(format!("rate card for `{inst}` has no priceable candidate lane")); } Ok(fee.saturating_add(lane_max)) }; if let Some(target) = instance { let exp: Vec<(&str, u64)> = expected.iter().filter(|(ei, c, n)| *n > 0 && (ei.is_empty() || ei == target) && allowed_cls(c)).map(|(_, c, n)| (c.as_str(), *n)).collect(); return match cards.get(target) { Some(s) => est_sheet(target, s, &exp), None => Err(format!("no rate card for `{target}`")), }; }; if cards.is_empty() { return Err("no rate cards configured".into()); }; for (ei, _, _) in expected.iter().filter(|(ei, c, n)| *n > 0 && !ei.is_empty() && allowed_cls(c)) { if cards.get(ei).is_none() { return Err(format!("no rate card for `{ei}`")); } }; let mut best = 0u128; match cards { SheetSource::Slice(sl) => { for (inst, s) in sl { let exp: Vec<(&str, u64)> = expected.iter().filter(|(ei, c, n)| *n > 0 && (ei.is_empty() || ei == inst) && allowed_cls(c)).map(|(_, c, n)| (c.as_str(), *n)).collect(); best = best.max(est_sheet(inst, s, &exp)?); } } SheetSource::Map(mp) => { for (inst, s) in mp { let exp: Vec<(&str, u64)> = expected.iter().filter(|(ei, c, n)| *n > 0 && (ei.is_empty() || ei == inst) && allowed_cls(c)).map(|(_, c, n)| (c.as_str(), *n)).collect(); best = best.max(est_sheet(inst, s, &exp)?); } } } Ok(best) }
    /// A budget cell's micro-units of the unit `name` (a class its plane sums under it), never a fee.
    fn units_in(sums: &[UnitSum], cell: &money::Use, n: u128, name: &str) -> u128 { match (&cell.counter, cell.member()) { (money::Counter::Unit(c), (inst, m)) if !m.is_empty() && summed(sums, inst, c, name) => n, _ => 0, } }
}

impl_one! {
    /// Whether class `class` of plane instance `instance` counts toward the sum `name` it declared (or is it, undeclared).
    fn summed(sums: &[UnitSum], instance: &str, class: &str, name: &str) -> bool { let sum = sums.iter().find(|sum| sum.instance == instance && sum.name == name); sum.map_or(class == name, |sum| sum.classes.iter().any(|c| c == class)) }
}

#[cfg(test)]
fn priced(cards: &[(String, RateCard)], cell: &money::Cell, n: u128) -> u128 {
    let (instance, member, _) = cell.member();
    try_price_cards_scaled(cards, instance, member, &cell.counter, n).map_or(0, |(q, _)| q)
}

impl_one! {
    /// [`priced`] for a hydrated budget cell, resolving its historical rate-card era when present.
    #[cfg(test)]
    fn priced_use(cards: &[(String, RateCard)], cell: &money::Use, n: u128) -> u128 {
        use_sheet(&prices::Book::default(), &[], cards, cell, cell.member().0)
            .ok()
            .flatten()
            .and_then(|s| try_price_scaled(s, cell.member().0, cell.member().1, &cell.counter, n, false).ok())
            .map_or(0, |(q, _)| q)
    }
}

fn use_sheet<'a>(
    book: &'a prices::Book,
    staged: &'a [Arc<prices::Entry>],
    cards: &'a [(String, RateCard)],
    cell: &money::Use,
    instance: &str,
) -> Result<Option<&'a RateCard>, (&'static str, String)> {
    if !cell.era.is_empty() {
        let (wall, ver) = match cell.era.split_once('@') {
            Some((day, ver)) => (day.parse::<u64>().unwrap_or(0).saturating_mul(1000), ver),
            None => (cell.window.saturating_mul(1000), cell.era.as_str()),
        };
        match lookup_sheet(book, staged, ver, wall, instance) {
            SheetLookup::Sheet(sheet, _) => return Ok(Some(sheet)),
            SheetLookup::UnpricedPlane(_) => return Ok(None),
            SheetLookup::NoHistory if ver.starts_with(prices::VERSION_PREFIX) => {
                return Err((
                    "price_history_corrupt",
                    format!("missing historical rate card `{ver}`"),
                ));
            }
            SheetLookup::NoHistory => {}
        }
    }
    Ok(cards
        .iter()
        .find(|(at, _)| at == instance)
        .map(|(_, sheet)| sheet))
}

impl_one! {
    fn budget_windows(groups: &[Group], now: u64) -> Vec<u64> { let mut out = vec![0]; for limit in groups.iter().flat_map(|g| &g.limits).filter(|l| l.metric != Metric::Concurrent) { let start = bounds(limit.per, now).map_or(0, |(start, _)| start); if !out.contains(&start) { out.push(start); } } out }
}

impl_one! {
    fn check_memberless(instance: &str, member: &str, counter: &money::Counter, n: u128) -> Result<(), (&'static str, String)> { if n > 0 && member.is_empty() { if let money::Counter::Unit(class) = counter { if !matches!(class.as_str(), "per_request" | "per_session") { return Err(("unpriced_class", format!("memberless class `{class}` on `{instance}` cannot be priced"))); } } } Ok(()) }
    fn add_scaled(whole: &mut u128, rem: &mut u128, (q, r): (u128, u128)) { let s = *rem + r; *whole = whole.saturating_add(q).saturating_add(s / MICROS); *rem = s % MICROS; }
    fn billable_fee(book: &prices::Book, staged: &[Arc<prices::Entry>], cards: &[(String, RateCard)], cell: &money::Use, require_sheet: bool) -> Result<u128, (&'static str, String)> { let (wall, ver) = match cell.era.split_once('@') { Some((day, v)) => (day.parse::<u64>().unwrap_or(0).saturating_mul(1000), v), None => (cell.window.saturating_mul(1000), cell.era.as_str()) }; if let Some(id) = ver.strip_prefix(prices::VERSION_PREFIX) { let Some(e) = book.resolve_entry(ver, wall).or_else(|| staged.iter().find(|e| e.id == id).map(Arc::as_ref)) else { return Err(("price_history_corrupt", format!("missing historical rate card `{ver}`"))); }; return e.flat_fee().ok_or(("price_history_corrupt", format!("corrupt flat fee in rate card `{ver}`"))); }; if let Some(e) = book.at(wall) { return e.flat_fee().ok_or(("price_history_corrupt", "corrupt flat fee in historical rate card".into())); }; if cards.is_empty() { return if require_sheet { Err(("unpriced_class", "no rate card to price legacy billable usage".into())) } else { Ok(0) }; }; if cards.iter().any(|(_, s)| s.invalid_fees) { return Err(("unpriced_class", "rate card has invalid authored fees".into())); }; let first = cards[0].1.fee_minor; if cards.iter().all(|(_, s)| s.fee_minor == first) { Ok(first) } else { Err(("unpriced_class", "ambiguous rate card fee for legacy billable usage".into())) } }
    type EraSheet<'a> = (&'a str, &'a str, Option<&'a RateCard>);
    fn try_use_sum_priced(state: &State, bucket: &str, window: u64, with_live: bool, book: &prices::Book, staged: &[Arc<prices::Entry>], cards: &[(String, RateCard)], (require_sheet, admit): (bool, bool)) -> Result<u128, (&'static str, String)> { let (mut sum, mut rem) = (0u128, 0u128); let (mut last, mut extra): (Option<EraSheet<'_>>, Vec<EraSheet<'_>>) = (None, Vec::new()); for map in [Some(&state.budgets), with_live.then_some(&state.live_use)].into_iter().flatten() { if let Some(cells) = map.get(bucket).and_then(|w| w.get(&window)) { for (cell, &n) in cells { let (i, m) = cell.member(); check_memberless(i, m, &cell.counter, n)?; let era = cell.era.as_str(); let sheet = if let Some((_, _, ls)) = last.filter(|&(le, li, _)| le == era && li == i) { ls } else if let Some(&(_, _, ls)) = extra.iter().find(|&&(le, li, _)| le == era && li == i) { last = Some((era, i, ls)); ls } else { let resolved = use_sheet(book, staged, cards, cell, i)?; if let Some(prev) = last.replace((era, i, resolved)) { if extra.is_empty() { extra.push(prev); } extra.push((era, i, resolved)); } resolved }; if let Some(s) = sheet { if admit && matches!(&cell.counter, money::Counter::Unit(c) if s.lane(m).is_some_and(|l| l.iter().all(|(k, _)| k != c))) { continue; } add_scaled(&mut sum, &mut rem, try_price_scaled(s, i, m, &cell.counter, n, require_sheet)?); } else if n > 0 && cell.counter == money::Counter::Billable && i.is_empty() { let fee = billable_fee(book, staged, cards, cell, require_sheet)?; add_scaled(&mut sum, &mut rem, (n.saturating_mul(fee).saturating_mul(NANOS_PER_MINOR), 0)); } else if require_sheet && n > 0 && !matches!(cell.counter, money::Counter::Requests) { return Err(("unpriced_class", format!("no rate sheet for `{i}` to price usage"))); } } } } Ok(sum) }
    fn try_price_cards_scaled(cards: &[(String, RateCard)], instance: &str, member: &str, counter: &money::Counter, n: u128) -> Result<(u128, u128), (&'static str, String)> { check_memberless(instance, member, counter, n)?; match cards.iter().find(|(at, _)| at == instance) { Some((_, s)) => try_price_scaled(s, instance, member, counter, n, false), None => Ok((0, 0)) } }
    /// Exact fixed-point pricing `(whole_nanos, rem_over_micros)` that rejects both missing lanes and missing reached classes.
    fn try_price_scaled(sheet: &RateCard, instance: &str, member: &str, counter: &money::Counter, n: u128, strict: bool) -> Result<(u128, u128), (&'static str, String)> { check_memberless(instance, member, counter, n)?; if sheet.invalid_fees && n > 0 && !matches!(counter, money::Counter::Requests) { return Err(("unpriced_class", format!("rate card for `{instance}` has invalid authored fees"))); } let base_fee = if sheet.fee_minor > 0 { sheet.fee_minor } else { sheet.session_fee_minor }; match counter { money::Counter::Requests => Ok((0, 0)), money::Counter::Billable => Ok((n.saturating_mul(base_fee).saturating_mul(NANOS_PER_MINOR), 0)), money::Counter::Unit(class) if member.is_empty() && matches!(class.as_str(), "per_request" | "per_session") => { let fee = if class == "per_session" { sheet.session_fee_minor } else { sheet.fee_minor }; let rate = fee.saturating_mul(NANOS_PER_MINOR); let q = (n / MICROS).saturating_mul(rate); let rp = (n % MICROS).saturating_mul(rate); Ok((q.saturating_add(rp / MICROS), rp % MICROS)) } money::Counter::Unit(class) => { if n == 0 || (!strict && sheet.lanes.is_empty() && sheet.fee_minor == 0 && sheet.session_fee_minor == 0) { return Ok((0, 0)); } let Some(lane) = sheet.lane(member) else { return Err(("unpriced_class", format!("rate card for `{instance}` has no lane for `{member}`"))); }; let Some(&(_, rate)) = lane.iter().find(|(c, _)| c == class) else { return Err(("unpriced_class", format!("rate card for `{instance}` lane `{member}` has no price for class `{class}`"))); }; let q = (n / MICROS).saturating_mul(rate); let rp = (n % MICROS).saturating_mul(rate); Ok((q.saturating_add(rp / MICROS), rp % MICROS)) } } }
}

/// `[{unit, count}]`: each declared sum (once per name, in declaration order) and its count, as `count` totals it.
fn units(out: &mut String, sums: &[UnitSum], count: impl Fn(&str) -> u128) {
    out.push('[');
    for (n, sum) in sums.iter().enumerate() {
        if sums.iter().take(n).any(|earlier| earlier.name == sum.name) {
            continue;
        }
        let _ = write!(
            out,
            r#"{}{{"unit":{},"count":"#,
            if out.ends_with('[') { "" } else { "," },
            quote(&sum.name),
        );
        write_decimal(out, count(&sum.name), MICROS);
        out.push('}');
    }
    out.push(']');
}

fn budget_buckets(
    groups: &[Group],
    group: Option<&str>,
    key: Option<&str>,
    member_set: Option<&str>,
    now: u64,
) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = key.map(|key| (key.to_owned(), 0)).into_iter().collect();
    for g in chain(groups, group) {
        for limit in g
            .limits
            .iter()
            .filter(|l| l.metric != Metric::Concurrent && limit_matches(l, member_set))
        {
            let start = bounds(limit.per, now).map_or(0, |(start, _)| start);
            let at = (bucket_of(g, limit), start);
            if !out.contains(&at) {
                out.push(at);
            }
        }
    }
    out
}

/// The window `per` names around `now` (seconds): its first second and the next window's (`minute`, `hour` and `day`
/// roll on UTC boundaries, `month` on the UTC calendar month); `None` for `total`, which never rolls.
fn bounds(per: Option<Per>, now: u64) -> Option<(u64, u64)> {
    let len = match per? {
        Per::Minute => 60,
        Per::Hour => 3600,
        Per::Day => DAY_S,
        Per::Month => return Some(month(now)),
        Per::Total => return None,
    };
    let start = now / len * len;
    Some((start, start + len))
}

/// The UTC calendar month holding `now` (seconds): its first second and the next month's.
fn month(now: u64) -> (u64, u64) {
    use busbar_plugin_sdk::date::{civil_from_days, days_from_civil};
    let (year, month, _) = civil_from_days(i64::try_from(now / DAY_S).unwrap_or(i64::MAX));
    let (next_year, next) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first = |year, month| u64::try_from(days_from_civil(year, month, 1)).unwrap_or(0) * DAY_S;
    (first(year, month), first(next_year, next))
}

fn refused(group: &Group, limit: &Limit, now: u64) -> Refused {
    let (name, per) = (&group.name, limit.per.unwrap_or(Per::Total).word());
    let text = match limit.metric {
        Metric::Concurrent => format!(
            "Too many concurrent requests (group '{name}' is at its in-flight limit). Please retry shortly."
        ),
        Metric::Budget => {
            let of = limit.unit.as_deref().map_or(String::new(), |u| format!(" of {u}"));
            format!(
                "You have exceeded your current quota (group '{name}' budget{of} per {per} exhausted). Please check \
                 your plan and billing details."
            )
        }
        Metric::Requests | Metric::Tokens | Metric::Unit => format!(
            "Rate limit exceeded (group '{name}': {} per {per}). Please retry after the indicated time.",
            limit.word()
        ),
    };
    let retry_s = match limit.metric {
        Metric::Concurrent => None,
        Metric::Requests | Metric::Tokens | Metric::Budget | Metric::Unit => {
            bounds(limit.per, now).map(|(_, end)| (end - now).max(1))
        }
    };
    Refused {
        metric: limit.metric,
        text,
        retry_s,
        disabled: false,
        stalled: false,
        unit_budget: limit.metric == Metric::Budget && limit.unit.is_some(),
        unpriced: false,
    }
}

impl_one! {
    fn attributes(unit: &Unit) -> String { let mut out = String::from("{"); for (n, (name, value)) in unit.attributes.iter().enumerate() { let sep = if n == 0 { "" } else { "," }; let _ = write!(out, "{sep}{}:{}", quote(name), quote(value)); } out.push('}'); out }
    fn target(unit: &Unit) -> Option<String> { if let Some(m) = &unit.member { Some(format!("{}\u{1f}{m}", unit.instance)) } else if !unit.instance.is_empty() && unit.attempts == 0 && unit.end == End::Completed { Some(format!("{}\u{1f}", unit.instance)) } else { None } }
    fn outcome(end: End) -> &'static str { match end { End::Completed => "completed", End::Refused(_) => "refused", End::Failed => "failed", End::CallerGone => "aborted" } }
    fn finish(end: End) -> &'static str { match end { End::Completed => "complete", End::CallerGone => "partial", End::Refused(_) | End::Failed => "error" } }
    fn delivery(unit: &Unit) -> (&'static str, Option<&'static str>) { match unit.end { End::CallerGone if unit.body_bytes > 0 => ("part", Some("caller_gone")), End::CallerGone => ("none", Some("caller_gone")), _ if unit.status == 0 => ("none", Some("transport_fault")), _ => ("whole", None) } }
}

/// Formats `value / scale` as exact decimal text (`7`, `7.5`) directly into `out`.
fn write_decimal(out: &mut String, value: u128, scale: u128) {
    let (whole, mut frac) = (value / scale, value % scale);
    let _ = write!(out, "{whole}");
    if frac == 0 {
        return;
    }
    out.push('.');
    let mut unit = scale / 10;
    while frac > 0 && unit > 0 {
        out.push(char::from(b'0' + u8::try_from(frac / unit).unwrap_or(0)));
        frac %= unit;
        unit /= 10;
    }
}

#[cfg(test)]
fn decimal(value: u128, scale: u128) -> String {
    let mut out = String::new();
    write_decimal(&mut out, value, scale);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card() -> RateCard {
        RateCard {
            lanes: vec![(
                "m".to_owned(),
                vec![
                    ("input".to_owned(), 2_000_000),
                    ("output".to_owned(), 8_000_000),
                ],
            )],
            fee_minor: 1,
            session_fee_minor: 0,
            invalid_fees: false,
        }
    }

    fn unit(money: bool) -> Unit {
        Unit {
            instance: "llm".into(),
            member: Some("m".into()),
            key: Some("vk_a".into()),
            group: Some("g".into()),
            money,
            status: 200,
            arrived_ms: now_ms(),
            classes: vec![("input".into(), 3_000_000), ("output".into(), 2_000_000)],
            ..Unit::default()
        }
    }

    fn limited(limit: Limit) -> Ledger {
        let group = Group {
            name: "g".into(),
            parent: None,
            limits: vec![limit],
        };
        Ledger::new(vec![("llm".into(), card())], vec![group])
    }

    #[test]
    fn a_served_unit_is_priced_at_its_lanes_rates_and_one_fee() {
        let ledger = Ledger::new(vec![("llm".into(), card())], Vec::new());
        let (fees, costs) = ledger.price(&unit(true));
        assert_eq!(fees, 1);
        // 3 x 2000 + 2 x 8000 micro-units, and a fee of one minor unit (10,000 micro-units).
        assert_eq!(costs.map(|(_, total)| total / 1000), Some(32_000));
        assert_eq!(ledger.price(&unit(false)).1.map(|(_, t)| t), Some(0));
    }

    #[test]
    fn a_budget_refuses_once_the_settled_spend_reaches_it_and_never_a_route_without_money() {
        let ledger = limited(Limit {
            metric: Metric::Budget,
            unit: None,
            amount: 2,
            per: Some(Per::Day),
            per_s: Some(DAY_S),
            finish_on_exhaustion: false,
            member_set: None,
        });
        assert!(ledger.admit(Some("g"), true).is_ok());
        ledger.seal(unit(true));
        let refused = ledger.admit(Some("g"), true).expect_err("spent");
        assert!(refused.text.contains("budget"), "{}", refused.text);
        assert!(ledger.admit(Some("g"), false).is_ok());
    }

    #[test]
    fn requests_count_at_admission_and_concurrent_places_free_on_drop() {
        let ledger = limited(Limit {
            metric: Metric::Requests,
            unit: None,
            amount: 1,
            per: Some(Per::Day),
            per_s: Some(DAY_S),
            finish_on_exhaustion: false,
            member_set: None,
        });
        assert!(ledger.admit(Some("g"), false).is_ok());
        assert_eq!(
            ledger
                .admit(Some("g"), false)
                .map(|_| ())
                .map_err(|r| r.metric),
            Err(Metric::Requests)
        );
        let ledger = limited(Limit {
            metric: Metric::Concurrent,
            unit: None,
            amount: 1,
            per: None,
            per_s: None,
            finish_on_exhaustion: false,
            member_set: None,
        });
        let held = ledger.admit(Some("g"), true).expect("the one place");
        assert!(ledger.admit(Some("g"), true).is_err());
        drop(held);
        assert!(ledger.admit(Some("g"), true).is_ok());
        assert!(ledger.admit(None, true).is_ok());
    }

    #[test]
    fn records_refuse_a_position_from_another_node() {
        let ledger = Ledger::new(Vec::new(), Vec::new());
        let query = |node: u64| format!("cursor=rc1.{node:016x}.1");
        assert!(ledger.records(&query(ledger.node)).is_ok());
        assert!(matches!(
            ledger.records(&query(ledger.node ^ 1)),
            Err(("cursor_mismatch", _))
        ));
    }

    #[test]
    fn records_and_usage_state_the_unit_in_rc1s_shapes() {
        let ledger = Ledger::new(vec![("llm".into(), card())], Vec::new());
        ledger.seal(unit(true));
        let page = ledger.records("key=vk_a&limit=10").expect("a page");
        assert!(
            page.contains(r#""instance":"llm","target":"llm\u001fm""#),
            "{page}"
        );
        assert!(
            page.contains(r#""usage":{"classes":{"input":"3","output":"2"},"fee_count":1}"#),
            "{page}"
        );
        assert!(page.contains(r#""spend_micros":"32000""#), "{page}");
        assert!(
            page.contains(r#""delivery":{"state":"whole","reason":null,"body_bytes":0}"#),
            "{page}"
        );
        assert!(ledger
            .records("key=vk_b")
            .expect("a page")
            .contains(r#""items":[]"#));
        let usage = ledger.usage(&|_| Some("k".into()));
        assert!(
            usage
                .contains(r#""by_key":[{"id":"vk_a","name":"k","requests":1,"spend_micros":32000"#),
            "{usage}"
        );
        assert!(usage.contains(r#""member":"m""#), "{usage}");
        assert!(ledger
            .key_usage("vk_a", None)
            .contains(r#""spend_cents":3,"units":[],"requests":1"#));
    }

    #[test]
    fn a_count_is_exact_decimal_text() {
        assert_eq!(decimal(7_000_000, MICROS), "7");
        assert_eq!(decimal(7_500_000, MICROS), "7.5");
        assert_eq!(decimal(1_250, 1000), "1.25");
    }

    #[test]
    fn per_request_ledger_row_sets_fee_count_not_classes() {
        let mut free_card = card();
        free_card.fee_minor = 0;
        let ledger = Ledger::new(vec![("llm".into(), free_card)], Vec::new());
        let mut u = unit(true);
        u.ledger("per_request", MICROS as u64);
        ledger.seal(u);
        let page = ledger.records("key=vk_a&limit=10").expect("a page");
        assert!(
            page.contains(r#""usage":{"classes":{"input":"3","output":"2"},"fee_count":1}"#),
            "{page}"
        );
    }

    #[test]
    fn zero_micros_ledger_row_is_omitted_from_classes() {
        let mut u = unit(true);
        u.ledger("cache_read", 0);
        u.ledger("cache_write", 0);
        assert!(
            u.classes
                .iter()
                .all(|(c, _)| c != "cache_read" && c != "cache_write"),
            "zero-micros classes must not be recorded: {:?}",
            u.classes
        );
        u.ledger("output", 0);
        assert!(
            u.classes.iter().all(|(c, _)| c != "output"),
            "updating an existing class to zero must clear it: {:?}",
            u.classes
        );
    }

    #[test]
    fn indexed_win_and_use_sum_isolate_buckets_and_windows() {
        let mut map = BTreeMap::new();
        win_add(&mut map, "team-a", 100, 3);
        win_add(&mut map, "team-a", 100, 2);
        assert_eq!(win_get(&map, "team-a", 100), 5);
        assert_eq!(win_get(&map, "team-a", 200), 0);
        win_add(&mut map, "team-a", 200, 1);
        assert_eq!(win_get(&map, "team-a", 200), 1);
        assert_eq!(win_get(&map, "team-a", 100), 5);
        // Out-of-order late admission for older window 100 must not erase newer window 200.
        win_add(&mut map, "team-a", 100, 1);
        assert_eq!(win_get(&map, "team-a", 100), 6);
        assert_eq!(win_get(&map, "team-a", 200), 1);

        let mut state = State::default();
        let u1 = money::Use {
            bucket: "team-a:hour".into(),
            window: 3600,
            lane: "llm\u{1f}m1".into(),
            counter: money::Counter::Requests,
            era: String::new(),
        };
        let u2 = money::Use {
            bucket: "team-b:hour".into(),
            window: 3600,
            lane: "llm\u{1f}m1".into(),
            counter: money::Counter::Requests,
            era: String::new(),
        };
        state
            .budgets
            .entry(u1.bucket.clone())
            .or_default()
            .entry(u1.window)
            .or_default()
            .insert(u1.clone(), 4);
        state
            .live_use
            .entry(u1.bucket.clone())
            .or_default()
            .entry(u1.window)
            .or_default()
            .insert(u1, 3);
        state
            .live_use
            .entry(u2.bucket.clone())
            .or_default()
            .entry(u2.window)
            .or_default()
            .insert(u2, 99);
        assert_eq!(use_sum(&state, "team-a:hour", 3600, false, &requests_of), 4);
        assert_eq!(use_sum(&state, "team-a:hour", 3600, true, &requests_of), 7);
        assert_eq!(use_sum(&state, "team-a:hour", 7200, true, &requests_of), 0);
    }

    #[test]
    fn a_unit_budget_is_never_reported_as_the_groups_money_budget_cap() {
        let points = Limit {
            unit: Some("points".into()),
            ..Limit::new(Metric::Budget, 400, Some(Per::Day))
        };
        let group = Group {
            name: "g".into(),
            parent: None,
            limits: vec![points, Limit::new(Metric::Budget, 1000, Some(Per::Day))],
        };
        let ledger = Ledger::new(Vec::new(), vec![group]);
        let usage = ledger.group_usage("g").expect("group usage");
        assert!(
            usage.contains(r#""budget_cap":1000,"budget_remaining_cents":1000"#),
            "the money cap is the unit-less budget: {usage}"
        );
        assert!(
            !usage.contains(r#""budget_cap":400"#),
            "a `{{budget: 400, of: points}}` limit is no money cap: {usage}"
        );
    }

    #[test]
    fn session_fee_is_priced_at_session_fee_minor_in_usage_and_budget() {
        let sheet = RateCard {
            lanes: vec![("m".to_owned(), Vec::new())],
            fee_minor: 1,
            session_fee_minor: 25,
            invalid_fees: false,
        };
        let group = Group {
            name: "g".into(),
            parent: None,
            limits: vec![Limit::new(Metric::Budget, 26, None)],
        };
        let ledger = Ledger::new(vec![("llm".into(), sheet)], vec![group]);
        let mut u = Unit {
            instance: "llm".into(),
            member: Some("m".into()),
            key: Some("vk_a".into()),
            group: Some("g".into()),
            money: true,
            status: 200,
            arrived_ms: now_ms(),
            ..Unit::default()
        };
        u.ledger("per_request", MICROS as u64);
        u.ledger("per_session", MICROS as u64);
        ledger.seal(u);
        let usage = ledger.group_usage("g").expect("group usage");
        assert!(
            usage.contains(r#""spend_cents":26"#),
            "expected 1 + 25 = 26 cents, got: {usage}"
        );
        assert!(
            ledger.admit(Some("g"), true).is_err(),
            "26-cent budget must be exhausted after 1 req fee (1c) + 1 session fee (25c)"
        );
    }

    fn fee_ledger(budget: u64) -> Ledger {
        let sheet = RateCard {
            lanes: vec![("m".to_owned(), Vec::new())],
            fee_minor: 10,
            session_fee_minor: 0,
            invalid_fees: false,
        };
        let group = Group {
            name: "g".into(),
            parent: None,
            limits: vec![Limit::new(Metric::Budget, budget, None)],
        };
        let ledger = Ledger::new(vec![("llm".into(), sheet)], vec![group]);
        ledger.notary_live.store(true, Ordering::Release);
        ledger
    }

    fn fee_unit() -> Unit {
        Unit {
            classes: Vec::new(),
            ..unit(true)
        }
    }

    #[test]
    fn admission_reads_queued_spend_without_sealing_it_inline() {
        let ledger = fee_ledger(10);
        ledger.latch.open(money::mono_ms(), 60_000);
        // Sealed on another worker's shard.
        std::thread::scope(|s| {
            s.spawn(|| ledger.seal(fee_unit()));
        });
        let probe = Unit {
            request_fees: Some(0),
            ..fee_unit()
        };
        assert!(ledger.budget_dried(Some("g"), &probe));
        assert!(ledger.admit(Some("g"), true).is_err());
        assert_eq!(
            ledger.intake_len.load(Ordering::Acquire),
            1,
            "a budget read must not seal the node-wide intake on the request thread"
        );
        assert_eq!(ledger.state().seq, 0);
        // The notary's seal bills the unit once and counts it no second time.
        ledger.flush_intake();
        let usage = ledger.group_usage("g").expect("usage");
        assert!(usage.contains(r#""requests":1,"#), "{usage}");
        assert!(usage.contains(r#""spend_cents":10,"#), "{usage}");
        let fee = money::Counter::Unit(money::FEE_UNIT.to_owned());
        let billed: i128 = ledger
            .state()
            .pending
            .iter()
            .filter(|(row, _)| {
                matches!(row, money::Row::Use(u) if u.bucket.starts_with("group:") && u.counter == fee)
            })
            .map(|(_, delta)| *delta)
            .sum();
        assert_eq!(billed, 1_000_000);
    }

    #[test]
    fn racing_admissions_never_overshoot_or_double_count_queued_spend() {
        let ledger = fee_ledger(50);
        let (admitted, done) = (AtomicUsize::new(0), AtomicBool::new(false));
        let try_one = || {
            let Ok(hold) = ledger.admit(Some("g"), true) else {
                return false;
            };
            admitted.fetch_add(1, Ordering::AcqRel);
            ledger.seal(fee_unit());
            drop(hold);
            true
        };
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    ledger.flush_intake();
                    std::thread::yield_now();
                }
            });
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    s.spawn(|| {
                        for _ in 0..200 {
                            try_one();
                        }
                    })
                })
                .collect();
            let clean = workers.into_iter().all(|w| w.join().is_ok());
            done.store(true, Ordering::Release);
            assert!(clean);
        });
        while try_one() {}
        assert_eq!(admitted.load(Ordering::Acquire), 5);
        let usage = ledger.group_usage("g").expect("usage");
        assert!(usage.contains(r#""spend_cents":50,"#), "{usage}");
    }

    #[test]
    fn admissions_hold_no_plane_audit_slot_until_a_row_is_emitted() {
        let (store, _held) = crate::journal::fixture::store("lazy-plane-slots");
        let ledger = Ledger::new(Vec::new(), Vec::new());
        ledger.attach_journal_store(store).expect("attach");
        ledger.notary_live.store(true, Ordering::Release);
        let holds: Vec<_> = (0..=PLANE_ROWS_MAX)
            .map(|_| ledger.admit(None, false).expect("no row, no slot"))
            .collect();
        assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 0);
        drop(holds);
    }

    #[test]
    fn audit_query_drains_queued_plane_rows_when_notary_is_live() {
        let ledger = Ledger::new(Vec::new(), Vec::new());
        ledger.notary_live.store(true, Ordering::Release);
        ledger.seal(Unit {
            instance: "plane-a".into(),
            status: 200,
            arrived_ms: now_ms(),
            plane_audits: vec![(
                busbar_plugin_sdk::plane::AUDIT_DEGRADED,
                "plane-usage-unread".into(),
                "plane-a".into(),
            )],
            ..Unit::default()
        });
        let page = ledger.audit("limit=100").expect("audit");
        assert!(
            page.contains("plane-usage-unread"),
            "GET /audit must drain queued plane audit rows: {page}"
        );
    }

    #[test]
    fn audit_query_waits_for_in_flight_notary_plane_row_drain() {
        let (store, held) = crate::journal::fixture::store("plane-drain-race");
        let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
        ledger.attach_journal_store(store).expect("attach");
        ledger.notary_live.store(true, Ordering::Release);
        ledger.seal(Unit {
            instance: "plane-a".into(),
            status: 200,
            arrived_ms: now_ms(),
            plane_audits: vec![(
                busbar_plugin_sdk::plane::AUDIT_DEGRADED,
                "egress.control_unrepresentable".into(),
                "plane-a".into(),
            )],
            ..Unit::default()
        });
        let (arrived, go) = lock(&held).hold();
        let l_drain = Arc::clone(&ledger);
        let drain_t = std::thread::spawn(move || {
            crate::journal::fixture::run(l_drain.drain_intake());
        });
        arrived.recv().expect("notary paused mid-store-write");
        let l_audit = Arc::clone(&ledger);
        let audit_t = std::thread::spawn(move || l_audit.audit("limit=100").expect("audit"));
        std::thread::sleep(std::time::Duration::from_millis(30));
        go.send(()).expect("release notary write");
        drain_t.join().expect("drain join");
        let page = audit_t.join().expect("audit join");
        assert!(
            page.contains("egress.control_unrepresentable"),
            "GET /audit must wait for an in-flight notary plane_rows write: {page}"
        );
    }

    #[test]
    fn key_usage_reprices_single_day_amendment_via_use_era() {
        let (store, _held) = crate::journal::fixture::store("h1-use-era-amend");
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m".into(), vec![("input".into(), 10_000_000)])],
                    fee_minor: 0,
                    session_fee_minor: 0,
                    invalid_fees: false,
                },
            )],
            Vec::new(),
        );
        ledger.declare(vec![("llm".into(), "input".into())]);
        let resolved = concat!(
            r#"{"pools":{"fees":{"per_request":0,"per_session":0},"#,
            r#""rate_card":{"m":{"input":10000000}}}}"#
        )
        .as_bytes();
        let sheet = prices::stored_sheet(resolved).expect("stored sheet");
        let book = prices::Book::default();
        ledger.stage(&book, sheet, "boot");
        let entry = lock(&ledger.staged).remove(0);
        crate::journal::fixture::run(async {
            assert!(prices::activate(&store, &book, &entry).await.expect("act"));
            ledger.reprice(&store).await;
        });
        let day1 = 86_400_000u64;
        let day2 = 2 * day1;
        let make_day = |arrived_ms| Unit {
            instance: "llm".into(),
            member: Some("m".into()),
            key: Some("vk_h1".into()),
            money: true,
            status: 200,
            arrived_ms,
            classes: vec![("input".into(), 1_000_000)],
            ..Unit::default()
        };
        ledger.seal(make_day(day1 + 1_000));
        ledger.seal(make_day(day2 + 1_000));
        let corr = prices::Correction {
            from_ms: day1,
            until_ms: day2,
            reason: "reprice day1".into(),
            per_request_fee: None,
            plane: Some("llm".into()),
            cells: vec![("llm\u{1f}m".into(), "input".into(), 30_000_000)],
        };
        crate::journal::fixture::run(ledger.amend_prices(&store, &corr, "admin")).expect("amend");
        let usage = ledger.key_usage("vk_h1", None);
        assert!(
            usage.contains(r#""spend_cents":4,"#),
            "expected day1 amended (3c) + day2 original (1c) = 4c, got: {usage}"
        );
    }

    #[test]
    fn per_request_does_not_substitute_session_fee_when_fee_minor_is_zero() {
        let sheet = RateCard {
            lanes: vec![("m".into(), Vec::new())],
            fee_minor: 0,
            session_fee_minor: 25,
            invalid_fees: false,
        };
        let ledger = Ledger::new(vec![("llm".into(), sheet)], Vec::new());
        let mut u = Unit {
            instance: "llm".into(),
            member: Some("m".into()),
            key: Some("vk_h2".into()),
            money: true,
            status: 200,
            arrived_ms: now_ms(),
            ..Unit::default()
        };
        u.ledger("per_request", MICROS as u64);
        u.ledger("per_session", MICROS as u64);
        ledger.seal(u);
        let usage = ledger.usage(&|_| Some("h2".into()));
        let key_u = ledger.key_usage("vk_h2", None);
        assert!(
            usage.contains(r#""spend_micros":250000,"#),
            "expected 25c total spend_micros=250000, got: {usage}"
        );
        assert!(
            key_u.contains(r#""spend_cents":25,"#),
            "expected 25c key spend, got: {key_u}"
        );
    }

    #[test]
    fn group_usage_reports_named_unit_caps_alongside_tokens() {
        let pts = Limit::on_unit("points", 500, Some(Per::Day));
        let tok = Limit::new(Metric::Tokens, 1000, Some(Per::Day));
        let group = Group {
            name: "g".into(),
            parent: None,
            limits: vec![tok, pts],
        };
        let ledger = Ledger::new(Vec::new(), vec![group]);
        let usage = ledger.group_usage("g").expect("group usage");
        assert!(
            usage.contains(r#"{"unit":"tokens","cap":1000}"#)
                && usage.contains(r#"{"unit":"points","cap":500}"#),
            "expected both tokens and named-unit caps in unit_caps, got: {usage}"
        );
    }

    #[test]
    fn usage_query_validates_window_and_as_of_and_reloads_evicted_history() {
        let (store, _held) = crate::journal::fixture::store("m4-m14-usage-query");
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m".into(), vec![("input".into(), 10_000_000)])],
                    fee_minor: 0,
                    session_fee_minor: 0,
                    invalid_fees: false,
                },
            )],
            Vec::new(),
        );
        let resolved = concat!(
            r#"{"pools":{"fees":{"per_request":0,"per_session":0},"#,
            r#""rate_card":{"m":{"input":10000000}}}}"#
        )
        .as_bytes();
        ledger.rated(resolved, "boot");
        let mut writer = crate::journal::fixture::run(async {
            ledger.record_rates(&store).await.expect("record_rates");
            assert!(
                !ledger.has_pending_rates(),
                "record_rates must clear pending rates"
            );
            money::Writer::open(&store, ledger.node)
                .await
                .expect("writer")
        });
        let e1_hex = body::hex(&read(&ledger.prices).entries[0].key);
        let mut unit_past = Unit {
            instance: "llm".into(),
            member: Some("m".into()),
            key: Some("vk_m4".into()),
            money: true,
            status: 200,
            arrived_ms: 86_400_000 + 5_000,
            classes: vec![("input".into(), 1_000_000)],
            ..Unit::default()
        };
        unit_past.request_fees = Some(0);
        ledger.latch.open(money::mono_ms(), 60_000);
        ledger.seal(unit_past);
        let page = crate::journal::fixture::run(async {
            assert_eq!(
                ledger.money_tick(&mut writer).await,
                money::Tick::Committed,
                "money_tick must report Committed"
            );
            assert!(
                !ledger.money_unavailable(),
                "money commit must not stall or fail"
            );
            assert!(
                !writer.has_pending(),
                "writer pending batch must be flushed"
            );
            assert!(
                ledger.state().pending.is_empty(),
                "ledger pending money must be drained"
            );
            assert!(
                ledger.state().live_meter.is_empty(),
                "historical partition evicted"
            );
            let future = (now_ms() / 1000 / DAY_S + 2) * DAY_S;
            assert!(ledger
                .usage_query(Some(&store), &format!("window={future}"), &|_| None)
                .await
                .is_err());
            assert!(ledger
                .usage_query(Some(&store), "window=86401", &|_| None)
                .await
                .is_err());
            let bad_as_of = format!("as_of={}", "0".repeat(40));
            assert!(ledger
                .usage_query(Some(&store), &bad_as_of, &|_| None)
                .await
                .is_err());
            ledger
                .usage_query(
                    Some(&store),
                    &format!("window=86400&as_of={e1_hex}"),
                    &|_| Some("m4".into()),
                )
                .await
                .expect("historical window")
        });
        assert!(
            page.contains(r#""window":{"start":86400,"end":172800}"#),
            "{page}"
        );
        assert!(
            page.contains(&format!(r#""rate_card_version":"{e1_hex}""#)),
            "{page}"
        );
        assert!(page.contains(r#""spend_micros":10000"#), "{page}");
    }

    #[test]
    fn records_filters_by_time_range_provider_reason_and_unit_and_defaults_to_200() {
        let ledger = Ledger::new(Vec::new(), Vec::new());
        let mut u1 = Unit {
            instance: "llm".into(),
            provider: Some("openai".into()),
            arrived_ms: 1_000,
            request_id: 11,
            end: End::Refused("rate_limited"),
            ..Unit::default()
        };
        u1.member = Some("m1".into());
        let u2 = Unit {
            instance: "llm".into(),
            provider: Some("anthropic".into()),
            arrived_ms: 2_000,
            request_id: 22,
            end: End::Completed,
            ..Unit::default()
        };
        ledger.seal(u1);
        ledger.seal(u2);

        let by_prov = ledger.records("provider=openai").expect("provider");
        assert!(by_prov.contains(r#""provider":"openai""#), "{by_prov}");
        assert!(!by_prov.contains(r#""provider":"anthropic""#), "{by_prov}");

        let by_time = ledger.records("from_ms=1500&to_ms=2500").expect("time");
        assert!(by_time.contains(r#""provider":"anthropic""#), "{by_time}");
        assert!(!by_time.contains(r#""provider":"openai""#), "{by_time}");

        let by_reason = ledger.records("reason=rate_limited").expect("reason");
        assert!(by_reason.contains(r#""provider":"openai""#), "{by_reason}");
        assert!(
            !by_reason.contains(r#""provider":"anthropic""#),
            "{by_reason}"
        );

        let unit_id = format!("node_{:016x}.{:032x}.11", ledger.node, ledger.boot_nonce);
        let by_unit = ledger.records(&format!("unit={unit_id}")).expect("unit");
        assert!(by_unit.contains(&unit_id), "{by_unit}");
        assert!(!by_unit.contains(r#""provider":"anthropic""#), "{by_unit}");

        let ledger2 = Ledger::new(Vec::new(), Vec::new());
        for i in 1..=205 {
            ledger2.seal(Unit {
                instance: "llm".into(),
                arrived_ms: i,
                request_id: i,
                ..Unit::default()
            });
        }
        let default_page = ledger2.records("").expect("default 200");
        assert_eq!(
            default_page.matches(r#""schema":""#).count(),
            200,
            "default /records limit must be 200"
        );
    }

    #[test]
    fn drain_intake_requeues_plane_audit_rows_on_store_failure() {
        let (store, held) = crate::journal::fixture::store("m16-plane-requeue");
        let ledger = Ledger::new(Vec::new(), Vec::new());
        ledger.attach_journal_store(store).expect("attach");
        ledger.notary_live.store(true, Ordering::Release);
        ledger.seal(Unit {
            instance: "plane-a".into(),
            status: 200,
            arrived_ms: now_ms(),
            plane_audits: vec![(
                busbar_plugin_sdk::plane::AUDIT_DEGRADED,
                "plane.degraded".into(),
                "plane-a".into(),
            )],
            ..Unit::default()
        });
        // Inject 3 lost replies (1 initial + 2 redrives) so the readback path executes.
        lock(&held).lose = 3;
        crate::journal::fixture::run(ledger.drain_intake());
        assert!(
            lock(&ledger.plane_audit.0).queued.is_empty(),
            "readback confirmation of applied row must drain queue without duplicating"
        );
        let page1 = ledger.audit("limit=10").expect("audit page 1");
        assert_eq!(
            page1.matches(r#""resource":"plane-a""#).count(),
            1,
            "successful readback must leave exactly one committed row: {page1}"
        );
        // Lost commit replies paired with failed readback are uncertain and must re-queue instead of discarding.
        ledger.seal(Unit {
            instance: "plane-a".into(),
            status: 200,
            arrived_ms: now_ms(),
            plane_audits: vec![(
                busbar_plugin_sdk::plane::AUDIT_DEGRADED,
                "plane.degraded".into(),
                "plane-b".into(),
            )],
            ..Unit::default()
        });
        {
            let mut h = lock(&held);
            h.lose = 3;
            h.reads.push_back(true);
        }
        crate::journal::fixture::run(ledger.drain_intake());
        assert!(
            !lock(&ledger.plane_audit.0).queued.is_empty(),
            "uncertain store append (commit+read failure) must re-queue plane rows instead of discarding them"
        );
        // Recovery drain reconciles the applied row once without duplicating.
        crate::journal::fixture::run(ledger.drain_intake());
        assert!(
            lock(&ledger.plane_audit.0).queued.is_empty(),
            "recovery drain must clear re-queued plane row"
        );
        let page2 = ledger.audit("limit=10").expect("audit page 2");
        assert_eq!(
            page2.matches(r#""resource":"plane-b""#).count(),
            1,
            "uncertain requeue recovery must commit exactly once: {page2}"
        );
    }

    impl_one! {
    #[test]
    fn limit_reordering_preserves_accounting_and_member_set_scoping_isolates_buckets() { let mut req_fast = Limit::new(Metric::Requests, 1, Some(Per::Minute)); req_fast.member_set = Some("fast".into()); let mut req_slow = Limit::new(Metric::Requests, 1, Some(Per::Minute)); req_slow.member_set = Some("slow".into()); let req_all = Limit::new(Metric::Requests, 5, Some(Per::Day)); let ledger = Ledger::new(Vec::new(), Vec::new()); ledger.govern( 1, vec![Group { name: "g".into(), parent: None, limits: vec![req_fast.clone(), req_slow.clone(), req_all.clone()], }], Vec::new(), );
        // fast and slow member_set limits enforce independently.
        let mut h_fast = ledger.admit_for(Some("g"), Some("fast"), false).expect("fast 1"); assert!(ledger.admit_for(Some("g"), Some("fast"), false).is_err(), "fast cap reached"); let _h_slow = ledger.admit_for(Some("g"), Some("slow"), false).expect("slow unaffected by fast");
        // Reordering limits across remeter preserves exact refund/re-admit keys.
        ledger.govern( 2, vec![Group { name: "g".into(), parent: None, limits: vec![req_all, req_slow, req_fast], }], Vec::new(), ); assert!(ledger.admit_for(Some("g"), Some("fast"), false).is_err(), "fast count must survive reorder"); h_fast.refund(); let _h_fast2 = ledger.admit_for(Some("g"), Some("fast"), false).expect("refund after reorder must free exact bucket");
        let usage = ledger.try_group_usage("g").expect("usage").expect("group exists"); assert!(usage.contains(r#""member_set":"fast""#), "{usage}"); assert!(usage.contains(r#""member_set":"slow""#), "{usage}");
        let dup_a = Limit::new(Metric::Requests, 3, Some(Per::Minute)); let dup_b = Limit::new(Metric::Requests, 2, Some(Per::Minute)); ledger.govern( 3, vec![Group { name: "dup".into(), parent: None, limits: vec![dup_a.clone(), dup_b.clone()] }], Vec::new(), ); let u1 = ledger.try_group_usage("dup").expect("u1").expect("dup"); assert!(u1.contains(r#""requests_cap":2"#), "{u1}"); ledger.govern( 4, vec![Group { name: "dup".into(), parent: None, limits: vec![dup_b, dup_a] }], Vec::new(), ); let u2 = ledger.try_group_usage("dup").expect("u2").expect("dup"); assert!(u2.contains(r#""requests_cap":2"#), "{u2}"); }
    #[test]
    fn corrupt_prices_fail_closed_and_reconciliation_reports_all_refused_lanes() { let ledger = Ledger::new(Vec::new(), Vec::new()); ledger.govern( 1, vec![Group { name: "g".into(), parent: None, limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))], }], Vec::new(), );
        ledger.note_prices_error("corrupt active price row"); assert!(ledger.admit(Some("g"), true).is_err()); assert_eq!(ledger.try_group_usage("g").unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.try_key_usage("k1", None).unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.try_ledger_reconciliation().unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.reconciliation_and_totals().unwrap_err().0, "price_history_corrupt"); ledger.clear_prices_error(); assert!(ledger.try_group_usage("g").is_ok());
        { let mut st = ledger.state(); st.budgets.entry("vk_missing".into()).or_default().entry(0).or_default().insert( money::Use { bucket: "vk_missing".into(), window: 0, lane: "llm\u{1f}m".into(), counter: money::Counter::Unit("input".into()), era: format!("0@{}000000000000000000000000", prices::VERSION_PREFIX), }, 1_000_000, ); } assert_eq!(ledger.try_ledger_reconciliation().unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.try_ledger_totals().unwrap_err().0, "price_history_corrupt"); ledger.state().budgets.remove("vk_missing");
        ledger.recard( vec![( "llm".into(), RateCard { lanes: vec![("priced".into(), vec![("input".into(), 1_000)])], fee_minor: 0, session_fee_minor: 0, invalid_fees: false, }, )], Vec::new(), Vec::new(), ); for model in ["unpriced_a", "unpriced_b"] { ledger.seal(Unit { arrived_ms: now_ms(), instance: "llm".into(), key: Some("vk_1".into()), member: Some(model.into()), money: true, classes: vec![("input".into(), 1_000_000)], status: 200, ..Unit::default() }); } let (_, refused) = ledger.reconciliation_and_totals().expect("unpriced lanes are refusals, not history corruption"); assert!(refused.iter().any(|r| r.contains("unpriced_a")), "{refused:?}");
        assert!(refused.iter().any(|r| r.contains("unpriced_b")), "{refused:?}"); }
    #[test]
    fn consistent_price_scan_retries_when_entry_and_status_commit_mid_scan() { let (store, held) = crate::journal::fixture::store("h13-price-consistent-scan"); let ledger = Ledger::default(); let resolved1 = br#"{"pools":{"fees":{"per_request":0,"per_session":0},"rate_card":{"m":{"input":1000}}}}"#; let resolved2 = br#"{"pools":{"fees":{"per_request":0,"per_session":0},"rate_card":{"m":{"input":2000}}}}"#; ledger.rated(resolved1, "boot"); let book1 = crate::journal::fixture::run(async { ledger.record_rates(&store).await.expect("record 1"); prices::read_cached(&store, None).await.expect("initial read") }); assert_eq!(book1.entries.len(), 1);
        let opening_key = book1.entries[0].key;
        // Materialize a real Author::Change entry (input: 2000), then remove it before the mid-scan test.
        ledger.rated(resolved2, "op"); let (change_ev, change_sv) = crate::journal::fixture::run(async { ledger.record_rates(&store).await.expect("record 2"); let b = prices::read_cached(&store, None).await.expect("two entries"); assert_eq!(b.entries.len(), 2); let ch_key = b.entries.iter().find(|e| e.key != opening_key).expect("change key").key; let mut k = lock(&held); let ns = k.rows.keys().next().map(|(n, _)| *n).unwrap_or([0; 16]); let mut ek = vec![b'E']; ek.extend_from_slice(&ch_key); let mut sk = vec![b'S']; sk.extend_from_slice(&ch_key); let ev = k.rows.remove(&(ns, ek)).expect("remove E");
            let sv = k.rows.remove(&(ns, sk)).expect("remove S"); (ev, sv) });
        // Force 1-row pages; on the continuation page (after opening E was consumed), inject the Author::Change entry
        // at key [0u8; 20] (strictly BEFORE opening_key so E||[0;20] is behind the consumed cursor while S||[0;20] is ahead).
        let back_key = [0u8; 20]; assert!(back_key < opening_key, "injected key must sort behind consumed opening entry"); let injected = Arc::new(AtomicBool::new(false)); let inj_cb = Arc::clone(&injected); { let mut k = lock(&held); k.page_cap = Some(1); k.stale_scans = 0; k.first_page_scans = 0; k.on_scan = Some(Box::new(move |st| { let ns = st.rows.keys().next().map(|(n, _)| *n).unwrap_or([0; 16]); let mut e_key = vec![b'E']; e_key.extend_from_slice(&back_key); let mut s_key = vec![b'S']; s_key.extend_from_slice(&back_key); st.rows.insert((ns, e_key), change_ev.clone()); st.rows.insert((ns, s_key), change_sv.clone());
                st.generation = st.generation.saturating_add(1); inj_cb.store(true, Ordering::Release); })); } let book2 = crate::journal::fixture::run(async { prices::read_cached(&store, None).await.expect("consistent retry must not report corrupt") }); assert!(injected.load(Ordering::Acquire), "mid-scan injection must have fired on continuation page"); { let k = lock(&held); assert!(k.stale_scans >= 1, "pinned continuation must have hit SCAN_STALE, got {}", k.stale_scans); assert!(k.first_page_scans >= 2, "stale continuation must have restarted from first page, got {}", k.first_page_scans); }
        assert_eq!(book2.entries.len(), 2, "retried consistent scan must see both entries"); assert!(book2.entries.iter().all(|e| !e.voided), "neither opening nor change entry may be voided"); let change_ver = format!("{}{}", prices::VERSION_PREFIX, prices::id(&back_key)); let card = book2.sheet(&change_ver, u64::MAX, instance_of("pools")).expect("recovered change entry must price"); assert_eq!(card.lane("m"), Some(&[("input".to_owned(), 2_000u128)][..]));
        let book3 = crate::journal::fixture::run(async { prices::read_cached(&store, Some(&book2)).await.expect("cached reuse") }); assert!(Arc::ptr_eq(&book2, &book3), "unchanged generation must reuse cached Book");
    }
    #[test]
    fn monetary_budget_reserves_expected_units_across_scoped_and_unscoped_holds() { let mut lim_exp = Limit::new(Metric::Budget, 1, Some(Per::Day)); lim_exp.member_set = Some("expensive".into()); let lim_all = Limit::new(Metric::Budget, 1, Some(Per::Day)); let ledger = Ledger::new( vec![( "llm".into(), RateCard { lanes: vec![("m-exp".into(), vec![("input".into(), 5_000_000)])], fee_minor: 0, session_fee_minor: 0, invalid_fees: false, }, )], vec![ Group { name: "scoped".into(), parent: None, limits: vec![lim_exp], }, Group { name: "unscoped".into(), parent: None, limits: vec![lim_all], }, ], ); ledger.set_expected(vec![("input".into(), 2)]); let mut h_exp = ledger.admit(Some("scoped"), true).expect("early hold"); h_exp.admit_member_set(Some("scoped"), "expensive", true).expect("first expensive hold (10M <= 10M)"); assert!(ledger.admit_for(Some("scoped"), Some("expensive"), true).is_err(), "concurrent expensive request must be refused while 10M expected usage is reserved"); drop(h_exp); let _h_exp2 = ledger.admit_for(Some("scoped"), Some("expensive"), true).expect("dropping hold releases reservation"); let h_all = ledger.admit(Some("unscoped"), true).expect("first unscoped hold reserves max 10M"); assert!(ledger.admit(Some("unscoped"), true).is_err(), "concurrent unscoped request must be refused while expected usage is held"); drop(h_all); let _h_all2 = ledger.admit(Some("unscoped"), true).expect("dropping unscoped hold frees budget"); }
    #[test]
    fn scoped_monetary_budget_isolates_candidate_member_sets() { let mut lim_exp = Limit::new(Metric::Budget, 1, Some(Per::Day)); lim_exp.member_set = Some("expensive".into()); let mut lim_cheap = Limit::new(Metric::Budget, 1, Some(Per::Day)); lim_cheap.member_set = Some("cheap".into()); let ledger = Ledger::new( vec![( "llm".into(), RateCard { lanes: vec![ ("m-exp".into(), vec![("input".into(), 5_000_000)]), ("m-cheap".into(), vec![("input".into(), 1_000_000)]), ], fee_minor: 0, session_fee_minor: 0, invalid_fees: false, }, )], vec![Group { name: "g".into(), parent: None, limits: vec![lim_exp, lim_cheap], }], ); ledger.set_expected(vec![("input".into(), 2)]); ledger.set_member_sets(vec![ ("expensive".into(), vec!["m-exp".into()]), ("cheap".into(), vec!["m-cheap".into()]), ]); let _h_exp = ledger.admit_for(Some("g"), Some("expensive"), true).expect("expensive fits once"); assert!(ledger.admit_for(Some("g"), Some("expensive"), true).is_err(), "second expensive hold blocked"); let _h_cheap = ledger.admit_for(Some("g"), Some("cheap"), true).expect("cheap set uses its own 2M lane estimate"); }
    }

    #[test]
    fn by_member_suppresses_zero_fee_row_and_keeps_positive_fee_row() {
        use busbar_plugin_sdk::json;
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
                    ..RateCard::default()
                },
            )],
            Vec::new(),
        );
        ledger.seal(Unit {
            arrived_ms: now_ms(),
            instance: "llm".into(),
            key: Some("vk_1".into()),
            member: Some("m1".into()),
            provider: Some("p1".into()),
            money: true,
            classes: vec![("input".into(), 1_000_000)],
            request_fees: Some(1),
            status: 200,
            ..Unit::default()
        });
        let usage = ledger.usage(&|_| None);
        let doc = json::parse_value(usage.as_bytes()).expect("usage json");
        let rows = doc
            .get("by_member")
            .and_then(|v| v.as_array())
            .expect("by_member array");
        assert!(
            rows.iter()
                .any(|r| r.get("member").and_then(|m| m.as_str()) == Some("m1")),
            "expected m1 row in by_member: {usage}"
        );
        assert!(
            rows.iter()
                .all(|r| r.get("member").and_then(|m| m.as_str()) != Some("")),
            "zero-cost fee lane must not create phantom empty by_member row: {usage}"
        );

        let fee_ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
                    fee_minor: 5,
                    ..RateCard::default()
                },
            )],
            Vec::new(),
        );
        fee_ledger.seal(Unit {
            arrived_ms: now_ms(),
            instance: "llm".into(),
            key: Some("vk_1".into()),
            member: Some("m1".into()),
            provider: Some("p1".into()),
            money: true,
            classes: vec![("input".into(), 1_000_000)],
            request_fees: Some(1),
            status: 200,
            ..Unit::default()
        });
        let fee_usage = fee_ledger.usage(&|_| None);
        let fee_doc = json::parse_value(fee_usage.as_bytes()).expect("fee usage json");
        let fee_rows = fee_doc
            .get("by_member")
            .and_then(|v| v.as_array())
            .expect("fee by_member array");
        let empty_row = fee_rows
            .iter()
            .find(|r| r.get("member").and_then(|m| m.as_str()) == Some(""))
            .expect("positive fee attribution must remain visible on empty-member lane");
        assert_eq!(
            empty_row.get("spend_micros").and_then(|v| v.as_u64()),
            Some(50_000),
            "expected 5 minor units = 50_000 micros on fee row: {fee_usage}"
        );
    }

    #[test]
    fn budget_dried_handles_fresh_and_zero_priced_sessions() {
        let group = Group {
            name: "g".into(),
            parent: None,
            limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))],
        };
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
                    ..RateCard::default()
                },
            )],
            vec![group.clone()],
        );
        let fresh = Unit {
            instance: "llm".into(),
            money: true,
            ..Unit::default()
        };
        assert!(!ledger.budget_dried(Some("g"), &fresh));
        let zero_fee = Unit {
            instance: "llm".into(),
            money: true,
            session_fees: 1,
            ..Unit::default()
        };
        assert!(!ledger.budget_dried(Some("g"), &zero_fee));
        let assigned_zero_fee = Unit {
            instance: "llm".into(),
            member: Some("unlisted-session".into()),
            money: true,
            session_fees: 1,
            ..Unit::default()
        };
        assert!(!ledger.budget_dried(Some("g"), &assigned_zero_fee));
        let unpriced = Unit {
            instance: "llm".into(),
            member: Some("unlisted-session".into()),
            money: true,
            classes: vec![("input".into(), 1_000_000)],
            ..Unit::default()
        };
        assert!(ledger.budget_dried(Some("g"), &unpriced));
        let fee_ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
                    session_fee_minor: 100,
                    ..RateCard::default()
                },
            )],
            vec![group],
        );
        assert!(fee_ledger.budget_dried(Some("g"), &zero_fee));
    }

    #[test]
    fn monetary_admission_refuses_unpriced_expected_class() {
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m1".into(), vec![("output".into(), 1_000)])],
                    ..RateCard::default()
                },
            )],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))],
            }],
        );
        ledger.set_expected(vec![("input".into(), 2)]);
        assert!(
            ledger.admit(Some("g"), true).is_err(),
            "monetary admission must refuse when an expected class is unpriced"
        );
    }

    #[test]
    fn monetary_admission_refuses_missing_cards_and_lanes_but_isolates_planes() {
        let g = || {
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))],
            }]
        };
        // Empty cards with positive expected usage must refuse as unpriced.
        let empty = Ledger::new(Vec::new(), g());
        empty.set_plane_expected(vec![("llm".into(), "input".into(), 1)]);
        let err = empty
            .admit_on(Some("g"), "llm", None, true)
            .expect_err("missing card must refuse");
        assert!(err.unpriced, "{err:?}");

        // Card with empty lanes and positive expected usage must refuse.
        let no_lanes = Ledger::new(vec![("llm".into(), RateCard::default())], g());
        no_lanes.set_plane_expected(vec![("llm".into(), "input".into(), 1)]);
        let err = no_lanes
            .admit_on(Some("g"), "llm", None, true)
            .expect_err("empty lanes must refuse");
        assert!(err.unpriced, "{err:?}");

        // Scoped candidate set matching no configured lane must refuse.
        let scoped = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
                    fee_minor: 0,
                    session_fee_minor: 0,
                    invalid_fees: false,
                },
            )],
            g(),
        );
        scoped.set_plane_expected(vec![("llm".into(), "input".into(), 1)]);
        scoped.set_plane_member_sets(vec![("llm".into(), "missing".into(), vec!["m2".into()])]);
        let err = scoped
            .admit_on(Some("g"), "llm", Some("missing"), true)
            .expect_err("unmatched candidate set must refuse");
        assert!(err.unpriced, "{err:?}");

        // Partially priced candidate set (m1 priced, m2 unpriced) must also refuse.
        scoped.set_plane_member_sets(vec![(
            "llm".into(),
            "partial".into(),
            vec!["m1".into(), "m2".into()],
        )]);
        let err = scoped
            .admit_on(Some("g"), "llm", Some("partial"), true)
            .expect_err("partially priced candidate set must refuse");
        assert!(err.unpriced, "{err:?}");

        // Multi-plane expected_units must NOT cause unrelated planes to refuse each other.
        let multi = Ledger::new(
            vec![
                (
                    "llm".into(),
                    RateCard {
                        lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
                        fee_minor: 0,
                        session_fee_minor: 0,
                        invalid_fees: false,
                    },
                ),
                (
                    "tools".into(),
                    RateCard {
                        lanes: vec![("t1".into(), vec![("tool_calls".into(), 1_000)])],
                        fee_minor: 0,
                        session_fee_minor: 0,
                        invalid_fees: false,
                    },
                ),
            ],
            g(),
        );
        multi.set_plane_expected(vec![
            ("llm".into(), "input".into(), 2),
            ("tools".into(), "tool_calls".into(), 1),
        ]);
        assert!(
            multi.admit_on(Some("g"), "llm", None, true).is_ok(),
            "llm admission must only check llm expected_units"
        );
        assert!(
            multi.admit_on(Some("g"), "tools", None, true).is_ok(),
            "tools admission must only check tools expected_units"
        );
        assert!(
            multi.admit(Some("g"), true).is_ok(),
            "unscoped multi-plane admission must match each plane to its own expected_units"
        );
    }

    #[test]
    fn historical_rate_card_retains_frozen_zero_class_after_declaration_removed() {
        use busbar_plugin_sdk::json;
        let yaml = concat!(
            "config_version: 1\n",
            "auth: {chain: [anonymous]}\n",
            "pools:\n",
            "  rate_card:\n",
            "    m1:\n",
            "      input_utok: 1\n",
            "      output_utok: 2\n",
        );
        let settled = busbar_config::load::read(yaml).expect("settles");
        let decl = &["input", "output", "search_units"];
        let card = settled.rate_card_with_declared("pools", true, decl);
        let resolved = busbar_config::Settled::serialize_rate_cards(&[("pools", &card)]);
        let (store, _) = crate::journal::fixture::store("hist-zero-declared");
        let inst = instance_of("pools");
        let ledger = Ledger::new(vec![(inst.into(), card)], Vec::new());
        ledger.declare(vec![(inst.into(), "search_units".into())]);
        ledger.rated(&resolved, "boot");
        let book = crate::journal::fixture::run(async {
            ledger.record_rates(&store).await.expect("record rates");
            prices::read_cached(&store, None).await.expect("read book")
        });
        assert_eq!(book.entries.len(), 1);
        let hist_sheet = book.entries[0]
            .rate_sheet(inst)
            .expect("historical sheet for llm");
        assert!(
            hist_sheet
                .lane("m1")
                .is_some_and(|l| l.iter().any(|(c, r)| c == "search_units" && *r == 0)),
            "historical sheet must retain frozen zero class"
        );
        ledger.seal(Unit {
            arrived_ms: now_ms(),
            instance: inst.into(),
            key: Some("vk_1".into()),
            member: Some("m1".into()),
            provider: Some("p1".into()),
            money: true,
            classes: vec![
                ("input".into(), 1_000_000),
                ("search_units".into(), 500_000),
            ],
            status: 200,
            ..Unit::default()
        });
        // Removing live declarations and cards must not break historical pricing.
        ledger.declare(Vec::new());
        ledger.recard(Vec::new(), Vec::new(), Vec::new());
        let usage = ledger.usage(&|_| None);
        let doc = json::parse_value(usage.as_bytes()).expect("historical usage json");
        assert_eq!(
            doc.get("total")
                .and_then(|t| t.get("spend_micros"))
                .and_then(|v| v.as_u64()),
            Some(1),
            "expected spend_micros == 1: {usage}"
        );
        assert!(
            doc.get("total")
                .and_then(|t| t.get("classes"))
                .and_then(|c| c.get("search_units"))
                .is_some(),
            "expected search_units in classes: {usage}"
        );
    }

    #[test]
    fn historical_zero_only_fee_sheet_is_preserved() {
        let settled = busbar_config::load::read("config_version: 1\nauth: {chain: [anonymous]}\n")
            .expect("settles");
        let resolved = settled.rate_card_bytes(&["pools"]);
        let stored = prices::stored_sheet(&resolved).expect("zero-only fee sheet must store");
        let decoded = prices::sheet_of(&stored, instance_of("pools"))
            .expect("zero-only fee sheet must survive historical storage");
        assert!(decoded.lanes.is_empty());
        assert_eq!(decoded.fee_minor, 0);
        assert_eq!(decoded.session_fee_minor, 0);
    }
    #[test]
    fn invalid_authored_session_fee_exhausts_budget_and_refuses_admission() {
        let yaml = concat!(
            "config_version: 1\n",
            "auth: {chain: [anonymous]}\n",
            "pools:\n",
            "  rate_card:\n",
            "    m1:\n",
            "      units: {input: 1}\n",
            "  fees: {per_session: -1}\n",
        );
        let settled = busbar_config::load::read(yaml).expect("settles");
        let card = settled.rate_card_with_declared("pools", false, &["input"]);
        let resolved = busbar_config::Settled::serialize_rate_cards(&[("pools", &card)]);
        assert!(
            prices::stored_sheet(&resolved).is_none(),
            "invalid fee card must fail historical serialization"
        );
        let ledger = Ledger::new(
            vec![("pools".into(), card)],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))],
            }],
        );
        let zero_fee = Unit {
            instance: "pools".into(),
            money: true,
            session_fees: 1,
            ..Unit::default()
        };
        assert!(
            ledger.budget_dried(Some("g"), &zero_fee),
            "invalid authored per_session fee must not pass as free"
        );
        let err = ledger
            .admit(Some("g"), true)
            .expect_err("monetary admission must refuse when rate card has invalid authored fees");
        assert!(err.unpriced, "{err:?}");
    }

    #[test]
    fn fallback_reprice_enforces_budget_and_unpriced_and_adjusts_hold() {
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![
                        ("m-cheap".into(), vec![("input".into(), 10_000_000)]),
                        ("m-mid".into(), vec![("input".into(), 20_000_000)]),
                        ("m-expensive".into(), vec![("input".into(), 100_000_000)]),
                    ],
                    fee_minor: 0,
                    session_fee_minor: 0,
                    invalid_fees: false,
                },
            )],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 2, Some(Per::Day))],
            }],
        );
        ledger.set_plane_expected(vec![("llm".into(), "input".into(), 1)]);
        ledger.set_plane_member_sets(vec![
            ("llm".into(), "cheap".into(), vec!["m-cheap".into()]),
            ("llm".into(), "mid".into(), vec!["m-mid".into()]),
            ("llm".into(), "expensive".into(), vec!["m-expensive".into()]),
            ("llm".into(), "unpriced".into(), vec!["m-missing".into()]),
        ]);
        let scope = (Some("g"), Some("llm"), Some("cheap"));
        let mut h = ledger
            .admit_on(Some("g"), "llm", Some("cheap"), true)
            .expect("1c primary fits in 2c budget");
        let over = h
            .reprice_for_fallback(scope, "expensive", None, None, true)
            .expect_err("10c fallback must exceed 2c budget");
        assert!(!over.unpriced, "expected budget refusal, got {over:?}");
        let unp = h
            .reprice_for_fallback(scope, "unpriced", None, None, true)
            .expect_err("unpriced fallback must be refused");
        assert!(unp.unpriced, "{unp:?}");
        h.reprice_for_fallback(scope, "mid", None, None, true)
            .expect("2c fallback fits in 2c budget");
        assert!(
            ledger
                .admit_on(Some("g"), "llm", Some("cheap"), true)
                .is_err(),
            "topped-up 2c hold must block concurrent 1c admission"
        );
        // Downgrading fallback back to 1c releases excess 1c hold so concurrent 1c fits.
        h.reprice_for_fallback(scope, "cheap", None, None, true)
            .expect("1c fallback releases excess hold");
        let _h2 = ledger
            .admit_on(Some("g"), "llm", Some("cheap"), true)
            .expect("released 1c headroom admits concurrent 1c request");
        ledger.seal(Unit {
            arrived_ms: now_ms(),
            instance: "llm".into(),
            key: Some("vk_exhaust".into()),
            group: Some("g".into()),
            member: Some("m-mid".into()),
            money: true,
            classes: vec![("input".into(), MICROS as u64)],
            status: 200,
            ..Unit::default()
        });
        let exhausted = h
            .reprice_for_fallback(scope, "cheap", None, None, true)
            .expect_err(
            "equal-priced fallback must refuse once budget is exhausted by concurrent settlement",
        );
        assert!(!exhausted.unpriced, "{exhausted:?}");
    }

    #[test]
    fn expected_per_session_fee_reserves_session_fee_minor_not_lane_class() {
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m1".into(), vec![("input".into(), 1_000)])],
                    fee_minor: 0,
                    session_fee_minor: 25,
                    invalid_fees: false,
                },
            )],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 25, Some(Per::Day))],
            }],
        );
        ledger.set_plane_expected(vec![("llm".into(), "per_session".into(), 1)]);
        let h1 = ledger
            .admit_on(Some("g"), "llm", None, true)
            .expect("expected per_session=1 must reserve 25c from session_fee_minor");
        assert!(
            ledger.admit_on(Some("g"), "llm", None, true).is_err(),
            "second concurrent 25c session hold must be blocked by 25c budget"
        );
        drop(h1);
    }

    #[test]
    fn missing_rate_card_refuses_monetary_admission_without_positive_estimates_and_after_usage() {
        let ledger = Ledger::new(
            Vec::new(),
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 10, Some(Per::Day))],
            }],
        );
        let err_absent = ledger
            .admit_on(Some("g"), "llm", None, true)
            .expect_err("missing rate card with absent expected_units must refuse");
        assert!(err_absent.unpriced, "{err_absent:?}");
        ledger.set_plane_expected(vec![("llm".into(), "input".into(), 0)]);
        let err_zero = ledger
            .admit_on(Some("g"), "llm", None, true)
            .expect_err("missing rate card with zero expected_units must refuse");
        assert!(err_zero.unpriced, "{err_zero:?}");
        ledger.seal(Unit {
            arrived_ms: now_ms(),
            instance: "llm".into(),
            key: Some("vk_1".into()),
            group: Some("g".into()),
            member: Some("m1".into()),
            money: true,
            classes: vec![("input".into(), MICROS as u64)],
            status: 200,
            ..Unit::default()
        });
        let err_after = ledger
            .admit_on(Some("g"), "llm", None, true)
            .expect_err("second admission after unpriced usage must refuse");
        assert!(err_after.unpriced, "{err_after:?}");
    }

    #[test]
    fn direct_member_admission_ignores_unrelated_unpriced_and_expensive_lanes() {
        let ledger = Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![
                        ("m-ok".into(), vec![("input".into(), 5_000_000)]),
                        ("m-expensive".into(), vec![("input".into(), 50_000_000)]),
                        ("m-partial".into(), vec![]),
                    ],
                    fee_minor: 0,
                    session_fee_minor: 0,
                    invalid_fees: false,
                },
            )],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 1, Some(Per::Day))],
            }],
        );
        ledger.set_plane_expected(vec![("llm".into(), "input".into(), 1)]);
        let _h = ledger
            .admit_with_candidates(
                (Some("g"), Some("llm"), None),
                Some(&["m-ok"]),
                None,
                true,
                0,
            )
            .expect("direct member must be priced solely on its own lane");
        let err_unp = ledger
            .admit_with_candidates(
                (Some("g"), Some("llm"), None),
                Some(&["m-partial"]),
                None,
                true,
                0,
            )
            .expect_err("direct member missing expected class must still refuse");
        assert!(err_unp.unpriced, "{err_unp:?}");
    }

    #[test]
    fn atomic_pricing_reload_prevents_torn_rate_and_expected_generations() {
        let (store, _) = crate::journal::fixture::store("m3-atomic-reload-barrier");
        let card_v1 = RateCard {
            lanes: vec![("m1".into(), vec![("input".into(), 10_000_000)])],
            fee_minor: 0,
            session_fee_minor: 0,
            invalid_fees: false,
        };
        let card_v2 = RateCard {
            lanes: vec![("m1".into(), vec![("input".into(), 5_000_000)])],
            fee_minor: 0,
            session_fee_minor: 0,
            invalid_fees: false,
        };
        let res1 = busbar_config::Settled::serialize_rate_cards(&[("pools", &card_v1)]);
        let res2 = busbar_config::Settled::serialize_rate_cards(&[("pools", &card_v2)]);
        let ledger = Arc::new(Ledger::new(
            vec![("llm".into(), card_v1.clone())],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 1, Some(Per::Day))],
            }],
        ));
        ledger.rated(&res1, "boot");
        let book1 = crate::journal::fixture::run(async {
            ledger.record_rates(&store).await.expect("record v1");
            prices::read_cached(&store, None).await.expect("read v1")
        });
        ledger.publish_prices(book1);
        ledger.set_plane_expected(vec![("llm".into(), "input".into(), 1)]);
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let stop = Arc::new(AtomicBool::new(false));
        let l_rel = Arc::clone(&ledger);
        let s_rel = Arc::clone(&stop);
        let b_rel = Arc::clone(&barrier);
        let reloader = std::thread::spawn(move || {
            b_rel.wait();
            for i in 0..400u32 {
                if i % 2 == 0 {
                    l_rel.apply_pricing_snapshot(
                        PricingUpdate {
                            cards: vec![("llm".into(), card_v2.clone())],
                            sums: Vec::new(),
                            attributes: Vec::new(),
                            things: Vec::new(),
                            expected: vec![("llm".into(), "input".into(), 2)],
                            set_members: Vec::new(),
                        },
                        &res2,
                        "reload",
                    );
                } else {
                    l_rel.apply_pricing_snapshot(
                        PricingUpdate {
                            cards: vec![("llm".into(), card_v1.clone())],
                            sums: Vec::new(),
                            attributes: Vec::new(),
                            things: Vec::new(),
                            expected: vec![("llm".into(), "input".into(), 1)],
                            set_members: Vec::new(),
                        },
                        &res1,
                        "reload",
                    );
                }
            }
            s_rel.store(true, Ordering::Release);
        });
        barrier.wait();
        let mut admits = 0u32;
        while !stop.load(Ordering::Acquire) || admits < 10 {
            let h1 = ledger
                .admit_on(Some("g"), "llm", None, true)
                .expect("single 1c hold must fit");
            assert!(
                ledger.admit_on(Some("g"), "llm", None, true).is_err(),
                "concurrent 1c hold must never slip past 1c budget during atomic pricing reload"
            );
            drop(h1);
            let _ = ledger.usage(&|_| None);
            admits += 1;
        }
        reloader.join().expect("reloader thread");
        assert!(admits >= 10);
    }

    #[test]
    fn budget_dried_uses_arrival_time_rate_card_across_pricing_reloads() {
        let (store, _) = crate::journal::fixture::store("m5-budget-dried-arrival");
        let inst = instance_of("pools");
        let card_v1 = RateCard {
            lanes: vec![("m1".into(), vec![("input".into(), 10_000_000)])],
            fee_minor: 0,
            session_fee_minor: 0,
            invalid_fees: false,
        };
        let card_v2_cheap = RateCard {
            lanes: vec![("m1".into(), vec![("input".into(), 100_000)])],
            fee_minor: 0,
            session_fee_minor: 0,
            invalid_fees: false,
        };
        let res1 = busbar_config::Settled::serialize_rate_cards(&[("pools", &card_v1)]);
        let res2 = busbar_config::Settled::serialize_rate_cards(&[("pools", &card_v2_cheap)]);
        let ledger = Ledger::new(
            vec![(inst.into(), card_v1.clone())],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 1, Some(Per::Day))],
            }],
        );
        ledger.rated(&res1, "boot");
        let book1 = crate::journal::fixture::run(async {
            ledger.record_rates(&store).await.expect("record v1");
            prices::read_cached(&store, None).await.expect("read v1")
        });
        ledger.publish_prices(book1);
        let arrived_under_v1 = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        // Reload drops current rate 100x (from 1c/unit to 0.01c/unit).
        ledger.apply_pricing_snapshot(
            PricingUpdate {
                cards: vec![(inst.into(), card_v2_cheap)],
                sums: Vec::new(),
                attributes: Vec::new(),
                things: Vec::new(),
                expected: Vec::new(),
                set_members: Vec::new(),
            },
            &res2,
            "reload",
        );
        let active = Unit {
            arrived_ms: arrived_under_v1,
            instance: inst.into(),
            group: Some("g".into()),
            member: Some("m1".into()),
            money: true,
            classes: vec![("input".into(), MICROS as u64)],
            status: 200,
            ..Unit::default()
        };
        // Active unit arrived under v1 (1c/unit >= 1c budget) so budget_dried stays exhausted despite cheaper v2.
        assert!(
            ledger.budget_dried(Some("g"), &active),
            "budget_dried must price active unit at arrival-time v1 rate"
        );
    }

    #[test]
    fn sharded_intake_and_atomic_plane_slots_preserve_bounds_and_drain() {
        let (store, _held) = crate::journal::fixture::store("a4a-sharded-intake-slots");
        let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
        assert_eq!(
            ledger.intake.0.len(),
            busbar_host::carriers::workers().max(1),
            "intake shards must match workers()"
        );
        assert!(!ledger.journal_has_store());
        ledger.attach_journal_store(store).expect("attach");
        assert!(ledger.journal_has_store());
        ledger.notary_live.store(true, Ordering::Release);

        // Anonymous admit skips route.charges clone and holds no plane slot until a row is emitted.
        let charges = ["input".to_owned()];
        let hold = ledger
            .admit_for_route(
                (None, Some("llm"), None),
                None,
                None,
                (false, false),
                Some(&charges),
                0,
            )
            .expect("anon admit");
        assert!(hold.charges.is_none());
        drop(hold);
        assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 0);
        assert_eq!(ledger.try_reserve_plane_row(), Ok(true));
        let held_slots = 1;
        assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 1);

        // Sealing a normal unit with 0 plane_audits releases the reserved slot without locking plane_audit.0.
        ledger.seal_with_slots(
            Unit {
                instance: "llm".into(),
                status: 200,
                arrived_ms: now_ms(),
                request_id: 1,
                ..Unit::default()
            },
            held_slots,
        );
        assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 0);
        assert_eq!(ledger.intake_len.load(Ordering::Acquire), 1);

        // Multi-threaded intake across shards shares one global intake_len and drains via verify().
        let threads: Vec<_> = (0..4u64)
            .map(|tid| {
                let l = Arc::clone(&ledger);
                std::thread::spawn(move || {
                    for i in 0..8u64 {
                        l.seal(Unit {
                            instance: "llm".into(),
                            status: 200,
                            arrived_ms: now_ms(),
                            request_id: 100 + tid * 10 + i,
                            ..Unit::default()
                        });
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("seal thread");
        }
        assert_eq!(ledger.intake_len.load(Ordering::Acquire), 33);
        let verified = ledger.verify();
        assert!(verified.contains(r#""identity_holds":true"#), "{verified}");
        assert!(!verified.contains("audit line "), "{verified}");
        assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
        assert_eq!(ledger.state().seq, 33);

        // Plane audit slot cap enforces PLANE_ROWS_MAX and returns to 0 after drain.
        for _ in 0..PLANE_ROWS_MAX {
            assert_eq!(ledger.try_reserve_plane_row(), Ok(true));
        }
        assert_eq!(ledger.try_reserve_plane_row(), Err(()));
        assert!(ledger.admit(None, false).is_err());
        ledger.release_plane_slots(PLANE_ROWS_MAX);
        assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 0);

        let mut h2 = ledger.admit(None, false).expect("admit after release");
        let s2 = h2.take_plane_reserved();
        drop(h2);
        ledger.seal_with_slots(
            Unit {
                instance: "plane-a".into(),
                status: 200,
                arrived_ms: now_ms(),
                request_id: 999,
                plane_audits: vec![(
                    busbar_plugin_sdk::plane::AUDIT_APPLIED,
                    "plane.ok".into(),
                    "res-1".into(),
                )],
                ..Unit::default()
            },
            s2,
        );
        assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 1);
        crate::journal::fixture::run(ledger.drain_intake());
        assert_eq!(ledger.plane_audit.2.load(Ordering::Acquire), 0);
        assert!(ledger.plane_rows_drained());
    }

    impl Ledger {
        pub(crate) fn set_notary_live_for_test(&self, live: bool) {
            self.notary_live.store(live, Ordering::Release);
        }
    }

    #[test]
    fn drain_intake_drains_over_256_plane_audit_rows_in_one_tick() {
        let (store, _held) = crate::journal::fixture::store("plane-audit-batch-drain");
        let ledger = Ledger::new(Vec::new(), Vec::new());
        ledger.attach_journal_store(store).expect("attach");
        ledger.notary_live.store(true, Ordering::Release);
        for i in 0..300u64 {
            ledger.seal(Unit {
                instance: "plane-mcp".into(),
                status: 200,
                arrived_ms: now_ms(),
                request_id: i + 1,
                plane_audits: vec![(
                    busbar_plugin_sdk::plane::AUDIT_APPLIED,
                    "tools/call".into(),
                    format!("tool-{i}"),
                )],
                ..Unit::default()
            });
        }
        crate::journal::fixture::run(ledger.drain_intake());
        assert!(
            ledger.plane_rows_drained(),
            "one notary drain tick must drain >256 queued plane audit rows"
        );
        assert_eq!(
            ledger.audit_from("", 0, 400).expect("audit_from").len(),
            300
        );
        let verified = ledger.verify();
        assert!(verified.contains(r#""identity_holds":true"#), "{verified}");
        assert!(verified.contains(r#""discrepancies":0"#), "{verified}");
    }

    #[test]
    fn r2_intake_blocks_bound_capacity_spares_and_preserve_all_records() {
        for count in [255usize, 256, 257, 511, 512, 513, 4095, 4096, 4097] {
            let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
            ledger.notary_live.store(true, Ordering::Release);
            for i in 0..count {
                ledger.seal(Unit {
                    instance: "llm".into(),
                    status: 200,
                    arrived_ms: now_ms(),
                    request_id: (i + 1) as u64,
                    ..Unit::default()
                });
            }
            ledger.flush_intake();
            assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
            assert_eq!(
                ledger.state().seq,
                count as u64,
                "count={count} zero dropped"
            );
            for shard in &ledger.intake.0 {
                let q = lock(&shard.0);
                assert!(q.blocks.is_empty());
                assert!(q.spares.len() <= INTAKE_SPARE_BLOCKS);
                for spare in &q.spares {
                    assert_eq!(spare.capacity(), INTAKE_BLOCK_CAP);
                }
            }
            let bufs = lock(&ledger.intake_drain);
            assert!(bufs.prepared.capacity() <= INTAKE_BLOCK_CAP);
        }

        // Concurrent producers crossing INTAKE_MAX with inline sealing must lose zero records.
        let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
        ledger.notary_live.store(true, Ordering::Release);
        let threads = 4usize;
        let per_thread = 1100usize;
        std::thread::scope(|s| {
            for t in 0..threads {
                let l = Arc::clone(&ledger);
                s.spawn(move || {
                    for i in 0..per_thread {
                        l.seal(Unit {
                            instance: "llm".into(),
                            status: 200,
                            arrived_ms: now_ms(),
                            request_id: (t * per_thread + i + 1) as u64,
                            ..Unit::default()
                        });
                    }
                });
            }
        });
        ledger.flush_intake();
        assert_eq!(ledger.state().seq, (threads * per_thread) as u64);
        assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
        for shard in &ledger.intake.0 {
            assert!(lock(&shard.0).spares.len() <= INTAKE_SPARE_BLOCKS);
        }
    }
}

#[cfg(test)]
#[path = "audit/drain_tests.rs"]
mod drain_tests;
