// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Audit and money (RC3-DESIGN §1.6 steps 7 and 10, design-M4): Admit's group limits (a key's group and its
//! ancestors: `requests` counted at admission, `concurrent` held until the unit ends, `budget` judged on the settled
//! spend of a route that moves money), and the unit record every exchange seals when it ends: its plane instance
//! and lane, its caller, its status and delivery, the usage the plane's LEDGER rows stated (the latest row of a
//! class stands) and its price on the plane's rate sheet. The records are held in memory for the process's life
//! (the memory store's lifetime), newest last, and read by the admin API's `/records`, `/usage` and
//! `/keys/{id}/usage` in rc1's shapes.

use crate::trust::now_ms;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard};

use busbar_config::{Group, Limit, Metric, Per, RateCard};
use busbar_errors::quote;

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
pub use journal::{audit_position, audit_position_for, has_live_peers_sync, AdminRow, StreamPage};
pub(crate) use money::bucket_id;
pub use prices::{Amended, Correction};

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

/// The most records held; the oldest goes first.
const RECORDS_MAX: usize = 2_048;
/// Maximum units queued on the request path before backpressure flushes the batch.
const INTAKE_MAX: usize = 32_768;
/// rc1's `/records` page size, by default and at most.
const LIMIT_DEFAULT: usize = 200;
const LIMIT_MAX: usize = 1000;
/// Nano-units of the cost unit in one minor unit (a fee, a budget).
const NANOS_PER_MINOR: u128 = 10_000_000;
/// Micro-units of a usage count in one unit.
const MICROS: u128 = 1_000_000;
const DAY_S: u64 = 86_400;
/// The deepest group chain walked.
const CHAIN_MAX: usize = 32;
/// rc1's record schema.
const SCHEMA: &str = "busbar.unit_record.v1";
/// The instance an admin unit is sealed under.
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
}

/// The instance name for the plane whose root term is `term` (the plane's key: the lane's prefix).
pub fn instance_of(term: &str) -> &str {
    if let Some(names) = PLANE_NAMES.get() {
        let hit = names.iter().find_map(|&(r, n)| (r == term).then_some(n));
        return hit.unwrap_or(term);
    }
    use crate::frozen_customer_text as f;
    match term {
        t if t == f::LEGACY_TERM => f::LEGACY_INSTANCE,
        t if t == f::LEGACY_TERM_B => f::LEGACY_INSTANCE_B,
        t if t == f::LEGACY_TERM_C => f::LEGACY_INSTANCE_C,
        t if t == f::LEGACY_TERM_D => f::LEGACY_INSTANCE_D,
        _ => term,
    }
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
    pub instance: String,
    /// The member the walk reached, when it walked.
    pub member: Option<String>,
    pub provider: Option<String>,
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
    pub classes: Vec<(String, u64)>,
    /// Session fee units reported via `per_session` (`fees.per_session`), never stored in `classes`.
    pub session_fees: u32,
    /// Per-request fee units reported via `per_request`, never stored in `classes`.
    pub request_fees: Option<u32>,
    /// Hook name when refused by a hook gate (`reason.hook`).
    pub hook: Option<String>,
    pub attempts: u32,
    /// The member set the request named, as admitted (rc1's named walk member), when it named one.
    pub named: Option<String>,
    /// The record attributes its plane declared, as sealed: `(name, value)`.
    pub attributes: Vec<(String, String)>,
    /// Plane-emitted `AUDIT` / `LEDGER_UNREAD` rows: `(verdict, action, resource)`.
    pub plane_audits: Vec<(u32, String, String)>,
    /// Optional entry span name declared by the plane (`D_HEAD_SPAN` / `D_ROUTE_SPAN`).
    pub entry_span: Option<String>,
    /// Optional ingress protocol label for metrics and spans.
    pub ingress_protocol: Option<String>,
    /// Plane-declared `FK_LABEL` facts stated during the exchange (`(name, value)`).
    pub labels: Vec<(String, String)>,
}

impl Unit {
    /// The class `thing`'s total is now `micros` (the latest row stands).
    pub fn ledger(&mut self, thing: &str, micros: u64) {
        if thing == "per_session" {
            self.session_fees = u32::try_from(micros / 1_000_000).unwrap_or(u32::MAX);
            return;
        }
        if thing == "per_request" {
            self.request_fees = Some(u32::try_from(micros / 1_000_000).unwrap_or(u32::MAX));
            return;
        }
        if micros == 0 {
            self.classes.retain(|(class, _)| class != thing);
            return;
        }
        match self.classes.iter_mut().find(|(class, _)| class == thing) {
            Some((_, total)) => *total = micros,
            None => self.classes.push((thing.to_owned(), micros)),
        }
    }
}

/// One sealed unit: its position, its fee count and its price (each class's cost and the total, in nano-units;
/// `None` when the sheet does not price it).
#[derive(Debug)]
struct Sealed {
    seq: u64,
    unit: Unit,
    fee_count: u32,
    costs: Option<(Vec<u128>, u128)>,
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
    pub name: String,
    pub served: bool,
}

/// Why Admit refused a unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub metric: Metric,
    /// rc1's words, naming the bucket (`group 'bob': requests per minute`).
    pub text: String,
    /// The whole seconds to the window's roll (`Retry-After`); `None` for a window that never rolls.
    pub retry_s: Option<u64>,
    /// The group or an ancestor is frozen (`enabled: false`): refused 403, whatever its limits.
    pub disabled: bool,
    /// Money cannot be committed (rc1's money latch, BUSBAR-2060): refused 503 `durability_unavailable`.
    pub stalled: bool,
    /// Unit-denominated budget (`budget: N, of: <unit>, per: <window>`): refused 402 (IF §12.15).
    pub unit_budget: bool,
}

type StreamRows = Vec<(u64, String, String)>;
type UsagePrices<'a> = (
    &'a prices::Book,
    Option<&'a prices::Book>,
    &'a [prices::Entry],
    &'a [(String, RateCard)],
);
type Reconciliation = (Vec<String>, Vec<String>);
type ArrivalPrice = (u32, Option<(Vec<u128>, u128)>, Option<String>);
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

const PLANE_ROWS_MAX: usize = 4096;

/// Single-mutex accounting for queued, intake, in-flight, and reserved plane audit rows.
#[derive(Debug, Default)]
struct PlaneAuditQueue {
    queued: Vec<PlaneRow>,
    pending_intake_rows: usize,
    in_flight_rows: usize,
    active_drains: usize,
    reserved_slots: usize,
    unpersisted_overflow: usize,
    drained_notify: Arc<tokio::sync::Notify>,
}

impl PlaneAuditQueue {
    impl_one! {
        fn accounted(&self) -> usize { self.queued.len().saturating_add(self.pending_intake_rows).saturating_add(self.in_flight_rows).saturating_add(self.reserved_slots) }
    }
}

#[derive(Debug, Clone)]
struct SealedMeta {
    rate_ver: Option<String>,
    era_ver: Option<String>,
    era_wall: u64,
    chain_seq: u64,
    hash: String,
}

struct PlaneDrainGuard<'a> {
    queue: &'a (Mutex<PlaneAuditQueue>, std::sync::Condvar),
    rows: Vec<PlaneRow>,
    done: usize,
}

impl Drop for PlaneDrainGuard<'_> {
    impl_one! { fn drop(&mut self) { let notify = { let mut q = lock(&self.queue.0); q.in_flight_rows = q.in_flight_rows.saturating_sub(self.rows.len()); q.active_drains = q.active_drains.saturating_sub(1); if self.done < self.rows.len() { let rem = &self.rows[self.done..]; let keep = rem.len().min(PLANE_ROWS_MAX.saturating_sub(q.queued.len())); let drop_n = rem.len() - keep; if keep > 0 { let mut combined = Vec::with_capacity(keep + q.queued.len()); combined.extend_from_slice(&rem[..keep]); combined.append(&mut q.queued); q.queued = combined; } let has_drop = drop_n > 0; if has_drop { q.unpersisted_overflow = q.unpersisted_overflow.saturating_add(drop_n); eprintln!(" WARN busbar: plane audit overflow capacity exceeded; {drop_n} row(s) unpersisted"); } } Arc::clone(&q.drained_notify) }; self.queue.1.notify_all(); notify.notify_waiters(); } }
}

/// The counters the limits read.
#[derive(Debug, Default)]
struct State {
    seq: u64,
    sealed: VecDeque<Arc<Sealed>>,
    /// Immutable seal-time rate, era, and admitted chain metadata indexed by `sealed.seq`.
    sealed_meta: BTreeMap<u64, SealedMeta>,
    /// Oldest day whose own-node rows were evicted from `live_meter` (`0` = none evicted yet).
    evicted_before_day: u64,
    /// True while a money commit affecting evicted historical days is in flight or unresolved (P2-H12).
    money_committing: bool,
    /// Bumped on every money commit/eviction state change so historical usage reads detect transitions (RH15).
    money_commit_epoch: u64,
    /// Last epoch second when expired `live_use` windows were pruned.
    last_use_prune: u64,
    /// Each `requests` limit's window start and count, keyed by stable enforcement bucket id.
    admitted: BTreeMap<String, (u64, u128)>,
    /// Each group (or scoped group) concurrent requests in flight.
    inflight: BTreeMap<String, u128>,
    /// In-flight unit/money budget reservations keyed by stable bucket + unit id.
    reserved: BTreeMap<String, (u64, u128)>,
    /// The audit chain every sealed unit links a line to.
    chain: chain::Chain,
    /// The amendment chain: every content access by a hook or an export.
    amendments: amend::Amendments,
    /// The ledger cells sealed since the money writer last took them (their unsaved stamp is the latch's).
    pending: BTreeMap<money::Row, i128>,
    /// Every metering cell this process sealed, committed or not (summed with `past` for `/usage`).
    live_meter: BTreeMap<money::Cell, u128>,
    /// Every budget cell this process sealed, indexed by `(bucket, window)` for O(1) limit checks.
    live_use: UseIndex,
    /// Every node's committed metering totals as boot read them (rc1's hydrate).
    past: BTreeMap<money::Cell, u128>,
    /// Every node's committed usage of the budget windows current at boot, indexed by `(bucket, window)`.
    budgets: UseIndex,
    /// Cached metric series handles for `seal_batch` (bounded to avoid unbounded cardinality growth).
    metric_counters: Vec<(
        String,
        String,
        String,
        &'static str,
        crate::metrics::SeriesHandle,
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
}

/// The node's money and audit: the rate cards, the group limits and the sealed units.
#[derive(Debug, Default)]
pub struct Ledger {
    /// Each plane instance's rate sheet.
    cards: RwLock<Vec<(String, RateCard)>>,
    /// True when any plane instance has a non-empty rate sheet (lock-free fast path for [`Ledger::unpriced`]).
    has_cards: AtomicBool,
    /// The sums the opened planes declared.
    sums: RwLock<Vec<UnitSum>>,
    /// The record attributes the opened planes declared.
    attributes: RwLock<Vec<Attribute>>,
    /// The ledger things (classes) each opened plane states, by its instance.
    things: RwLock<Vec<(String, String)>>,
    /// Per-call unit estimates (`expected_units`) configured across planes.
    expected: RwLock<Vec<(String, u64)>>,
    /// Candidate member names indexed by `member_set` name for monetary expected-usage holds.
    set_members: RwLock<Vec<(String, Vec<String>)>>,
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
    /// Active plane instances currently configured on the node (`None` when unregistered in unit tests; P2-L1).
    active_instances: RwLock<Option<Vec<String>>>,
    /// Answered once the notary and money writer finish shutdown draining (P2-H7).
    drained: Mutex<Option<std::sync::mpsc::Receiver<Result<(), String>>>>,
    /// Units queued on the request path awaiting batched linking and sealing `(unit, linked_ms, accounted_plane_rows)`.
    intake: Mutex<Vec<(Unit, u64, usize)>>,
    /// Unified queue + active-drain + admission-reservation accounting for plane audit rows (P2-H8 + P2-M13).
    plane_audit: (Mutex<PlaneAuditQueue>, std::sync::Condvar),
    /// Count of units currently waiting in `intake`.
    intake_len: AtomicUsize,
    /// True while a drain is committing an intake batch into `state`.
    intake_draining: AtomicBool,
    /// Serializes `flush_intake` so readers wait for any in-flight batch commit.
    intake_drain: Mutex<()>,
    /// True while `busbar-notary` is running and draining `intake`.
    notary_live: AtomicBool,
    /// True when `rated` or `staged` has pending price-history work for `money_task`.
    rates_dirty: AtomicBool,
    /// Money's stall latch (BUSBAR-2060).
    latch: money::Latch,
    /// Set once the money writer enters terminal stop so money-bearing admission refuses immediately.
    money_terminal: AtomicBool,
    /// The rate-sheet price history as last read (rc1's `busbar.prices1`), shared as an immutable `Arc` (M20).
    prices: RwLock<Arc<prices::Book>>,
    /// Last observed price-history corruption error (`Some` refuses affected accounting reads).
    prices_error: RwLock<Option<String>>,
    rated: Mutex<Option<(Vec<u8>, String)>>,
    /// The entries this node resolved and has not activated yet, oldest first (rc1's own pending entries): units sealed
    /// from a swap on carry the newest one's era.
    staged: Mutex<Vec<prices::Entry>>,
    /// Optional non-blocking `STREAM_AUDIT` sink (`ExportHub`), lock-free on hot path.
    audit_sink: arc_swap::ArcSwapOption<crate::export::AuditSink>,
    /// Optional telemetry export hub (`STREAM_LOGS` / `STREAM_TRACES`), lock-free on hot path.
    exports: arc_swap::ArcSwapOption<crate::export::ExportHub>,
    /// This boot's entry-key random and counter.
    entries: ([u8; 8], std::sync::atomic::AtomicU32),
    /// Wakes `GET /records?wait=...` long-pollers when a unit is sealed.
    records_notify: tokio::sync::Notify,
}

/// A unit's place under its groups' `concurrent` limits, given back when dropped.
#[derive(Debug)]
pub struct Hold<'l> {
    ledger: &'l Ledger,
    held: Vec<String>,
    reserved: Vec<(String, u64, u128)>,
    admitted: Vec<(String, u64)>,
    plane_reserved: usize,
}

impl Hold<'_> {
    impl_one! {
        /// Completes member-set-scoped admission onto an existing early hold once the canonical member set resolves (M2).
        pub fn admit_member_set(&mut self, group: Option<&str>, member_set: &str, money: bool) -> Result<(), Refused> {
            self.ledger.admit_scoped_into(self, group, member_set, money)
        }
        /// Refunds request-count admissions when a hook gate vetoes the unit before money moves.
        pub fn refund(&mut self) { if self.admitted.is_empty() { return; } let mut state = self.ledger.state(); for (key, start) in self.admitted.drain(..) { if let Some((since, count)) = state.admitted.get_mut(&key) { if *since == start { *count = count.saturating_sub(1); } } } }
        /// Transfers the initial plane-audit reservation slot out of this hold so the producer consumes it for its first row.
        pub(crate) fn take_plane_reserved(&mut self) -> usize { std::mem::take(&mut self.plane_reserved) }
        /// Converts a borrowed hold into an owned hold for a spawned long-lived session.
        pub fn into_owned(mut self, ledger: Arc<Ledger>) -> OwnedHold { OwnedHold { ledger, held: std::mem::take(&mut self.held), reserved: std::mem::take(&mut self.reserved), plane_reserved: std::mem::take(&mut self.plane_reserved), extra_plane_slots: 0 } }
    }
}

/// Owned form of [`Hold`] for detached/media sessions that outlive their HTTP request.
#[derive(Debug)]
pub struct OwnedHold {
    ledger: Arc<Ledger>,
    held: Vec<String>,
    reserved: Vec<(String, u64, u128)>,
    plane_reserved: usize,
    extra_plane_slots: usize,
}

impl OwnedHold {
    impl_one! {
        #[cfg(feature = "dtls")]
        pub(crate) fn add_plane_slots(&mut self, unused: usize, used: usize) { self.plane_reserved = self.plane_reserved.saturating_add(unused); self.extra_plane_slots = self.extra_plane_slots.saturating_add(used); }
        #[cfg(feature = "dtls")]
        pub(crate) fn take_plane_slots(&mut self) -> (usize, usize) { (std::mem::take(&mut self.plane_reserved), std::mem::take(&mut self.extra_plane_slots)) }
    }
}

impl Drop for OwnedHold {
    impl_one! { fn drop(&mut self) { release_hold(&self.ledger, &self.held, &self.reserved, self.plane_reserved.saturating_add(self.extra_plane_slots)); } }
}

impl_one! {
    fn release_hold(ledger: &Ledger, held: &[String], reserved: &[(String, u64, u128)], plane_reserved: usize) { if plane_reserved > 0 { let mut q = lock(&ledger.plane_audit.0); q.reserved_slots = q.reserved_slots.saturating_sub(plane_reserved); } let none_left = held.is_empty() && reserved.is_empty(); if none_left { return; } let mut state = ledger.state(); for key in held { if let Some(count) = state.inflight.get_mut(key) { *count = count.saturating_sub(1); } } for (key, start, micros) in reserved { if let Some((since, held_amt)) = state.reserved.get_mut(key) { if *since == *start { *held_amt = held_amt.saturating_sub(*micros); } } } }
}

impl Drop for Hold<'_> {
    impl_one! { fn drop(&mut self) { release_hold(self.ledger, &self.held, &self.reserved, self.plane_reserved); } }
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
    // PM ruling OBS-ENTRY-SPANS: entry spans carry no non-metadata attributes; `forward` carries set/request/label attrs.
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
    fn win_get(map: &BTreeMap<String, (u64, u128)>, key: &str, start: u64) -> u128 { map.get(key).filter(|(since, _)| *since == start).map_or(0, |(_, v)| *v) }
    fn win_add(map: &mut BTreeMap<String, (u64, u128)>, key: &str, start: u64, delta: u128) { let slot = map.entry(key.to_owned()).or_insert((start, 0)); if slot.0 != start { *slot = (start, 0); } slot.1 = slot.1.saturating_add(delta); }
}

impl Ledger {
    /// The ledger of a node whose planes price by `cards` (instance, sheet) and whose groups are `groups`.
    pub fn new(cards: Vec<(String, RateCard)>, groups: Vec<Group>) -> Self {
        let node = busbar_crypto::random::<8>().map_or(0, u64::from_le_bytes);
        let boot_nonce = busbar_crypto::random::<16>().map_or(0, u128::from_be_bytes);
        let has_cards = cards.iter().any(|(_, sheet)| !sheet.lanes.is_empty());
        Self {
            cards: RwLock::new(cards),
            has_cards: AtomicBool::new(has_cards),
            tree: RwLock::new(Tree {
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
        pub fn set_exports(&self, hub: Option<Arc<crate::export::ExportHub>>) { self.exports.store(hub); }
        /// Sets the node's audit chain name (configured `node.id`, default `"admin"`).
        pub fn set_chain_name(&self, name: &str) { self.journal.set_chain_name(name); }
        /// This node's numeric audit identity (`u64`).
        pub fn node_num(&self) -> u64 { self.node }
        /// Hydrates and persists the admin/node audit journal in `store`.
        pub fn attach_journal_store(&self, store: Arc<crate::store::CoreStore>) -> Result<(), String> { self.journal.attach_store(store) }
        fn state(&self) -> MutexGuard<'_, State> { lock(&self.state) }
        fn tree(&self) -> RwLockReadGuard<'_, Tree> { read(&self.tree) }
        /// Updates the registry of currently active plane instances so removed instances project `kind: null` (P2-L1).
        pub fn set_instances(&self, instances: Vec<String>) { *write(&self.active_instances) = Some(instances); }
        fn kind_for_instance(&self, instance: &str) -> Option<String> { if instance == ADMIN { return Some(plane_kind(instance)); } match read(&self.active_instances).as_deref() { Some(active) => active.iter().any(|i| i == instance).then(|| plane_kind(instance)), None => Some(plane_kind(instance)) } }
        /// The rate era in force at `at_ms` (rc1's `RawRateEra`): its effective start and the version metering rows name it
        /// by (`busbar.rate_card.entry.v1:<id>`). `None` before the history is read.
        pub fn era(&self, at_ms: u64) -> Option<(u64, String)> { Self::entry_at(&lock(&self.staged), &read(&self.prices), at_ms).map(|e| (e.from, format!("{}{}", prices::VERSION_PREFIX, prices::id(&e.key)))) }
        /// The budget windows current at `now` (seconds), for boot's read of every node's usage.
        fn budget_windows(&self, now: u64) -> Vec<u64> { budget_windows(&self.tree().groups, now) }
        /// The held chain line at `seq` as the exporter reads it, for a gap's resend
        /// ([`crate::export::ExportHub::replay_audit`]).
        pub fn audit_event(&self, seq: u64) -> Option<crate::export::AuditEvent> { self.state().chain.event(seq, self.boot_nonce.to_be_bytes()) }
    }

    /// Units sealed from now on are priced on `cards` and counted by `sums` (boot, an apply or a reload); the sealed
    /// units keep their prices.
    pub fn recard(
        &self,
        cards: Vec<(String, RateCard)>,
        sums: Vec<UnitSum>,
        attributes: Vec<Attribute>,
    ) {
        let has_cards = cards.iter().any(|(_, sheet)| !sheet.lanes.is_empty());
        *write(&self.cards) = cards;
        self.has_cards.store(has_cards, Ordering::Release);
        *write(&self.sums) = sums;
        *write(&self.attributes) = attributes;
    }

    impl_one! {
        /// The ledger things (`instance`, class) the opened planes state (D_LEDGER).
        pub fn declare(&self, things: Vec<(String, String)>) { *write(&self.things) = things; }
        /// The per-call unit estimates (`expected_units`) configured across planes.
        pub fn set_expected(&self, expected: Vec<(String, u64)>) { *write(&self.expected) = expected; }
        /// Registers candidate member names per `member_set` for scoped monetary budget reservations.
        pub fn set_member_sets(&self, sets: Vec<(String, Vec<String>)>) { *write(&self.set_members) = sets; }
    }

    /// The rate cards the configuration resolved (`Settled::rate_card_bytes` of the opened planes' terms; boot, an apply or a
    /// reload), resolved by `actor`: the money task records them in the price history (rc1's change entry).
    pub fn rated(&self, resolved: &[u8], actor: &str) {
        let Some(sheet) = prices::stored_sheet(resolved) else {
            return;
        };
        let book = Arc::clone(&read(&self.prices));
        if book.generation.is_none() {
            // The history is not read yet (boot): staged once it is, before the node serves.
            *lock(&self.rated) = Some((sheet, actor.to_owned()));
            self.rates_dirty.store(true, Ordering::Release);
            return;
        }
        self.stage(&book, sheet, actor);
    }

    /// `GET /ledger/rate-history` (rc1's `rate_history_page`): one page of the history as the store holds it, read
    /// afresh, after `cursor` (the page before's `next_cursor`), at most `limit` entries: rc1's `RateHistoryPage` JSON.
    /// `Err`: `invalid_cursor`, `store_unavailable`.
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

    /// `POST /ledger/amend-rate-history` (rc1's `amend_by`): correction `correction` laid over the rate sheet in force
    /// over its window, appended to the history by `actor`. `Err`: rc1's refusal (`no_history`, `stale_base`,
    /// `not_day_boundary`, `no_flat_fee`, `no_plane`, `unknown_unit`, `no_sole_price_table`, `already_applied`,
    /// `store_unavailable`).
    pub async fn amend_prices(
        &self,
        store: &crate::store::CoreStore,
        correction: &prices::Correction,
        actor: &str,
    ) -> Result<prices::Amended, &'static str> {
        let book = prices::read(store).await.map_err(|_| "store_unavailable")?;
        let key = self.entry_key(&book);
        // rc1's `unknown_unit`: a class or a sum the lane's plane declares may be priced.
        let entry = {
            let (things, sums) = (read(&self.things), self.sums());
            let declared = |p: &str, c: &str| {
                things.iter().any(|(a, t)| a == p && t == c)
                    || sums.iter().any(|s| s.instance == p && s.name == c)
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
            .ok_or("store_unavailable")?;
        Ok(prices::Amended {
            seq: u64::try_from(seq).unwrap_or(u64::MAX),
            amended_at_ms: entry.appended_at,
            reason_sha256_hex: body::hex(&busbar_crypto::sha256(correction.reason.as_bytes())),
        })
    }

    impl_one! {
        /// Publishes a freshly read price book without allowing an older refresh to regress shared history (P2-M12).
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

    /// THE MONEY TASK'S PRICE STEP (rc1's own flow): a rate sheet resolved before the history was read is staged now;
    /// then each staged entry in turn is prepared, its activation authorized and activated, and the history read
    /// again. Returns `Ok(())` only once every staged entry is durably active in the published book.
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
                            prices::rebase(first, &book);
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

    /// Stages the entry rate sheet `sheet` (resolved by `actor`) adds after the newest staged one, or after the history:
    /// its era is the one units sealed from now carry (rc1's activation barrier).
    fn stage(&self, book: &prices::Book, sheet: Vec<u8>, actor: &str) {
        let mut staged = lock(&self.staged);
        let key = self.entry_key(book);
        let after = staged.last().map(|last| {
            let mut b = prices::Book::default();
            b.entries.push(last.clone());
            b.generation = book.generation;
            b
        });
        if let Some(entry) = prices::change(
            after.as_ref().unwrap_or(book),
            &sheet,
            key,
            self.node,
            actor,
            now_ms(),
        ) {
            staged.push(entry);
            self.rates_dirty.store(true, Ordering::Release);
        }
    }

    impl_one! {
        fn sums(&self) -> RwLockReadGuard<'_, Vec<UnitSum>> { read(&self.sums) }
        pub fn generation(&self) -> u64 { self.tree().generation }
        pub fn govern(&self, generation: u64, groups: Vec<Group>, frozen: Vec<String>) { *write(&self.tree) = Tree { generation, groups, frozen }; }
        fn intake_pending(&self, flushes: &mut u32) -> bool { *flushes += 1; *flushes <= 4 && (self.intake_len.load(Ordering::Acquire) > 0 || self.intake_draining.load(Ordering::Acquire)) }
        pub(super) fn has_pending_money(&self) -> bool { !self.state().pending.is_empty() }
        pub(super) fn log_pending_unbilled(&self) { for (cell, delta) in &self.state().pending { crate::pipeline::warn(&format!("BUSBAR-8036: node_{:016x}'s pending money cell {cell:?} (delta {delta}) is unbilled", self.node)); } }
        pub(crate) fn try_reserve_plane_row(&self) -> Result<bool, ()> { if !self.notary_live.load(Ordering::Acquire) || !self.journal_has_store() { return Ok(false); } let mut q = lock(&self.plane_audit.0); if q.accounted() >= PLANE_ROWS_MAX { return Err(()); } q.reserved_slots += 1; Ok(true) }
        pub(crate) fn release_plane_slots(&self, n: usize) { if n > 0 { let mut q = lock(&self.plane_audit.0); q.reserved_slots = q.reserved_slots.saturating_sub(n); } }
        pub(crate) fn record_plane_audit_overflow(&self, n: usize) { if n > 0 { let mut q = lock(&self.plane_audit.0); q.unpersisted_overflow = q.unpersisted_overflow.saturating_add(n); } }
        pub fn money_unavailable(&self) -> bool { self.money_terminal.load(Ordering::Acquire) || self.latch.stalled(self.latch.unsaved(), now_ms()) }
        pub fn admit(&self, group: Option<&str>, money: bool) -> Result<Hold<'_>, Refused> { self.admit_with_slots(group, None, money, 0) }
        pub fn admit_for(&self, group: Option<&str>, member_set: Option<&str>, money: bool) -> Result<Hold<'_>, Refused> { self.admit_with_slots(group, member_set, money, 0) }
        /// Atomically verifies no rates are pending activation and extracts pending money cells under `staged` -> `state` (H2).
        fn take_pending_if_rates_durable(&self, now0: u64, today0: u64, windows0: &[u64], writer_has_pending: bool, writer_has_meter_before: impl FnOnce(u64) -> bool) -> Result<Option<BTreeMap<money::Row, i128>>, bool> { let staged = lock(&self.staged); let rates_pending = !staged.is_empty() || self.rates_dirty.load(Ordering::Acquire) || lock(&self.rated).is_some(); let mut state = self.state(); if now0 >= state.last_use_prune.saturating_add(60) { chain::prune_live_use(&mut state.live_use, windows0, windows0, now0); state.last_use_prune = now0; } let pending_any = writer_has_pending || !state.pending.is_empty(); if rates_pending { return Err(pending_any); } let taken = std::mem::take(&mut state.pending); if !taken.is_empty() { self.latch.take(); } let has_write = writer_has_pending || !taken.is_empty(); if !has_write && state.evicted_before_day >= today0 { return Ok(None); } let ev = state.evicted_before_day; if has_write && (writer_has_meter_before(ev) || taken.keys().any(|r| matches!(r, money::Row::Meter(c) if c.day < ev))) { state.money_committing = true; state.money_commit_epoch = state.money_commit_epoch.wrapping_add(1); } Ok(Some(taken)) }
    }

    impl_one! {
        /// Whether `unit`'s cumulative spend (plus already-settled spend) has reached any hard budget on `group`.
        pub fn budget_dried(&self, group: Option<&str>, unit: &Unit) -> bool { if !unit.money || group.is_none() { return false; } else if self.check_prices_ok().is_err() { return true; } let mut flushes = 0; let (tree, staged, book, state) = loop { let tree = self.tree(); let has_hard = chain(&tree.groups, group).iter().any(|g| g.limits.iter().any(|l| !l.finish_on_exhaustion && l.metric == Metric::Budget && l.unit.is_none() && limit_matches(l, unit.named.as_deref()))); if !has_hard { return false; } let (staged, book, state) = (lock(&self.staged), read(&self.prices), self.state()); if !self.intake_pending(&mut flushes) { break (tree, staged, book, state); } drop((state, book, staged, tree)); self.flush_intake(); }; let chain = chain(&tree.groups, group); let now = now_ms() / 1000; let cards = read(&self.cards); let (_, costs) = price_with(&cards, unit); let Some((_, unit_total)) = costs else { return true; }; for g in &chain { for limit in &g.limits { if limit.finish_on_exhaustion || !limit_matches(limit, unit.named.as_deref()) { continue; } else if limit.metric == Metric::Budget && limit.unit.is_none() { let start = bounds(limit.per, now).map_or(0, |(start, _)| start); let bucket = bucket_of(g, limit); let Ok(spent) = try_use_sum_priced(&state, &bucket, start, true, &book, &staged, &cards) else { return true; }; if spent.saturating_add(unit_total) >= limit.amount * NANOS_PER_MINOR { return true; } } } } false }
    /// Admit: the unit of a key in `group` on a route that moves money (`money`) or not is refused when the group or
    /// an ancestor is frozen, and held to every limit of the group and its ancestors; admitted, it is counted and
    /// holds its `concurrent` places until the hold drops.
    pub(crate) fn admit_with_slots( &self, group: Option<&str>, member_set: Option<&str>, money: bool, already_reserved: usize, ) -> Result<Hold<'_>, Refused> { let mut hold = Hold { ledger: self, held: Vec::new(), reserved: Vec::new(), admitted: Vec::new(), plane_reserved: 0, }; let fail = |metric, text, disabled, stalled| { Err(Refused { metric, text, retry_s: None, disabled, stalled, unit_budget: false, }) }; if money { if self.money_terminal.load(Ordering::Acquire) { return fail(Metric::Budget, "money writer stopped; billing durability unavailable".into(), false, true); }
            if self.latch.stalled(self.latch.unsaved(), now_ms()) { return fail(Metric::Budget, "money has not been committed within the stall limit".into(), false, true); } }
        if already_reserved == 0 && self.notary_live.load(Ordering::Acquire) && self.journal_has_store() { let mut q = lock(&self.plane_audit.0); if q.accounted() >= PLANE_ROWS_MAX { return fail( Metric::Requests, "plane audit evidence queue is at capacity; durability unavailable".into(), false, true, ); } q.reserved_slots += 1; hold.plane_reserved = 1; }
        if group.is_none() { return Ok(hold); } let mut flushes = 0; let (tree, sums, staged, book, expected, mut state) = loop { let (tree, sums) = (self.tree(), self.sums()); let groups = chain(&tree.groups, group); if let Some(missing) = group.filter(|_| groups.is_empty()) { return fail( Metric::Budget, format!("Your quota configuration is incomplete (group '{missing}' is not configured). Please contact your administrator."), false, false, ); }
            if let Some(g) = groups.iter().find(|g| tree.frozen.contains(&g.name)) { return fail( Metric::Requests, format!("Your API key does not currently have access to this resource (group '{}' is disabled).", g.name), true, false, ); }
            if groups.iter().all(|g| g.limits.is_empty()) { return Ok(hold); } let needs_usage = groups.iter().any(|g| { g.limits .iter() .any(|l| !matches!(l.metric, Metric::Concurrent | Metric::Requests)) }); let (staged, book, expected, state) = ( money.then(|| lock(&self.staged)), money.then(|| read(&self.prices)), read(&self.expected), self.state(), ); if !needs_usage || !self.intake_pending(&mut flushes) { break (tree, sums, staged, book, expected, state); } drop((state, expected, book, staged, sums, tree)); self.flush_intake(); }; let chain = chain(&tree.groups, group); let now = now_ms() / 1000;
        let estimate_of = |word: &str| -> u128 { expected .iter() .filter(|(class, _)| { class == word || sums .iter() .any(|s| s.name == word && s.classes.iter().any(|c| c == class)) }) .map(|(_, n)| u128::from(*n) * MICROS) .sum() }; let cards = money.then(|| read(&self.cards)); let set_map = money.then(|| read(&self.set_members)); let candidates = member_set.and_then(|ms| set_map.as_deref().and_then(|m| m.iter().find(|(s, _)| s == ms).map(|(_, v)| v.as_slice()))); let money_est = cards.as_deref().map_or(0, |c| money_estimate_of(c, &expected, candidates)); let over_cap = |used: u128, held: u128, est: u128, cap: u128| { let base = used.saturating_add(held); if est > 0 { base.saturating_add(est) > cap } else { base >= cap } }; for g in &chain {
            for limit in g.limits.iter().filter(|l| limit_matches(l, member_set)) { let start = bounds(limit.per, now).map_or(0, |(s, _)| s); let bucket = bucket_of(g, limit); let rkey = reserve_key(g, limit); let over = match limit.metric { Metric::Concurrent => { let ck = concurrent_key(g, limit); state.inflight.get(&ck).copied().unwrap_or(0) >= limit.amount } Metric::Requests => {
                        // This process's admissions, and every other node's committed requests of the window.
                        win_get(&state.admitted, &bucket, start) + use_sum(&state, &bucket, start, false, &requests_of) >= limit.amount } Metric::Budget if limit.unit.is_some() => { let word = limit.word(); let used = use_sum(&state, &bucket, start, true, &|c, n| { units_in(&sums, c, n, word) }); over_cap( used, win_get(&state.reserved, &rkey, start), estimate_of(word), limit.amount * MICROS, ) } Metric::Budget if money => { if let Err((_, why)) = self.check_prices_ok() { return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false, true); } let empty = prices::Book::default();
                        let spent = match try_use_sum_priced( &state, &bucket, start, true, book.as_deref().map(Arc::as_ref).unwrap_or(&empty), staged.as_deref().map_or(&[], Vec::as_slice), cards.as_deref().map_or(&[], Vec::as_slice), ) { Ok(v) => v, Err((_, why)) => { return fail( Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false, false, ); } }; over_cap( spent, win_get(&state.reserved, &rkey, start), money_est, limit.amount * NANOS_PER_MINOR, ) }
                    // rc1: admitted work may pass the cap; a unit is refused once the window's count reached it.
                    Metric::Tokens | Metric::Unit => { let word = limit.word(); use_sum(&state, &bucket, start, true, &|c, n| { units_in(&sums, c, n, word) }) >= limit.amount * MICROS } Metric::Budget => false, }; if over { return Err(refused(g, limit, now)); } } } for g in &chain { for limit in g.limits.iter().filter(|l| limit_matches(l, member_set)) { let start = bounds(limit.per, now).map_or(0, |(s, _)| s); if limit.metric == Metric::Requests { let bucket = bucket_of(g, limit); if !hold.admitted.iter().any(|(k, s)| k == &bucket && *s == start) { win_add(&mut state.admitted, &bucket, start, 1); hold.admitted.push((bucket, start)); }
                } else if limit.metric == Metric::Budget { let est = limit .unit .as_deref() .map_or(if money { money_est } else { 0 }, estimate_of); if est > 0 { let rkey = reserve_key(g, limit); if !hold.reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) { win_add(&mut state.reserved, &rkey, start, est); hold.reserved.push((rkey, start, est)); } } } else if limit.metric == Metric::Concurrent { let ck = concurrent_key(g, limit); if !hold.held.contains(&ck) { *state.inflight.entry(ck.clone()).or_insert(0) += 1; hold.held.push(ck); } } } } drop(state); Ok(hold) }
    /// Checks and accrues only limits scoped specifically to `member_set` into an existing early [`Hold`] (M2).
    fn admit_scoped_into(&self, hold: &mut Hold<'_>, group: Option<&str>, member_set: &str, money: bool) -> Result<(), Refused> { let Some(gname) = group else { return Ok(()); }; let fail = |metric, text, stalled| Err(Refused { metric, text, retry_s: None, disabled: false, stalled, unit_budget: false }); let mut flushes = 0; let (tree, sums, staged, book, expected, mut state) = loop { let (tree, sums) = (self.tree(), self.sums()); let groups = chain(&tree.groups, Some(gname)); let has_scoped = groups.iter().any(|g| g.limits.iter().any(|l| l.member_set.as_deref() == Some(member_set))); if !has_scoped { return Ok(()); }
            let needs_usage = groups.iter().any(|g| g.limits.iter().any(|l| l.member_set.as_deref() == Some(member_set) && !matches!(l.metric, Metric::Concurrent | Metric::Requests))); let (staged, book, expected, state) = (money.then(|| lock(&self.staged)), money.then(|| read(&self.prices)), read(&self.expected), self.state()); if !needs_usage || !self.intake_pending(&mut flushes) { break (tree, sums, staged, book, expected, state); } drop((state, expected, book, staged, sums, tree)); self.flush_intake(); }; let chain = chain(&tree.groups, Some(gname)); let now = now_ms() / 1000;
        let estimate_of = |word: &str| -> u128 { expected.iter().filter(|(class, _)| class == word || sums.iter().any(|s| s.name == word && s.classes.iter().any(|c| c == class))).map(|(_, n)| u128::from(*n) * MICROS).sum() }; let cards = money.then(|| read(&self.cards)); let set_map = money.then(|| read(&self.set_members)); let candidates = set_map.as_deref().and_then(|m| m.iter().find(|(s, _)| s == member_set).map(|(_, v)| v.as_slice())); let money_est = cards.as_deref().map_or(0, |c| money_estimate_of(c, &expected, candidates)); let over_cap = |used: u128, held: u128, est: u128, cap: u128| { let base = used.saturating_add(held); if est > 0 { base.saturating_add(est) > cap } else { base >= cap } }; for g in &chain {
            for limit in g.limits.iter().filter(|l| l.member_set.as_deref() == Some(member_set)) { let start = bounds(limit.per, now).map_or(0, |(s, _)| s); let (bucket, rkey) = (bucket_of(g, limit), reserve_key(g, limit)); let over = match limit.metric { Metric::Concurrent => { let ck = concurrent_key(g, limit); !hold.held.contains(&ck) && state.inflight.get(&ck).copied().unwrap_or(0) >= limit.amount } Metric::Requests => !hold.admitted.iter().any(|(k, s)| k == &bucket && *s == start) && win_get(&state.admitted, &bucket, start) + use_sum(&state, &bucket, start, false, &requests_of) >= limit.amount,
                    Metric::Budget if limit.unit.is_some() => !hold.reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) && over_cap(use_sum(&state, &bucket, start, true, &|c, n| units_in(&sums, c, n, limit.word())), win_get(&state.reserved, &rkey, start), estimate_of(limit.word()), limit.amount * MICROS), Metric::Budget if money => { if hold.reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) { false } else { if let Err((_, why)) = self.check_prices_ok() { return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), true); } let empty = prices::Book::default();
                            let spent = match try_use_sum_priced(&state, &bucket, start, true, book.as_deref().map(Arc::as_ref).unwrap_or(&empty), staged.as_deref().map_or(&[], Vec::as_slice), cards.as_deref().map_or(&[], Vec::as_slice)) { Ok(v) => v, Err((_, why)) => return fail(Metric::Budget, format!("cannot establish monetary budget spend: {why}"), false), }; over_cap(spent, win_get(&state.reserved, &rkey, start), money_est, limit.amount * NANOS_PER_MINOR) } } Metric::Tokens | Metric::Unit => use_sum(&state, &bucket, start, true, &|c, n| units_in(&sums, c, n, limit.word())) >= limit.amount * MICROS, Metric::Budget => false, };
                if over { return Err(refused(g, limit, now)); } } } for g in &chain { for limit in g.limits.iter().filter(|l| l.member_set.as_deref() == Some(member_set)) { let start = bounds(limit.per, now).map_or(0, |(s, _)| s); if limit.metric == Metric::Requests { let bucket = bucket_of(g, limit); if !hold.admitted.iter().any(|(k, s)| k == &bucket && *s == start) { win_add(&mut state.admitted, &bucket, start, 1); hold.admitted.push((bucket, start)); } } else if limit.metric == Metric::Budget { let est = limit.unit.as_deref().map_or(if money { money_est } else { 0 }, estimate_of); if est > 0 { let rkey = reserve_key(g, limit);
                        if !hold.reserved.iter().any(|(k, s, _)| k == &rkey && *s == start) { win_add(&mut state.reserved, &rkey, start, est); hold.reserved.push((rkey, start, est)); } } } else if limit.metric == Metric::Concurrent { let ck = concurrent_key(g, limit); if !hold.held.contains(&ck) { *state.inflight.entry(ck.clone()).or_insert(0) += 1; hold.held.push(ck); } } } } Ok(()) }
        /// `GET /groups/{name}/usage` (rc1's `GroupUsageView`): returns `Ok(None)` when no such group exists, `Err(...)` when a configured rate card cannot price usage or price history is corrupt.
        pub fn try_group_usage(&self, name: &str) -> Result<Option<String>, (&'static str, String)> { self.check_prices_ok()?; self.flush_intake(); let now = now_ms() / 1000; let tree = self.tree(); let Some(group) = tree.groups.iter().find(|g| g.name == name) else { return Ok(None); }; let mut scopes: Vec<(Per, Option<String>)> = Vec::new(); for limit in group.limits.iter().filter(|l| l.metric != Metric::Concurrent) { let key = (limit.per.unwrap_or(Per::Total), limit.member_set.clone()); if !scopes.contains(&key) { scopes.push(key); } } let enabled = !tree.frozen.iter().any(|frozen| frozen == name); let mut out = format!(r#"{{"group":{},"enabled":{enabled},"buckets":["#, quote(name)); let (sums, staged, book, state, cards) = (self.sums(), lock(&self.staged), read(&self.prices), self.state(), read(&self.cards)); for (n, (window, member_set)) in scopes.into_iter().enumerate() { let start = bounds(Some(window), now).map_or(0, |(s, _)| s); let bucket = bucket_id(name, window.word(), member_set.as_deref().map(|s| (crate::frozen_customer_text::METRIC_LABEL_GROUP, s))); let spent = try_use_sum_priced(&state, &bucket, start, true, &book, &staged, &cards)?; let requests = u64::try_from(use_sum(&state, &bucket, start, true, &requests_of)).unwrap_or(u64::MAX); let cents = spent / NANOS_PER_MINOR; let cap_of = |metric: Metric| group.limits.iter().filter(|l| l.metric == metric && l.unit.is_none() && l.per.unwrap_or(Per::Total) == window && l.member_set == member_set).map(|l| l.amount).min(); let _ = write!(out, r#"{}{{"window":{},"requests":{requests},"units":"#, if n == 0 { "" } else { "," }, quote(window.word())); units(&mut out, &sums, |unit| use_sum(&state, &bucket, start, true, &|c, n| units_in(&sums, c, n, unit))); let _ = write!(out, r#","spend_cents":{cents}"#); if let Some(ref ms) = member_set { let _ = write!(out, r#","member_set":{}"#, quote(ms)); } let req_cap = cap_of(Metric::Requests); if let Some(cap) = req_cap { let _ = write!(out, r#","requests_cap":{cap}"#); } out.push_str(r#","unit_caps":["#); let mut ucaps: Vec<(&str, u128)> = Vec::new(); for l in group.limits.iter().filter(|l| l.per.unwrap_or(Per::Total) == window && l.member_set == member_set && (matches!(l.metric, Metric::Tokens | Metric::Unit) || (l.metric == Metric::Budget && l.unit.is_some()))) { let w = l.word(); if let Some(e) = ucaps.iter_mut().find(|(u, _)| *u == w) { e.1 = e.1.min(l.amount); } else { ucaps.push((w, l.amount)); } } for (i, (w, cap)) in ucaps.into_iter().enumerate() { let comma = if i == 0 { "" } else { "," }; let _ = write!(out, r#"{comma}{{"unit":{},"cap":{cap}}}"#, quote(w)); } out.push(']'); if let Some(cap) = cap_of(Metric::Budget) { let _ = write!(out, r#","budget_cap":{cap},"budget_remaining_cents":{}"#, cap.saturating_sub(cents)); } out.push('}'); } drop((cards, state, book, staged, sums)); let _ = write!(out, r#"],"as_of":{now}}}"#); Ok(Some(out)) }
    }

    impl_one! {
        /// `GET /groups/{name}/usage` (compatibility wrapper for tests).
        pub fn group_usage(&self, name: &str) -> Option<String> { self.try_group_usage(name).ok().flatten() }
        pub fn unpriced(&self, instance: &str, name: &str) -> bool { self.has_cards.load(Ordering::Acquire) && read(&self.cards).iter().find(|(i, _)| i == instance).is_some_and(|(_, s)| !s.lanes.is_empty() && s.lane(name).is_none()) }
        pub fn seal_admin(&self, status: u16) { self.seal(Unit { arrived_ms: now_ms(), instance: ADMIN.to_owned(), status, ..Unit::default() }); }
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
        price_with(&read(&self.cards), unit)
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
        let bad_num = || {
            RecordErr::InvalidQuery(
                "a numeric query parameter is not an integer in its range".to_owned(),
            )
        };
        let dup = |n: &str| RecordErr::InvalidQuery(format!("duplicate `{n}`"));
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let Some((name, raw)) = pair.split_once('=') else {
                return Err(RecordErr::InvalidQuery(
                    "malformed query parameter".to_owned(),
                ));
            };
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
                "key" | "instance" | "group" | "target" | "outcome" | "kind" | "provider"
                | "reason" | "unit" => {
                    if f.exact.iter().any(|(k, _)| *k == name) {
                        return Err(dup(name));
                    }
                    f.exact.push((name, decoded));
                }
                _ => {
                    let Some(attr) = name.strip_prefix("attr.").filter(|a| !a.is_empty()) else {
                        return Err(RecordErr::InvalidQuery(
                            "an unknown query parameter".to_owned(),
                        ));
                    };
                    if f.exact.iter().any(|(k, _)| *k == name) {
                        return Err(dup(name));
                    }
                    attrs.push(attr);
                    f.exact.push((name, decoded));
                }
            }
        }
        if !attrs.is_empty() {
            let want_kind = f
                .exact
                .iter()
                .find(|(k, _)| *k == "kind")
                .map(|(_, v)| v.as_str());
            let want_inst = f
                .exact
                .iter()
                .find(|(k, _)| *k == "instance")
                .map(|(_, v)| v.as_str());
            let declared = read(&self.attributes);
            if attrs.iter().any(|&attr| {
                !declared.iter().any(|a| {
                    a.name == attr
                        && want_kind.is_none_or(|k| plane_kind(&a.instance) == k)
                        && want_inst.is_none_or(|i| a.instance == i)
                })
            }) {
                return Err(RecordErr::InvalidQuery(
                    "an attribute filter names a fact no plane declares its records carry"
                        .to_owned(),
                ));
            }
        }
        Ok((limit.unwrap_or(LIMIT_DEFAULT), cursor, f))
    }

    impl_one! {
        fn record_admits(&self, f: &RecordFilters<'_>, sealed: &Sealed) -> bool { let unit = &sealed.unit; if f.to_ms.is_some_and(|to_ms| unit.arrived_ms >= to_ms) { return false; } f.exact.iter().all(|(name, want)| { let want = want.as_str(); if let Some(attr) = name.strip_prefix("attr.") { return unit.attributes.iter().any(|(n, v)| n == attr && v == want); } match *name { "key" => unit.key.as_deref() == Some(want), "group" => unit.group.as_deref() == Some(want), "provider" => unit.provider.as_deref() == Some(want), "outcome" => outcome(unit.end) == want, "target" => target(unit).as_deref() == Some(want), "reason" => record_reason(unit.end) == Some(want), "kind" => self.kind_for_instance(&unit.instance).as_deref() == Some(want), "unit" => format!("node_{:016x}.{:032x}.{}", self.node, self.boot_nonce, unit.request_id) == want, _ => unit.instance == want } }) }
        pub fn records_from_scanned(&self, query: &str, from: u64, max: usize) -> Result<StreamPage, RecordErr> { let (_, _, f) = self.parse_records_query(query, false)?; self.flush_intake(); let (staged, book, state) = (lock(&self.staged), read(&self.prices), self.state()); if let Some(front) = state.sealed.front() { if from < front.seq { return Err(RecordErr::Expired { oldest: format!("rc1.{:016x}.{}", self.node, front.seq) }); } } let (mut last_scanned, mut out) = (from, Vec::new()); for sealed in state.sealed.iter().filter(|s| s.seq >= from) { if out.len() >= max { break; } let next = sealed.seq + 1; last_scanned = next; if self.record_admits(&f, sealed) { let mut text = String::new(); self.record(&mut text, sealed, state.sealed_meta.get(&sealed.seq), &book, &staged); out.push((next, format!("rc1.{:016x}.{next}", self.node), text)); } } Ok((last_scanned, out)) }
        pub(super) fn plane_rows_drained(&self) -> bool { self.flush_intake(); let q = lock(&self.plane_audit.0); q.queued.is_empty() && q.pending_intake_rows == 0 && q.active_drains == 0 && q.in_flight_rows == 0 && q.unpersisted_overflow == 0 }
    }

    impl_one! {
        /// Drains any units queued on the request path into `state`, waiting for any in-flight drain.
        pub(super) fn flush_intake(&self) { if self.intake_len.load(Ordering::Acquire) == 0 && !self.intake_draining.load(Ordering::Acquire) { return; } let _drain = lock(&self.intake_drain); self.intake_draining.store(true, Ordering::Release); let batch = { let mut q = lock(&self.intake); self.intake_len.store(0, Ordering::Release); std::mem::replace(&mut *q, Vec::with_capacity(256)) }; if !batch.is_empty() { self.seal_batch(batch); } self.intake_draining.store(false, Ordering::Release); }
    }

    /// The notary's drain: the queued units sealed, then one batch of plane audit rows journaled off the request path.
    pub(super) async fn drain_intake(&self) {
        let _ = self.drain_intake_step().await;
    }

    /// Returns `(ok, persisted_count)`: `ok` is `true` when the batch succeeded (or queue was empty).
    pub(super) async fn drain_intake_step(&self) -> (bool, usize) {
        const PLANE_BATCH: usize = 256;
        self.flush_intake();
        let rows = {
            let mut q = lock(&self.plane_audit.0);
            let take = q.queued.len().min(PLANE_BATCH);
            let rows: Vec<PlaneRow> = q.queued.drain(..take).collect();
            if !rows.is_empty() {
                q.active_drains += 1;
                q.in_flight_rows += rows.len();
            }
            rows
        };
        if rows.is_empty() {
            return (true, 0);
        }
        let mut guard = PlaneDrainGuard {
            queue: &self.plane_audit,
            rows,
            done: 0,
        };
        while guard.done < guard.rows.len() {
            let row = &guard.rows[guard.done];
            if let Err(why) = self.try_admin_op_async(&plane_row(row), Some(row.6)).await {
                eprintln!(" WARN busbar: plane audit persist deferred: {why}");
                return (false, guard.done);
            }
            guard.done += 1;
        }
        (true, guard.done)
    }

    impl_one! {
        pub(super) async fn drain_plane_rows_async(&self) -> Result<(), String> { loop { self.flush_intake(); let (has_queued, notify) = { let q = lock(&self.plane_audit.0); (!q.queued.is_empty(), Arc::clone(&q.drained_notify)) }; if has_queued { let (ok, _) = self.drain_intake_step().await; if !ok { return Err("plane audit drain failed".to_owned()); } continue; } let notified = notify.notified(); tokio::pin!(notified); notified.as_mut().enable(); { let q = lock(&self.plane_audit.0); if q.active_drains == 0 && q.queued.is_empty() { return Ok(()); } } notified.await; } }
        pub(super) fn try_drain_plane_rows(&self) -> Result<(), String> { const PLANE_BATCH: usize = 256; self.flush_intake(); loop { let rows: Vec<PlaneRow> = { let mut q = lock(&self.plane_audit.0); let take = q.queued.len().min(PLANE_BATCH); let rows: Vec<PlaneRow> = q.queued.drain(..take).collect(); if !rows.is_empty() { q.active_drains += 1; q.in_flight_rows += rows.len(); } rows }; if !rows.is_empty() { let mut guard = PlaneDrainGuard { queue: &self.plane_audit, rows, done: 0 }; while guard.done < guard.rows.len() { let row = &guard.rows[guard.done]; self.try_admin_op(&plane_row(row), Some(row.6))?; guard.done += 1; } continue; } let mut q = lock(&self.plane_audit.0); if q.active_drains == 0 { return Ok(()); } while q.active_drains > 0 { q = self.plane_audit.1.wait(q).unwrap_or_else(std::sync::PoisonError::into_inner); } } }
    }

    impl_one! {
        /// Sends the chain's tip line to the `STREAM_AUDIT` exporter, when one is attached.
        fn export_tip(&self, chain: &chain::Chain) { let Some(sink) = self.audit_sink.load_full() else { return; }; if let Some(ev) = chain.event(chain.seq, self.boot_nonce.to_be_bytes()) { sink.send(ev); } }
    }

    fn entry_at<'a>(
        staged: &'a [prices::Entry],
        book: &'a prices::Book,
        at_ms: u64,
    ) -> Option<&'a prices::Entry> {
        staged
            .iter()
            .rev()
            .find(|e| !e.voided && e.from <= at_ms && e.until.is_none_or(|u| at_ms < u))
            .or_else(|| book.at(at_ms))
    }

    impl_one! {
        fn record_money_rows(&self, state: &mut State, cells: Vec<(money::Cell, i128)>, uses: Vec<(money::Use, i128)>, unit_day: u64, era: &Option<(u64, String)>, linked_ms: u64, store: bool) { for (mut c, d) in cells { if let Some((from, version)) = era { (c.priced_from_ms, c.version) = (*from, version.clone()); } let live = state.live_meter.entry(c.clone()).or_default(); *live = live.saturating_add(d.unsigned_abs()); if store { let slot = state.pending.entry(money::Row::Meter(c)).or_default(); *slot = slot.saturating_add(d); self.latch.stamp(linked_ms); } } for (mut c, d) in uses { if c.counter != money::Counter::Requests { if let Some((_, version)) = era { c.era = format!("{unit_day}@{version}"); } } let live = state.live_use.entry(c.bucket.clone()).or_default().entry(c.window).or_default().entry(c.clone()).or_default(); *live = live.saturating_add(d.unsigned_abs()); if store { let slot = state.pending.entry(money::Row::Use(c)).or_default(); *slot = slot.saturating_add(d); self.latch.stamp(linked_ms); } } }
        /// Atomically checks billing availability, invokes `claim` to take one-time `RunUsage` ownership, and meters its rows under the ledger state lock.
        pub(crate) fn try_admit_and_meter_run(&self, claim: impl FnOnce() -> Option<(Unit, Vec<(String, u64)>)>) -> Result<(), ()> { let (tree, staged, book, mut state) = (self.tree(), lock(&self.staged), read(&self.prices), self.state()); if self.money_unavailable() { return Err(()); } let Some((unit, classes)) = claim() else { return Ok(()); }; let cells = money::run_cells_of(&unit, &classes); let buckets = budget_buckets(&tree.groups, unit.group.as_deref(), unit.key.as_deref(), unit.named.as_deref(), unit.arrived_ms / 1000); let uses = money::run_uses_of(&unit, &classes, &buckets); if cells.is_empty() && uses.is_empty() { return Ok(()); } let linked_ms = now_ms(); let price_ms = if unit.arrived_ms != 0 { unit.arrived_ms } else { linked_ms }; let unit_day = (unit.arrived_ms / 1000) / DAY_S * DAY_S; let era = Self::entry_at(&staged, &book, price_ms).map(|e| (e.from, format!("{}{}", prices::VERSION_PREFIX, prices::id(&e.key)))); self.record_money_rows(&mut state, cells, uses, unit_day, &era, linked_ms, self.latch.live()); Ok(()) }
    }

    /// Prices, links, meters, and records a batch of ended units under a single `state` lock acquisition.
    fn seal_batch(&self, batch: Vec<(Unit, u64, usize)>) {
        let accounted_intake: usize = batch.iter().map(|(_, _, n)| *n).sum();
        let (tree, staged, prices_book, cards, declared) = (
            self.tree(),
            lock(&self.staged),
            read(&self.prices),
            read(&self.cards),
            read(&self.attributes),
        );
        let mut prepared = Vec::with_capacity(batch.len());
        for (mut unit, linked_ms, _) in batch {
            for attribute in declared.iter().filter(|a| a.instance == unit.instance) {
                let value = if attribute.served {
                    unit.member.as_ref()
                } else {
                    unit.named.as_ref().or(unit.member.as_ref())
                };
                if let Some(value) = value.filter(|v| !v.is_empty()) {
                    unit.attributes
                        .push((attribute.name.clone(), value.clone()));
                }
            }
            let price_ms = if unit.arrived_ms != 0 {
                unit.arrived_ms
            } else {
                linked_ms
            };
            // Resolve ONE arrival-time entry across staged & committed; never fall back to current cards when
            // a selected historical entry explicitly lacks a sheet for this plane, and lock sealed request fees.
            let arrival_entry = Self::entry_at(&staged, &prices_book, price_ms);
            let era = arrival_entry.map(|e| {
                (
                    e.from,
                    format!("{}{}", prices::VERSION_PREFIX, prices::id(&e.key)),
                )
            });
            let (fee_count, costs, sealed_rate_ver) =
                seal_arrival_price(&mut unit, arrival_entry, &cards);
            let buckets = budget_buckets(
                &tree.groups,
                unit.group.as_deref(),
                unit.key.as_deref(),
                unit.named.as_deref(),
                unit.arrived_ms / 1000,
            );
            prepared.push((
                unit,
                linked_ms,
                fee_count,
                costs,
                sealed_rate_ver,
                era,
                buckets,
            ));
        }
        drop((prices_book, staged, tree, declared, cards));
        // PERF-1-AUDIT C.2: a unit's plane-emitted audit evidence is queued before its sealed record, and journaled by
        // the notary ([`Ledger::drain_intake`]); with no notary running, here.
        let mut rows = Vec::new();
        for (unit, ..) in prepared.iter().filter(|(u, ..)| !u.plane_audits.is_empty()) {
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
                let (who, id, at) = (actor.to_owned(), unit_id.clone(), unit.instance.clone());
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
        if self.notary_live.load(Ordering::Acquire) && self.journal_has_store() && !rows.is_empty()
        {
            let overflow = {
                let mut q = lock(&self.plane_audit.0);
                q.pending_intake_rows = q.pending_intake_rows.saturating_sub(accounted_intake);
                intake_released = true;
                let room =
                    PLANE_ROWS_MAX.saturating_sub(q.queued.len().saturating_add(q.in_flight_rows));
                if rows.len() <= room {
                    q.queued.append(&mut rows);
                    None
                } else {
                    let overflow = rows.split_off(room);
                    q.queued.append(&mut rows);
                    q.active_drains += 1;
                    q.in_flight_rows += overflow.len();
                    Some(overflow)
                }
            };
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
        }
        let store = self.latch.live();
        let reg = crate::metrics::registry();
        let record_metrics = !reg.is_off();
        let (hub, mut emitted) = (self.exports.load_full(), Vec::new());
        let mut state = self.state();
        for (unit, chained_ms, fee_count, costs, sealed_rate_ver, era, buckets) in prepared {
            let mut sealed = Sealed {
                seq: 0,
                unit,
                fee_count,
                costs,
            };
            let chain_link = state.chain.link_unit(&sealed, self.node, chained_ms);
            let unit_day = (sealed.unit.arrived_ms / 1000) / DAY_S * DAY_S;
            let (cells, uses) = (money::cells_of(&sealed), money::uses_of(&sealed, &buckets));
            self.record_money_rows(&mut state, cells, uses, unit_day, &era, chained_ms, store);
            if record_metrics && sealed.unit.instance != ADMIN {
                let outcome = match sealed.unit.end {
                    End::Completed => "ok",
                    End::Refused(_) => "refused",
                    End::Failed | End::CallerGone => "error",
                };
                let (plane, ingress, set_name) = (
                    sealed.unit.instance.as_str(),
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
                    .iter()
                    .find(|e| e.0 == plane && e.1 == ingress && e.2 == set_name && e.3 == outcome)
                {
                    e.4.count_add(1);
                } else if let Some(h) = reg.handle(
                    busbar_plugin_sdk::export::FAMILY_COUNTER,
                    "busbar_plane_requests_total",
                    &labels,
                ) {
                    h.count_add(1);
                    if state.metric_counters.len() < 256 {
                        state.metric_counters.push((
                            plane.into(),
                            ingress.into(),
                            set_name.into(),
                            outcome,
                            h,
                        ));
                    }
                }
                let dur_s = f64::from(u32::try_from(sealed.unit.total_us).unwrap_or(u32::MAX))
                    / 1_000_000.0;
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
                let era_wall = if sealed.unit.arrived_ms != 0 {
                    sealed.unit.arrived_ms
                } else {
                    era.as_ref().map_or(chained_ms, |(from, _)| *from)
                };
                let meta = SealedMeta {
                    rate_ver: sealed_rate_ver,
                    era_ver: era.map(|(_, v)| v),
                    era_wall,
                    chain_seq,
                    hash: body::hex(&chain_hash),
                };
                state.sealed_meta.insert(sealed.seq, meta.clone());
                let sealed = Arc::new(sealed);
                if hub.is_some() && sealed.unit.instance != ADMIN {
                    emitted.push((Arc::clone(&sealed), meta));
                }
                if state.sealed.len() >= RECORDS_MAX {
                    if let Some(evicted) = state.sealed.pop_front() {
                        state.sealed_meta.remove(&evicted.seq);
                    }
                }
                state.sealed.push_back(sealed);
            }
        }
        if record_metrics {
            let now = std::time::Instant::now();
            let width = reg.width();
            for (_, _, _, h, durs) in &mut state.metric_durations {
                if !durs.is_empty() {
                    h.observe_batch(durs, now, width);
                    durs.clear();
                }
            }
        }
        drop(state);
        if !emitted.is_empty() {
            let (staged, book) = (lock(&self.staged), read(&self.prices));
            // Rendered off the ledger lock: the correlation id written first, then the record (its opening brace cut).
            for (hub, (sealed, meta)) in emitted
                .iter()
                .filter_map(|s| hub.as_deref().map(|h| (h, s)))
            {
                let mut line = String::with_capacity(832);
                let _ = write!(
                    line,
                    r#"{{"correlation_id":"r_{:016x}","#,
                    sealed.unit.request_id
                );
                let at = line.len();
                self.record(&mut line, sealed, Some(meta), &book, &staged);
                if line.as_bytes().get(at) == Some(&b'{') {
                    line.remove(at);
                    hub.emit_stream(busbar_plugin_sdk::export::STREAM_LOGS, line.into_bytes());
                }
                if hub.has_traces() {
                    emit_unit_traces(hub, &sealed.unit);
                }
            }
        }
        self.records_notify.notify_waiters();
    }

    impl_one! {
        /// Audit (step 10): the unit is priced and sealed.
        pub fn seal(&self, unit: Unit) { self.seal_with_slots(unit, 0); }
        /// Audit (step 10) transferring `held_slots` pre-reserved plane-audit slots atomically into intake.
        pub(crate) fn seal_with_slots(&self, unit: Unit, held_slots: usize) { let linked_ms = if unit.arrived_ms != 0 { unit.arrived_ms.saturating_add(unit.total_us / 1000) } else { now_ms() }; if !self.notary_live.load(Ordering::Acquire) { self.release_plane_slots(held_slots); self.seal_batch(vec![(unit, linked_ms, 0)]); return; } let needed = if self.journal_has_store() { unit.plane_audits.len() } else { 0 }; let accounted = if held_slots > 0 || needed > 0 { let mut q = lock(&self.plane_audit.0); q.reserved_slots = q.reserved_slots.saturating_sub(held_slots); if needed == 0 { Some(0) } else if q.accounted().saturating_add(needed) <= PLANE_ROWS_MAX { q.pending_intake_rows += needed; Some(needed) } else { None } } else { Some(0) }; let Some(accounted) = accounted else { self.seal_batch(vec![(unit, linked_ms, 0)]); return; }; let overflow = { let mut q = lock(&self.intake); q.push((unit, linked_ms, accounted)); let len = q.len(); self.intake_len.store(len, Ordering::Release); len >= INTAKE_MAX }; if overflow { self.flush_intake(); } else { self.records_notify.notify_waiters(); } }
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
                self.record(
                    &mut items,
                    sealed,
                    state.sealed_meta.get(&sealed.seq),
                    &book,
                    &staged,
                );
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
            unit.classes.iter().map(|(c, m)| (c.as_str(), *m)).collect();
        for (n, (class, micros)) in classes.into_iter().enumerate() {
            let _ = write!(
                body,
                r#"{}{}:"{}""#,
                if n == 0 { "" } else { "," },
                quote(class),
                decimal(u128::from(micros), MICROS)
            );
        }
        let spend = spend_total.map(|t| quote(&decimal(t, 1000)));
        let _ = write!(
            body,
            r#"}},"fee_count":{fee_count}}},"spend_micros":{},"rate_card_version":{},"priced_by":{},"priced":{is_priced}"#,
            spend.as_deref().unwrap_or("null"),
            opt(rate_ver),
            opt(priced_by),
        );
        body
    }

    impl_one! {
        fn record(&self, out: &mut String, sealed: &Sealed, meta: Option<&SealedMeta>, book: &prices::Book, staged: &[prices::Entry]) { let unit = &sealed.unit; let sealed_rate_ver = meta.and_then(|m| m.rate_ver.as_deref()); let (fee_count, spend_total, priced_by, is_priced) = if let Some((ver, wall)) = unit.money.then(|| meta.and_then(|m| m.era_ver.as_deref().map(|v| (v, m.era_wall)))).flatten() { match lookup_sheet(book, staged, ver, wall, &unit.instance) { SheetLookup::Sheet(sheet, key) => { let (_, costs) = price_with_sheet(Some(sheet), unit); (sealed.fee_count, costs.as_ref().map(|(_, t)| *t), costs.as_ref().map(|_| body::hex(&key)), costs.is_some()) } SheetLookup::UnpricedPlane(_) => (sealed.fee_count, None, None, false), SheetLookup::NoHistory => (sealed.fee_count, sealed.costs.as_ref().map(|(_, t)| *t), sealed_rate_ver.filter(|_| sealed.costs.is_some()).map(str::to_owned), sealed.costs.is_some()) } } else { (sealed.fee_count, sealed.costs.as_ref().map(|(_, t)| *t), sealed_rate_ver.filter(|_| sealed.costs.is_some()).map(str::to_owned), sealed.costs.is_some()) }; let chain_seq = meta.map_or(sealed.seq, |m| m.chain_seq); let body = self.record_body(sealed, chain_seq, fee_count, spend_total, sealed_rate_ver, priced_by.as_deref(), is_priced); let hash = meta.map_or_else(|| body::hex(&busbar_crypto::sha256(body.as_bytes())), |m| m.hash.clone()); let _ = write!(out, r#"{body},"hash":"{hash}"}}"#); }
    }

    impl_one! {
        pub fn usage(&self, name_of: &dyn Fn(&str) -> Option<String>) -> String { self.flush_intake(); let now = now_ms() / 1000; let start = now / DAY_S * DAY_S; let cells = { let state = self.state(); meter_cells(&state).filter(|(cell, _)| cell.day == start).map(|(cell, n)| (cell.clone(), n)).collect::<Vec<_>>() }; let (staged, book, cards) = (lock(&self.staged), read(&self.prices), read(&self.cards)); self.render_usage((now, start), &cells, (&book, None, &staged, &cards), name_of).unwrap_or_default() }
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
        // RM15 + P2-M12 + H11: refresh rate-card book from Store on explicit historical queries; fail 503 on Store error
        // and resolve bounded queries against the freshly loaded request-local snapshot while validating versions against full history.
        let bounded_books = match (as_of, store) {
            (Some(key), Some(store)) => {
                let prev = Arc::clone(&read(&self.prices));
                let fresh = match prices::read_cached(store, Some(&prev)).await {
                    Ok(p) => {
                        self.clear_prices_error();
                        p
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
                };
                let bounded_book = fresh.at_boundary(key).ok_or_else(|| {
                    (
                        "invalid_query_value",
                        "as_of: unknown rate-card history key".to_owned(),
                    )
                })?;
                self.publish_prices(Arc::clone(&fresh));
                Some((Arc::new(bounded_book), fresh))
            }
            (Some(key), None) => {
                self.check_prices_ok()?;
                let full = Arc::clone(&read(&self.prices));
                let bounded_book = full.at_boundary(key).ok_or_else(|| {
                    (
                        "invalid_query_value",
                        "as_of: unknown rate-card history key".to_owned(),
                    )
                })?;
                Some((Arc::new(bounded_book), full))
            }
            (None, _) => {
                self.check_prices_ok()?;
                None
            }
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
                    // M3 + RH15 + P2-H12/H13: refuse ambiguous snapshots during unresolved evicted commits and retry on epoch changes.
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
        let (book, mut full_book, staged) = match bounded_books {
            Some((b, f)) => {
                let st = lock(&self.staged);
                let cur = Arc::clone(&read(&self.prices));
                let latest = if cur.generation >= f.generation {
                    cur
                } else {
                    f
                };
                (b, Some(latest), st.clone())
            }
            None => {
                let st = lock(&self.staged);
                let bk = Arc::clone(&read(&self.prices));
                (bk, None, st.clone())
            }
        };
        let rendered = {
            let cards = read(&self.cards);
            self.render_usage(
                (now, start),
                &cells,
                (&book, full_book.as_deref(), &staged, &cards),
                name_of,
            )
        };
        if let (Err(("price_history_corrupt", _)), Some(prev_full), Some(st_store)) =
            (&rendered, full_book.as_ref(), store)
        {
            if let Ok(refreshed) = prices::read_cached(st_store, Some(prev_full)).await {
                if refreshed.generation != prev_full.generation {
                    self.clear_prices_error();
                    self.publish_prices(Arc::clone(&refreshed));
                    full_book = Some(refreshed);
                    let st2 = lock(&self.staged).clone();
                    let cards = read(&self.cards);
                    return self.render_usage(
                        (now, start),
                        &cells,
                        (&book, full_book.as_deref(), &st2, &cards),
                        name_of,
                    );
                }
            }
        }
        rendered
    }

    fn render_usage(
        &self,
        (now, start): (u64, u64),
        cells: &[(money::Cell, u128)],
        (book, full_book, staged, cards): UsagePrices<'_>,
        name_of: &dyn Fn(&str) -> Option<String>,
    ) -> Result<String, (&'static str, String)> {
        let mut total = Tally::default();
        let mut members: BTreeMap<(String, String, String), Tally> = BTreeMap::new();
        let mut keys: BTreeMap<String, Tally> = BTreeMap::new();
        let mut max_key: Option<[u8; 20]> = None;
        for (cell, n) in cells {
            let n = *n;
            let (instance, member, provider) = cell.member();
            // RH11: resolve at the cell's own pricing instant (`priced_from_ms`), never collapsing to midnight.
            let wall = cell.day.saturating_mul(1000).max(cell.priced_from_ms);
            let cost =
                price_usage_cell(book, full_book, staged, cards, cell, wall, n, &mut max_key)?;
            total.add_cell_scaled(cell, n, cost);
            let at = (instance.to_owned(), member.to_owned(), provider.to_owned());
            members
                .entry(at)
                .or_default()
                .add_cell_scaled(cell, n, cost);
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
        let declared = read(&self.attributes);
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
        drop(declared);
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
        pub fn try_key_usage(&self, id: &str, group: Option<&str>) -> Result<String, (&'static str, String)> { self.check_prices_ok()?; self.flush_intake(); let (sums, staged, book, state, cards) = (self.sums(), lock(&self.staged), read(&self.prices), self.state(), read(&self.cards)); let spend = try_use_sum_priced(&state, id, 0, true, &book, &staged, &cards)?; drop((cards, book, staged)); let requests = use_sum(&state, id, 0, true, &requests_of); let mut out = format!(r#"{{"id":{},"budget_period":"total","window_start":0,"as_of":{},"group":{},"spend_cents":{},"units":"#, quote(id), now_ms() / 1000, opt(group), spend / NANOS_PER_MINOR); units(&mut out, &sums, |unit| use_sum(&state, id, 0, true, &|c, n| units_in(&sums, c, n, unit))); drop((state, sums)); let _ = write!(out, r#","requests":{requests},"rate_headroom":null}}"#); Ok(out) }
        pub fn key_usage(&self, id: &str, group: Option<&str>) -> String { self.try_key_usage(id, group).unwrap_or_default() }
        pub fn try_ledger_totals(&self) -> Result<String, (&'static str, String)> { self.check_prices_ok()?; let (rows, refused) = self.reconciliation_and_totals()?; Ok(format!(r#"{{"rows":[{}],"refused":[{}]}}"#, rows.join(","), refused.join(","))) }
        pub fn try_ledger_reconciliation(&self) -> Result<String, (&'static str, String)> { self.check_prices_ok()?; let (_, refused) = self.reconciliation_and_totals()?; Ok(format!(r#"{{"holds":{},"discrepancies":[],"refused":[{}]}}"#, refused.is_empty(), refused.join(","))) }
        pub fn ledger_totals(&self) -> String { match self.reconciliation_and_totals() { Ok((rows, refused)) => format!(r#"{{"rows":[{}],"refused":[{}]}}"#, rows.join(","), refused.join(",")), Err((_, why)) => format!(r#"{{"rows":[],"refused":[{{"bucket":"","dimension":"nano-units","scope":"total","day":0,"lane":"","refusal":{}}}]}}"#, quote(&why)) } }
        pub fn ledger_reconciliation(&self) -> String { match self.reconciliation_and_totals() { Ok((_, refused)) => format!(r#"{{"holds":{},"discrepancies":[],"refused":[{}]}}"#, refused.is_empty(), refused.join(",")), Err((_, why)) => format!(r#"{{"holds":false,"discrepancies":[],"refused":[{{"bucket":"","dimension":"nano-units","scope":"total","day":0,"lane":"","refusal":{}}}]}}"#, quote(&why)) } }
    }

    impl_one! {
        pub(super) fn reconciliation_and_totals(&self) -> Result<Reconciliation, (&'static str, String)> { self.flush_intake(); let (staged, book, state, cards) = (lock(&self.staged), read(&self.prices), self.state(), read(&self.cards)); if let Some(why) = read(&self.prices_error).as_ref() { return Err(("price_history_corrupt", why.clone())); } let mut buckets: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new(); for (b, wins) in state.budgets.iter().chain(state.live_use.iter()) { if !b.starts_with("group:") && wins.contains_key(&0) { buckets.insert(b.as_str()); } } let (mut rows, mut refused) = (Vec::new(), Vec::new()); for bucket in buckets { let (mut nanos, mut rem, mut fees, mut bad) = (0u128, 0u128, 0u64, std::collections::BTreeSet::<(&str, String)>::new()); let iter = state.budgets.get(bucket).and_then(|w| w.get(&0)).into_iter().flatten().chain(state.live_use.get(bucket).and_then(|w| w.get(&0)).into_iter().flatten()); for (c, &n) in iter { match &c.counter { money::Counter::Requests => {} money::Counter::Billable => { fees = fees.saturating_add(u64::try_from(n).unwrap_or(u64::MAX)); let (i, m) = c.member(); match use_sheet(&book, &staged, &cards, c, i) { Ok(Some(s)) => { if let Ok(sc) = try_price_scaled(s, i, m, &c.counter, n) { add_scaled(&mut nanos, &mut rem, sc); } } Ok(None) => {} Err(("price_history_corrupt", why)) => return Err(("price_history_corrupt", why)), Err((_, why)) => { bad.insert((m, why)); } } } money::Counter::Unit(cls) if c.member().1.is_empty() && matches!(cls.as_str(), "per_request" | "per_session") => { fees = fees.saturating_add(u64::try_from(n / MICROS).unwrap_or(u64::MAX)); let (i, m) = c.member(); match use_sheet(&book, &staged, &cards, c, i) { Ok(Some(s)) => { if let Ok(sc) = try_price_scaled(s, i, m, &c.counter, n) { add_scaled(&mut nanos, &mut rem, sc); } } Ok(None) => {} Err(("price_history_corrupt", why)) => return Err(("price_history_corrupt", why)), Err((_, why)) => { bad.insert((m, why)); } } } money::Counter::Unit(_) => { let (instance, member) = c.member(); if let Err((_, why)) = check_memberless(instance, member, &c.counter, n) { bad.insert((member, why)); } else { match use_sheet(&book, &staged, &cards, c, instance) { Ok(Some(sheet)) => match try_price_scaled(sheet, instance, member, &c.counter, n) { Ok(sc) => add_scaled(&mut nanos, &mut rem, sc), Err((_, why)) => { bad.insert((member, why)); } }, Ok(None) => {} Err(("price_history_corrupt", why)) => return Err(("price_history_corrupt", why)), Err((_, why)) => { bad.insert((member, why)); } } } } } } if !bad.is_empty() { for (lane, why) in bad { refused.push(format!(r#"{{"bucket":{},"dimension":"nano-units","scope":"total","day":0,"lane":{},"refusal":{}}}"#, quote(bucket), quote(lane), quote(&why))); } } else { let micros = nanos / 1000; if micros > 0 || nanos > 0 || fees > 0 { let pn = micros.saturating_mul(1000); rows.push(format!(r#"{{"bucket":{},"day":0,"lane":"","provider":"","priced_nanos":"{pn}","priced_micros":"{micros}","fee_count":{fees}}}"#, quote(bucket))); } } } Ok((rows, refused)) }
    }
}

enum SheetLookup<'a> {
    Sheet(&'a RateCard, [u8; 20]),
    UnpricedPlane([u8; 20]),
    NoHistory,
}

fn lookup_sheet<'a>(
    book: &'a prices::Book,
    staged: &'a [prices::Entry],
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
    fn seal_arrival_price(unit: &mut Unit, arrival_entry: Option<&prices::Entry>, cards: &[(String, RateCard)]) -> ArrivalPrice { if !unit.money { return (0, Some((vec![0; unit.classes.len()], 0)), None); } else if let Some(entry) = arrival_entry { let key_hex = body::hex(&entry.key); return match entry.rate_sheet(&unit.instance) { Some(sheet) => { let (req_fee, fc, cs) = price_with_req_sheet(Some(sheet), unit); unit.request_fees = Some(req_fee); (fc, cs, Some(key_hex)) } None => { let req_fee = unit.request_fees.unwrap_or(0); unit.request_fees = Some(req_fee); (req_fee.saturating_add(unit.session_fees), None, Some(key_hex)) } }; } let (req_fee, fc, cs) = price_with_req(cards, unit); unit.request_fees = Some(req_fee); (fc, cs, None) }
    fn price_usage_cell(book: &prices::Book, full_book: Option<&prices::Book>, staged: &[prices::Entry], cards: &[(String, RateCard)], cell: &money::Cell, wall: u64, n: u128, max_key: &mut Option<[u8; 20]>) -> Result<(u128, u128), (&'static str, String)> { let (instance, member, _) = cell.member(); check_memberless(instance, member, &cell.counter, n)?; let bounded = full_book.is_some(); let mut bump = |k: [u8; 20]| *max_key = Some(max_key.map_or(k, |p| p.max(k))); let unpriced = |msg: String| if n > 0 && !matches!(cell.counter, money::Counter::Requests) { Err(("unpriced_class", msg)) } else { Ok((0, 0)) }; let known_beyond = full_book.is_some_and(|fb| fb.has_version(&cell.version) || cell.version.strip_prefix(prices::VERSION_PREFIX).is_some_and(|w| staged.iter().any(|e| e.id == w))); match lookup_sheet(book, if bounded { &[] } else { staged }, &cell.version, wall, instance) { SheetLookup::Sheet(sheet, k) => { bump(k); try_price_scaled(sheet, instance, member, &cell.counter, n) } SheetLookup::UnpricedPlane(k) => { bump(k); if bounded { unpriced(format!("historical rate card at as_of has no sheet for `{instance}`")) } else { Ok((0, 0)) } } SheetLookup::NoHistory if cell.version.starts_with(prices::VERSION_PREFIX) && !known_beyond => Err(("price_history_corrupt", format!("missing historical rate card `{}`", cell.version))), SheetLookup::NoHistory if bounded => match book.resolve_at_ref(wall, instance) { Some((Some(sheet), k)) => { bump(k); try_price_scaled(sheet, instance, member, &cell.counter, n) } Some((None, k)) => { bump(k); unpriced(format!("historical rate card at as_of has no sheet for `{instance}`")) } None => unpriced(format!("historical rate card at as_of has no entry for `{instance}`")) }, SheetLookup::NoHistory => try_price_cards_scaled(cards, instance, member, &cell.counter, n) } }
    fn price_with_req_sheet(sheet: Option<&RateCard>, unit: &Unit) -> (u32, u32, Option<(Vec<u128>, u128)>) { if !unit.money { return (0, 0, Some((vec![0; unit.classes.len()], 0))); } let req_fee = unit.request_fees.unwrap_or_else(|| u32::from(matches!(unit.end, End::Completed | End::CallerGone) && unit.status < 400 && sheet.is_some_and(|s| s.fee_minor > 0))); let sess_fee = unit.session_fees; let fee_count = req_fee.saturating_add(sess_fee); let fee = |n: u32, m: u128| u128::from(n).saturating_mul(m).saturating_mul(NANOS_PER_MINOR); let fee_total = sheet.map_or(0, |c| fee(req_fee, c.fee_minor).saturating_add(fee(sess_fee, c.session_fee_minor))); let Some(s) = sheet else { return (req_fee, fee_count, None); }; let has_nonzero = unit.classes.iter().any(|(_, m)| *m > 0); let Some(lane) = unit.member.as_deref().and_then(|m| s.lane(m)) else { return (req_fee, fee_count, (!has_nonzero && fee_total > 0).then(|| (vec![0; unit.classes.len()], fee_total))); }; let (mut costs, mut total, mut rem) = (Vec::with_capacity(unit.classes.len()), fee_total, 0u128); for (c, m) in &unit.classes { if *m == 0 { costs.push(0); continue; } let Some(&(_, rate)) = lane.iter().find(|(k, _)| k == c) else { return (req_fee, fee_count, None); }; let n = u128::from(*m); let (q, rp) = ((n / MICROS).saturating_mul(rate), (n % MICROS).saturating_mul(rate)); let sc = (q.saturating_add(rp / MICROS), rp % MICROS); costs.push(sc.0); add_scaled(&mut total, &mut rem, sc); } (req_fee, fee_count, Some((costs, total))) }
    fn price_with_req(cards: &[(String, RateCard)], unit: &Unit) -> (u32, u32, Option<(Vec<u128>, u128)>) { let sheet = cards.iter().find(|(i, _)| *i == unit.instance).map(|(_, s)| s); price_with_req_sheet(sheet, unit) }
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
        fn write_members(&self, out: &mut String) { let _ = write!(out, r#""requests":{},"spend_micros":{},"classes":{{"#, self.requests, self.spend / 1000); for (n, (class, (count, cost, _))) in self.classes.iter().enumerate() { let _ = write!(out, r#"{}{}:{{"count":{},"cost":{}}}"#, if n == 0 { "" } else { "," }, quote(class), decimal(*count, MICROS), cost / 1000); } out.push('}'); }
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

/// `value` summed over `group`'s budget cells of the window at `start` (rc1's budget cell reader): every node's committed
/// usage as boot read it, and (`live`) every cell this process sealed.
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
    /// Every metering cell the usage readers sum: every node's committed totals as boot read them, and every cell this
    /// process sealed (rc1's readers: the committed rows plus this node's own and held totals).
    fn meter_cells(state: &State) -> impl Iterator<Item = (&money::Cell, u128)> { state.past.iter().chain(state.live_meter.iter()).map(|(cell, n)| (cell, *n)) }
}

impl_one! {
    /// Estimates worst-case monetary spend in nanos from `fee_minor` + max lane cost for configured `expected_units`.
    fn money_estimate_of(cards: &[(String, RateCard)], expected: &[(String, u64)], candidates: Option<&[String]>) -> u128 { cards.iter().map(|(_, s)| { let fee = s.fee_minor.saturating_mul(NANOS_PER_MINOR); let lane_max = if expected.is_empty() { 0 } else { s.lanes.iter().filter(|(m, _)| candidates.is_none_or(|ms| ms.iter().any(|x| x == m))).map(|(_, rates)| expected.iter().fold(0u128, |acc, (cls, n)| acc.saturating_add(u128::from(*n).saturating_mul(rates.iter().find(|(rc, _)| rc == cls).map_or(0u128, |(_, r)| *r))))).max().unwrap_or(0) }; fee.saturating_add(lane_max) }).max().unwrap_or(0) }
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
            .and_then(|s| try_price_scaled(s, cell.member().0, cell.member().1, &cell.counter, n).ok())
            .map_or(0, |(q, _)| q)
    }
}

fn use_sheet<'a>(
    book: &'a prices::Book,
    staged: &'a [prices::Entry],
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
    fn try_use_sum_priced(state: &State, bucket: &str, window: u64, with_live: bool, book: &prices::Book, staged: &[prices::Entry], cards: &[(String, RateCard)]) -> Result<u128, (&'static str, String)> { let (mut sum, mut rem) = (0u128, 0u128); let mut cache: std::collections::HashMap<(&str, &str), Option<&RateCard>> = std::collections::HashMap::new(); for map in [Some(&state.budgets), with_live.then_some(&state.live_use)].into_iter().flatten() { if let Some(cells) = map.get(bucket).and_then(|w| w.get(&window)) { for (cell, &n) in cells { let (i, m) = cell.member(); check_memberless(i, m, &cell.counter, n)?; let sheet = if let Some(&cached) = cache.get(&(cell.era.as_str(), i)) { cached } else { let resolved = use_sheet(book, staged, cards, cell, i)?; cache.insert((cell.era.as_str(), i), resolved); resolved }; if let Some(s) = sheet { add_scaled(&mut sum, &mut rem, try_price_scaled(s, i, m, &cell.counter, n)?); } } } } Ok(sum) }
    fn try_price_cards_scaled(cards: &[(String, RateCard)], instance: &str, member: &str, counter: &money::Counter, n: u128) -> Result<(u128, u128), (&'static str, String)> { check_memberless(instance, member, counter, n)?; match cards.iter().find(|(at, _)| at == instance) { Some((_, s)) => try_price_scaled(s, instance, member, counter, n), None => Ok((0, 0)) } }
    /// Exact fixed-point pricing `(whole_nanos, rem_over_micros)` that rejects both missing lanes and missing reached classes.
    fn try_price_scaled(sheet: &RateCard, instance: &str, member: &str, counter: &money::Counter, n: u128) -> Result<(u128, u128), (&'static str, String)> { check_memberless(instance, member, counter, n)?; let base_fee = if sheet.fee_minor > 0 { sheet.fee_minor } else { sheet.session_fee_minor }; match counter { money::Counter::Requests => Ok((0, 0)), money::Counter::Billable => Ok((n.saturating_mul(base_fee).saturating_mul(NANOS_PER_MINOR), 0)), money::Counter::Unit(class) if member.is_empty() && matches!(class.as_str(), "per_request" | "per_session") => { let fee = if class == "per_session" { sheet.session_fee_minor } else { sheet.fee_minor }; let rate = fee.saturating_mul(NANOS_PER_MINOR); let q = (n / MICROS).saturating_mul(rate); let rp = (n % MICROS).saturating_mul(rate); Ok((q.saturating_add(rp / MICROS), rp % MICROS)) } money::Counter::Unit(class) => { if n == 0 { return Ok((0, 0)); } let Some(lane) = sheet.lane(member) else { return Err(("unpriced_class", format!("rate card for `{instance}` has no lane for `{member}`"))); }; let Some(&(_, rate)) = lane.iter().find(|(c, _)| c == class) else { return Err(("unpriced_class", format!("rate card for `{instance}` lane `{member}` has no price for class `{class}`"))); }; let q = (n / MICROS).saturating_mul(rate); let rp = (n % MICROS).saturating_mul(rate); Ok((q.saturating_add(rp / MICROS), rp % MICROS)) } } }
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
            r#"{}{{"unit":{},"count":{}}}"#,
            if out.ends_with('[') { "" } else { "," },
            quote(&sum.name),
            decimal(count(&sum.name), MICROS)
        );
    }
    out.push(']');
}

/// The budget buckets a unit of `key` in `group` charges at `now` (seconds): the key's own (its lifetime window 0, rc1's
/// key bucket), and each group of its chain at each window its limits count, once.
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

/// rc1's refusal of a unit past `limit` of `group` at `now` (seconds), naming the bucket (rc1's `RefusalText`), with
/// the wait to the window's roll.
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
    }
}

impl_one! {
    fn attributes(unit: &Unit) -> String { let mut out = String::from("{"); for (n, (name, value)) in unit.attributes.iter().enumerate() { let sep = if n == 0 { "" } else { "," }; let _ = write!(out, "{sep}{}:{}", quote(name), quote(value)); } out.push('}'); out }
    fn target(unit: &Unit) -> Option<String> { if let Some(m) = &unit.member { Some(format!("{}\u{1f}{m}", unit.instance)) } else if !unit.instance.is_empty() && unit.attempts == 0 && unit.end == End::Completed { Some(format!("{}\u{1f}", unit.instance)) } else { None } }
    fn outcome(end: End) -> &'static str { match end { End::Completed => "completed", End::Refused(_) => "refused", End::Failed => "failed", End::CallerGone => "aborted" } }
    fn finish(end: End) -> &'static str { match end { End::Completed => "complete", End::CallerGone => "partial", End::Refused(_) | End::Failed => "error" } }
    fn delivery(unit: &Unit) -> (&'static str, Option<&'static str>) { match unit.end { End::CallerGone if unit.body_bytes > 0 => ("part", Some("caller_gone")), End::CallerGone => ("none", Some("caller_gone")), _ if unit.status == 0 => ("none", Some("transport_fault")), _ => ("whole", None) } }
}

/// `value / scale` as exact decimal text (`7`, `7.5`).
fn decimal(value: u128, scale: u128) -> String {
    let (whole, mut frac) = (value / scale, value % scale);
    if frac == 0 {
        return whole.to_string();
    }
    let mut digits = String::new();
    let mut unit = scale / 10;
    while frac > 0 && unit > 0 {
        digits.push(char::from(b'0' + u8::try_from(frac / unit).unwrap_or(0)));
        frac %= unit;
        unit /= 10;
    }
    format!("{whole}.{digits}")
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

    #[test]
    fn admit_and_budget_dried_flush_and_recheck_pending_intake_when_notary_live() {
        let sheet = RateCard {
            lanes: vec![("m".to_owned(), Vec::new())],
            fee_minor: 10,
            session_fee_minor: 0,
        };
        let group = Group {
            name: "g".into(),
            parent: None,
            limits: vec![Limit::new(Metric::Budget, 10, None)],
        };
        let ledger = Arc::new(Ledger::new(vec![("llm".into(), sheet)], vec![group]));
        ledger.notary_live.store(true, Ordering::Release);
        let make_unit = || Unit {
            instance: "llm".into(),
            member: Some("m".into()),
            key: Some("vk_a".into()),
            group: Some("g".into()),
            money: true,
            status: 200,
            arrived_ms: now_ms(),
            ..Unit::default()
        };
        // With notary_live=true, seal() queues into intake without draining synchronously.
        ledger.seal(make_unit());
        assert_eq!(ledger.intake_len.load(Ordering::Acquire), 1);
        // A zero-fee probe: only the drained, already-sealed unit can exhaust the budget.
        let probe = Unit {
            request_fees: Some(0),
            ..make_unit()
        };
        assert!(
            ledger.budget_dried(Some("g"), &probe),
            "budget_dried must drain pending intake and observe exhausted budget"
        );
        assert_eq!(ledger.intake_len.load(Ordering::Acquire), 0);
        assert!(
            ledger.admit(Some("g"), true).is_err(),
            "admit must drain pending intake and refuse once budget is exhausted"
        );

        // Concurrent completion pushing to intake AFTER admit()'s initial check while state is locked
        // must be caught by the post-lock re-check (failing on the old code that only flushed once before locking).
        let ledger2 = Arc::new(Ledger::new(
            vec![(
                "llm".into(),
                RateCard {
                    lanes: vec![("m".to_owned(), Vec::new())],
                    fee_minor: 10,
                    session_fee_minor: 0,
                },
            )],
            vec![Group {
                name: "g".into(),
                parent: None,
                limits: vec![Limit::new(Metric::Budget, 10, None)],
            }],
        ));
        ledger2.notary_live.store(true, Ordering::Release);
        let state_guard = ledger2.state();
        let l_bg = Arc::clone(&ledger2);
        let handle = std::thread::spawn(move || l_bg.admit(Some("g"), true).is_err());
        // Give admit() time to pass its initial check (when intake is empty) and block on self.state().
        std::thread::sleep(std::time::Duration::from_millis(200));
        // Now push a budget-exhausting completion into intake while state_guard is still held.
        ledger2.seal(make_unit());
        assert_eq!(ledger2.intake_len.load(Ordering::Acquire), 1);
        drop(state_guard);
        assert!(
            handle.join().expect("join"),
            "admit waiting on state must re-check intake and refuse exhausted budget"
        );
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
        ledger.latch.open(now_ms(), 60_000);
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
        // P2-M1 / RM1: inject 3 lost replies (1 initial + 2 redrives) so readback path actually executes.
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
        // M2: fast and slow member_set limits enforce independently.
        let mut h_fast = ledger.admit_for(Some("g"), Some("fast"), false).expect("fast 1"); assert!(ledger.admit_for(Some("g"), Some("fast"), false).is_err(), "fast cap reached"); let _h_slow = ledger.admit_for(Some("g"), Some("slow"), false).expect("slow unaffected by fast");
        // M1: reorder limits across remeter; refund + re-admit must still target the exact limit key.
        ledger.govern( 2, vec![Group { name: "g".into(), parent: None, limits: vec![req_all, req_slow, req_fast], }], Vec::new(), ); assert!(ledger.admit_for(Some("g"), Some("fast"), false).is_err(), "fast count must survive reorder"); h_fast.refund(); let _h_fast2 = ledger.admit_for(Some("g"), Some("fast"), false).expect("refund after reorder must free exact bucket");
        // M2: group usage reports member_set on scoped buckets and omits it on group-wide buckets.
        let usage = ledger.try_group_usage("g").expect("usage").expect("group exists"); assert!(usage.contains(r#""member_set":"fast""#), "{usage}"); assert!(usage.contains(r#""member_set":"slow""#), "{usage}");
        // M21: duplicate limits report the effective minimum cap independently of limit order.
        let dup_a = Limit::new(Metric::Requests, 3, Some(Per::Minute)); let dup_b = Limit::new(Metric::Requests, 2, Some(Per::Minute)); ledger.govern( 3, vec![Group { name: "dup".into(), parent: None, limits: vec![dup_a.clone(), dup_b.clone()] }], Vec::new(), ); let u1 = ledger.try_group_usage("dup").expect("u1").expect("dup"); assert!(u1.contains(r#""requests_cap":2"#), "{u1}"); ledger.govern( 4, vec![Group { name: "dup".into(), parent: None, limits: vec![dup_b, dup_a] }], Vec::new(), ); let u2 = ledger.try_group_usage("dup").expect("u2").expect("dup"); assert!(u2.contains(r#""requests_cap":2"#), "{u2}"); }
    #[test]
    fn corrupt_prices_fail_closed_and_reconciliation_reports_all_refused_lanes() { let ledger = Ledger::new(Vec::new(), Vec::new()); ledger.govern( 1, vec![Group { name: "g".into(), parent: None, limits: vec![Limit::new(Metric::Budget, 100, Some(Per::Day))], }], Vec::new(), );
        // H4: note_prices_error refuses accounting reads and admission until cleared.
        ledger.note_prices_error("corrupt active price row"); assert!(ledger.admit(Some("g"), true).is_err()); assert_eq!(ledger.try_group_usage("g").unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.try_key_usage("k1", None).unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.try_ledger_reconciliation().unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.reconciliation_and_totals().unwrap_err().0, "price_history_corrupt"); ledger.clear_prices_error(); assert!(ledger.try_group_usage("g").is_ok());
        // H4: missing versioned historical rate card on a budget cell fails reconciliation/totals with price_history_corrupt.
        { let mut st = ledger.state(); st.budgets.entry("vk_missing".into()).or_default().entry(0).or_default().insert( money::Use { bucket: "vk_missing".into(), window: 0, lane: "llm\u{1f}m".into(), counter: money::Counter::Unit("input".into()), era: format!("0@{}000000000000000000000000", prices::VERSION_PREFIX), }, 1_000_000, ); } assert_eq!(ledger.try_ledger_reconciliation().unwrap_err().0, "price_history_corrupt"); assert_eq!(ledger.try_ledger_totals().unwrap_err().0, "price_history_corrupt"); ledger.state().budgets.remove("vk_missing");
        // M15: reconciliation reports ALL distinct refused lanes per key, not only the first.
        ledger.recard( vec![( "llm".into(), RateCard { lanes: vec![("priced".into(), vec![("input".into(), 1_000)])], fee_minor: 0, session_fee_minor: 0, }, )], Vec::new(), Vec::new(), ); for model in ["unpriced_a", "unpriced_b"] { ledger.seal(Unit { arrived_ms: now_ms(), instance: "llm".into(), key: Some("vk_1".into()), member: Some(model.into()), money: true, classes: vec![("input".into(), 1_000_000)], status: 200, ..Unit::default() }); } let (_, refused) = ledger.reconciliation_and_totals().expect("unpriced lanes are refusals, not history corruption"); assert!(refused.iter().any(|r| r.contains("unpriced_a")), "{refused:?}");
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
        // Verify unchanged-generation cache reuse (M25).
        let book3 = crate::journal::fixture::run(async { prices::read_cached(&store, Some(&book2)).await.expect("cached reuse") }); assert!(Arc::ptr_eq(&book2, &book3), "unchanged generation must reuse cached Book");
    }
    #[test]
    fn monetary_budget_reserves_expected_units_across_scoped_and_unscoped_holds() { let mut lim_exp = Limit::new(Metric::Budget, 1, Some(Per::Day)); lim_exp.member_set = Some("expensive".into()); let lim_all = Limit::new(Metric::Budget, 1, Some(Per::Day)); let ledger = Ledger::new( vec![( "llm".into(), RateCard { lanes: vec![("m-exp".into(), vec![("input".into(), 5_000_000)])], fee_minor: 0, session_fee_minor: 0, }, )], vec![ Group { name: "scoped".into(), parent: None, limits: vec![lim_exp], }, Group { name: "unscoped".into(), parent: None, limits: vec![lim_all], }, ], ); ledger.set_expected(vec![("input".into(), 2)]); let mut h_exp = ledger.admit(Some("scoped"), true).expect("early hold"); h_exp.admit_member_set(Some("scoped"), "expensive", true).expect("first expensive hold (10M <= 10M)"); assert!(ledger.admit_for(Some("scoped"), Some("expensive"), true).is_err(), "concurrent expensive request must be refused while 10M expected usage is reserved"); drop(h_exp); let _h_exp2 = ledger.admit_for(Some("scoped"), Some("expensive"), true).expect("dropping hold releases reservation"); let h_all = ledger.admit(Some("unscoped"), true).expect("first unscoped hold reserves max 10M"); assert!(ledger.admit(Some("unscoped"), true).is_err(), "concurrent unscoped request must be refused while expected usage is held"); drop(h_all); let _h_all2 = ledger.admit(Some("unscoped"), true).expect("dropping unscoped hold frees budget"); }
    #[test]
    fn scoped_monetary_budget_isolates_candidate_member_sets() { let mut lim_exp = Limit::new(Metric::Budget, 1, Some(Per::Day)); lim_exp.member_set = Some("expensive".into()); let mut lim_cheap = Limit::new(Metric::Budget, 1, Some(Per::Day)); lim_cheap.member_set = Some("cheap".into()); let ledger = Ledger::new( vec![( "llm".into(), RateCard { lanes: vec![ ("m-exp".into(), vec![("input".into(), 5_000_000)]), ("m-cheap".into(), vec![("input".into(), 1_000_000)]), ], fee_minor: 0, session_fee_minor: 0, }, )], vec![Group { name: "g".into(), parent: None, limits: vec![lim_exp, lim_cheap], }], ); ledger.set_expected(vec![("input".into(), 2)]); ledger.set_member_sets(vec![ ("expensive".into(), vec!["m-exp".into()]), ("cheap".into(), vec!["m-cheap".into()]), ]); let _h_exp = ledger.admit_for(Some("g"), Some("expensive"), true).expect("expensive fits once"); assert!(ledger.admit_for(Some("g"), Some("expensive"), true).is_err(), "second expensive hold blocked"); let _h_cheap = ledger.admit_for(Some("g"), Some("cheap"), true).expect("cheap set uses its own 2M lane estimate"); }
    }

    #[test]
    fn by_member_suppresses_zero_fee_row_and_keeps_positive_fee_row() {
        use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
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
}
