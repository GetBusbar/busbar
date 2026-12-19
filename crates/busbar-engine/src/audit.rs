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
pub use journal::{audit_position, AdminRow};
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
    fn bucket_of(group: &Group, limit: &Limit) -> String { bucket_id(&group.name, limit.per.unwrap_or(Per::Total).word(), None) }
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

/// One plane-emitted audit row: outcome, action, resource, actor, the unit's id and its plane instance.
type PlaneRow = (&'static str, String, String, String, String, String);

impl_one! { fn plane_row(r: &PlaneRow) -> AdminRow<'_> { AdminRow { outcome: r.0, action: &r.1, resource: &r.2, actor: &r.3, request_id: Some(&r.4), kind: Some("plane"), instance: Some(&r.5), ..AdminRow::default() } } }

/// Two-level budget index `(bucket -> window_start -> Use -> total)` for O(1)-ish zero-alloc `use_sum`.
type UseIndex = BTreeMap<String, BTreeMap<u64, BTreeMap<money::Use, u128>>>;

/// The counters the limits read.
#[derive(Debug, Default)]
struct State {
    seq: u64,
    sealed: VecDeque<Arc<Sealed>>,
    /// Each `requests` limit's window start and count, indexed by group name then limit position.
    admitted: BTreeMap<String, Vec<(u64, u128)>>,
    /// Each group's requests in flight.
    inflight: BTreeMap<String, u128>,
    /// In-flight unit budget reservations `group -> limit_index -> (window_start, micros)`.
    reserved: BTreeMap<String, Vec<(u64, u128)>>,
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
    /// Answered once the notary committed the final page at shutdown.
    drained: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    /// Units queued on the request path awaiting batched linking and sealing.
    intake: Mutex<Vec<(Unit, u64)>>,
    /// The plane audit rows sealed units carried, awaiting the notary's journal write ([`PlaneRow`]).
    plane_rows: Mutex<Vec<PlaneRow>>,
    /// Active notary plane-row journal writes; readers wait until zero before returning `GET /audit`.
    plane_draining: (Mutex<usize>, std::sync::Condvar),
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
    /// The rate-sheet price history as last read (rc1's `busbar.prices1`), and the rate sheet the configuration resolved
    /// last with who resolved it, until the money task records it.
    prices: RwLock<prices::Book>,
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
    reserved: Vec<(String, usize, u64, u128)>,
    admitted: Vec<(String, usize, u64)>,
}

impl Hold<'_> {
    /// Refunds request-count admissions when a hook gate vetoes the unit before money moves.
    pub fn refund(&mut self) {
        if self.admitted.is_empty() {
            return;
        }
        let mut state = self.ledger.state();
        for (group, at, start) in self.admitted.drain(..) {
            if let Some((since, count)) = state
                .admitted
                .get_mut(group.as_str())
                .and_then(|slots| slots.get_mut(at))
            {
                if *since == start {
                    *count = count.saturating_sub(1);
                }
            }
        }
    }

    impl_one! {
        /// Converts a borrowed hold into an owned hold for a spawned long-lived session.
        pub fn into_owned(mut self, ledger: Arc<Ledger>) -> OwnedHold { OwnedHold { ledger, held: std::mem::take(&mut self.held), reserved: std::mem::take(&mut self.reserved), } }
    }
}

/// Owned form of [`Hold`] for detached/media sessions that outlive their HTTP request.
#[derive(Debug)]
pub struct OwnedHold {
    ledger: Arc<Ledger>,
    held: Vec<String>,
    reserved: Vec<(String, usize, u64, u128)>,
}

impl Drop for OwnedHold {
    fn drop(&mut self) {
        release_hold(&self.ledger, &self.held, &self.reserved);
    }
}

fn release_hold(ledger: &Ledger, held: &[String], reserved: &[(String, usize, u64, u128)]) {
    if held.is_empty() && reserved.is_empty() {
        return;
    }
    let mut state = ledger.state();
    for group in held {
        if let Some(count) = state.inflight.get_mut(group) {
            *count = count.saturating_sub(1);
        }
    }
    for (group, at, start, micros) in reserved {
        if let Some((since, held_amt)) = state
            .reserved
            .get_mut(group.as_str())
            .and_then(|slots| slots.get_mut(*at))
        {
            if *since == *start {
                *held_amt = held_amt.saturating_sub(*micros);
            }
        }
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        release_hold(self.ledger, &self.held, &self.reserved);
    }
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
    fn win_get(map: &BTreeMap<String, Vec<(u64, u128)>>, g: &str, at: usize, start: u64) -> u128 { map.get(g).and_then(|s| s.get(at)).filter(|(since, _)| *since == start).map_or(0, |(_, v)| *v) }
    fn win_add(map: &mut BTreeMap<String, Vec<(u64, u128)>>, g: &str, at: usize, start: u64, delta: u128) { let slots = match map.get_mut(g) { Some(s) => s, None => map.entry(g.to_owned()).or_default() }; if slots.len() <= at { slots.resize(at + 1, (0, 0)); } let slot = &mut slots[at]; if slot.0 != start { *slot = (start, 0); } slot.1 = slot.1.saturating_add(delta); }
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
        /// Hydrates and persists the admin/node audit journal in `store`.
        pub fn attach_journal_store(&self, store: Arc<crate::store::CoreStore>) -> Result<(), String> { self.journal.attach_store(store) }
        fn state(&self) -> MutexGuard<'_, State> { lock(&self.state) }
        fn tree(&self) -> RwLockReadGuard<'_, Tree> { read(&self.tree) }
        /// The rate era in force at `at_ms` (rc1's `RawRateEra`): its effective start and the version metering rows name it
        /// by (`busbar.rate_card.entry.v1:<id>`). `None` before the history is read.
        pub fn era(&self, at_ms: u64) -> Option<(u64, String)> { Self::era_at(&lock(&self.staged), &read(&self.prices), at_ms) }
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
    }

    /// The rate cards the configuration resolved (`Settled::rate_card_bytes` of the opened planes' terms; boot, an apply or a
    /// reload), resolved by `actor`: the money task records them in the price history (rc1's change entry).
    pub fn rated(&self, resolved: &[u8], actor: &str) {
        let Some(sheet) = prices::stored_sheet(resolved) else {
            return;
        };
        let book = read(&self.prices).clone();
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

    /// The price history read again from the store.
    async fn reprice(&self, store: &crate::store::CoreStore) {
        match prices::read(store).await {
            Ok(book) => *write(&self.prices) = book,
            Err(why) => crate::pipeline::warn(&why),
        }
    }

    fn entry_key(&self, book: &prices::Book) -> [u8; 20] {
        let counter = self.entries.1.fetch_add(1, Ordering::Relaxed);
        prices::next_key(book, self.entries.0, counter, now_ms())
    }

    /// THE MONEY TASK'S PRICE STEP (rc1's own flow): a rate sheet resolved before the history was read is staged now;
    /// then each staged entry in turn is prepared, its activation authorized and activated, and the history read
    /// again. One the history moved under is rebased onto the entry now in force, keeping its key (units already name
    /// it), and tried again next tick.
    async fn record_rates(&self, store: &crate::store::CoreStore) {
        if !self.rates_dirty.load(Ordering::Acquire) {
            return;
        }
        let due = lock(&self.rated).take();
        if let Some((sheet, actor)) = due {
            let book = read(&self.prices).clone();
            self.stage(&book, sheet, &actor);
        }
        loop {
            let front = {
                let staged = lock(&self.staged);
                let Some(front) = staged.first().cloned() else {
                    let rated = lock(&self.rated);
                    if rated.is_none() {
                        self.rates_dirty.store(false, Ordering::Release);
                    }
                    return;
                };
                front
            };
            let book = read(&self.prices).clone();
            let activated = prices::activate(store, &book, &front).await;
            self.reprice(store).await;
            let mut staged = lock(&self.staged);
            match activated {
                Ok(true) => {
                    staged.remove(0);
                }
                Ok(false) => {
                    let book = read(&self.prices);
                    if let Some(first) = staged.first_mut() {
                        prices::rebase(first, &book);
                    }
                    return;
                }
                Err(why) => {
                    crate::pipeline::warn(&why);
                    return;
                }
            }
        }
    }

    /// Stages the entry rate sheet `sheet` (resolved by `actor`) adds after the newest staged one, or after the history:
    /// its era is the one units sealed from now carry (rc1's activation barrier).
    fn stage(&self, book: &prices::Book, sheet: Vec<u8>, actor: &str) {
        let mut staged = lock(&self.staged);
        let key = self.entry_key(book);
        let after = staged.last().map(|last| prices::Book {
            entries: vec![last.clone()],
            generation: book.generation,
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
        /// The admin generation the group tree was last taken at.
        pub fn generation(&self) -> u64 { self.tree().generation }
    }

    impl_one! {
        /// Admit judges against `groups` from now on, `frozen` refused outright (taken at admin `generation`).
        pub fn govern(&self, generation: u64, groups: Vec<Group>, frozen: Vec<String>) { let mut tree = write(&self.tree); *tree = Tree { generation, groups, frozen, }; }
    }

    /// Whether units are still queued or draining, re-checked under the state lock; bounded to 4 flushes so a
    /// steady stream of concurrent seals cannot starve the caller (those are concurrent with it anyway).
    fn intake_pending(&self, flushes: &mut u32) -> bool {
        *flushes += 1;
        let queued = self.intake_len.load(Ordering::Acquire) > 0;
        *flushes <= 4 && (queued || self.intake_draining.load(Ordering::Acquire))
    }

    /// Whether `unit`'s cumulative spend (plus already-settled spend) has reached any hard budget on `group`.
    pub fn budget_dried(&self, group: Option<&str>, unit: &Unit) -> bool {
        if !unit.money || group.is_none() {
            return false;
        }
        let mut flushes = 0;
        let (tree, book, state) = loop {
            let tree = self.tree();
            let has_hard = chain(&tree.groups, group).iter().any(|g| {
                g.limits.iter().any(|l| {
                    !l.finish_on_exhaustion && l.metric == Metric::Budget && l.unit.is_none()
                })
            });
            if !has_hard {
                return false;
            }
            let (book, state) = (read(&self.prices), self.state());
            if !self.intake_pending(&mut flushes) {
                break (tree, book, state);
            }
            drop((state, book, tree));
            self.flush_intake();
        };
        let chain = chain(&tree.groups, group);
        let now = now_ms() / 1000;
        let cards = read(&self.cards);
        let (_, costs) = price_with(&cards, unit);
        let unit_total = costs.map_or(0, |(_, total)| total);
        for g in &chain {
            for limit in &g.limits {
                if limit.finish_on_exhaustion {
                    continue;
                }
                if limit.metric == Metric::Budget && limit.unit.is_none() {
                    let start = bounds(limit.per, now).map_or(0, |(start, _)| start);
                    let bucket = bucket_of(g, limit);
                    let spent = use_sum(&state, &bucket, start, true, &|c, n| {
                        priced_use_in(&book, &cards, c, n)
                    });
                    if spent.saturating_add(unit_total) >= limit.amount * NANOS_PER_MINOR {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Admit: the unit of a key in `group` on a route that moves money (`money`) or not is refused when the group or
    /// an ancestor is frozen, and held to every limit of the group and its ancestors; admitted, it is counted and
    /// holds its `concurrent` places until the hold drops.
    pub fn admit(&self, group: Option<&str>, money: bool) -> Result<Hold<'_>, Refused> {
        let mut hold = Hold {
            ledger: self,
            held: Vec::new(),
            reserved: Vec::new(),
            admitted: Vec::new(),
        };
        let fail = |metric, text, disabled, stalled| {
            Err(Refused {
                metric,
                text,
                retry_s: None,
                disabled,
                stalled,
                unit_budget: false,
            })
        };
        if money {
            let unsaved = self.latch.unsaved();
            if self.latch.stalled(unsaved, now_ms()) {
                return fail(
                    Metric::Budget,
                    "money has not been committed within the stall limit".into(),
                    false,
                    true,
                );
            }
        }
        if group.is_none() {
            return Ok(hold);
        }
        let mut flushes = 0;
        let (tree, sums, book, expected, mut state) = loop {
            let (tree, sums) = (self.tree(), self.sums());
            let groups = chain(&tree.groups, group);
            if let Some(missing) = group.filter(|_| groups.is_empty()) {
                return fail(
                    Metric::Budget,
                    format!("Your quota configuration is incomplete (group '{missing}' is not configured). Please contact your administrator."),
                    false,
                    false,
                );
            }
            if let Some(g) = groups.iter().find(|g| tree.frozen.contains(&g.name)) {
                return fail(
                    Metric::Requests,
                    format!("Your API key does not currently have access to this resource (group '{}' is disabled).", g.name),
                    true,
                    false,
                );
            }
            if groups.iter().all(|g| g.limits.is_empty()) {
                return Ok(hold);
            }
            let needs_usage = groups.iter().any(|g| {
                g.limits
                    .iter()
                    .any(|l| !matches!(l.metric, Metric::Concurrent | Metric::Requests))
            });
            let (book, expected, state) =
                (money.then(|| read(&self.prices)), read(&self.expected), self.state());
            if !needs_usage || !self.intake_pending(&mut flushes) {
                break (tree, sums, book, expected, state);
            }
            drop((state, expected, book, sums, tree));
            self.flush_intake();
        };
        let chain = chain(&tree.groups, group);
        let now = now_ms() / 1000;
        let estimate_of = |word: &str| -> u128 {
            expected
                .iter()
                .filter(|(class, _)| {
                    class == word
                        || sums
                            .iter()
                            .any(|s| s.name == word && s.classes.iter().any(|c| c == class))
                })
                .map(|(_, n)| u128::from(*n) * MICROS)
                .sum()
        };
        let cards = money.then(|| read(&self.cards));
        let fee_est = cards
            .as_deref()
            .and_then(|k| k.iter().map(|(_, c)| c.fee_minor).max())
            .unwrap_or(0)
            .saturating_mul(NANOS_PER_MINOR);
        let over_cap = |used: u128, held: u128, est: u128, cap: u128| {
            let base = used.saturating_add(held);
            if est > 0 {
                base.saturating_add(est) > cap
            } else {
                base >= cap
            }
        };
        for g in &chain {
            for (at, limit) in g.limits.iter().enumerate() {
                let start = bounds(limit.per, now).map_or(0, |(s, _)| s);
                let bucket = bucket_of(g, limit);
                let over = match limit.metric {
                    Metric::Concurrent => {
                        state.inflight.get(&g.name).copied().unwrap_or(0) >= limit.amount
                    }
                    Metric::Requests => {
                        // This process's admissions, and every other node's committed requests of the window.
                        win_get(&state.admitted, &g.name, at, start)
                            + use_sum(&state, &bucket, start, false, &requests_of)
                            >= limit.amount
                    }
                    Metric::Budget if limit.unit.is_some() => {
                        let word = limit.word();
                        let used = use_sum(&state, &bucket, start, true, &|c, n| {
                            units_in(&sums, c, n, word)
                        });
                        over_cap(
                            used,
                            win_get(&state.reserved, &g.name, at, start),
                            estimate_of(word),
                            limit.amount * MICROS,
                        )
                    }
                    Metric::Budget if money => {
                        let spent = use_sum(&state, &bucket, start, true, &|c, n| {
                            cards.as_deref().map_or(0, |k| {
                                book.as_deref()
                                    .map_or_else(|| priced_use_in(&prices::Book::default(), k, c, n), |b| priced_use_in(b, k, c, n))
                            })
                        });
                        over_cap(
                            spent,
                            win_get(&state.reserved, &g.name, at, start),
                            fee_est,
                            limit.amount * NANOS_PER_MINOR,
                        )
                    }
                    // rc1: admitted work may pass the cap; a unit is refused once the window's count reached it.
                    Metric::Tokens | Metric::Unit => {
                        let word = limit.word();
                        use_sum(&state, &bucket, start, true, &|c, n| {
                            units_in(&sums, c, n, word)
                        }) >= limit.amount * MICROS
                    }
                    Metric::Budget => false,
                };
                if over {
                    return Err(refused(g, limit, now));
                }
            }
        }
        for g in &chain {
            for (at, limit) in g.limits.iter().enumerate() {
                let start = bounds(limit.per, now).map_or(0, |(s, _)| s);
                if limit.metric == Metric::Requests {
                    win_add(&mut state.admitted, &g.name, at, start, 1);
                    hold.admitted.push((g.name.clone(), at, start));
                } else if limit.metric == Metric::Budget {
                    let est = limit
                        .unit
                        .as_deref()
                        .map_or(if money { fee_est } else { 0 }, estimate_of);
                    if est > 0 {
                        win_add(&mut state.reserved, &g.name, at, start, est);
                        hold.reserved.push((g.name.clone(), at, start, est));
                    }
                }
            }
            if g.limits.iter().any(|l| l.metric == Metric::Concurrent) {
                *state.inflight.entry(g.name.clone()).or_insert(0) += 1;
                hold.held.push(g.name.clone());
            }
        }
        drop(state);
        Ok(hold)
    }

    /// `GET /groups/{name}/usage` (rc1's `GroupUsageView`): whether the group is enabled, and one bucket per window
    /// its limits state (in limit order): the requests served through it in the window, its spend in minor units
    /// and the caps. `None`: no such group.
    pub fn group_usage(&self, name: &str) -> Option<String> {
        self.flush_intake();
        let now = now_ms() / 1000;
        let tree = self.tree();
        let group = tree.groups.iter().find(|g| g.name == name)?;
        let mut windows: Vec<Per> = Vec::new();
        for limit in group
            .limits
            .iter()
            .filter(|l| l.metric != Metric::Concurrent)
        {
            let window = limit.per.unwrap_or(Per::Total);
            if !windows.contains(&window) {
                windows.push(window);
            }
        }
        let enabled = !tree.frozen.iter().any(|frozen| frozen == name);
        let named = quote(name);
        let mut out = format!(r#"{{"group":{named},"enabled":{enabled},"buckets":["#);
        // Lock order everywhere: tree, sums, prices, state, cards.
        let (sums, book, state, cards) = (
            self.sums(),
            read(&self.prices),
            self.state(),
            read(&self.cards),
        );
        for (n, window) in windows.into_iter().enumerate() {
            let start = bounds(Some(window), now).map_or(0, |(s, _)| s);
            let bucket = bucket_id(name, window.word(), None);
            // Every node's committed usage of the window and this process's (rc1's budget cells), priced at read.
            let spent = use_sum(&state, &bucket, start, true, &|c, n| {
                priced_use_in(&book, &cards, c, n)
            });
            let requests = u64::try_from(use_sum(&state, &bucket, start, true, &requests_of))
                .unwrap_or(u64::MAX);
            let cents = spent / NANOS_PER_MINOR;
            // A unit limit (`{budget: 400, of: points}`) is no money, request or token cap.
            let cap_of = |metric: Metric| {
                let cap = |l: &&Limit| l.metric == metric && l.unit.is_none();
                let mut caps = group.limits.iter().filter(cap);
                caps.find(|l| l.per.unwrap_or(Per::Total) == window)
                    .map(|l| l.amount)
            };
            let _ = write!(
                out,
                r#"{}{{"window":{},"requests":{requests},"units":"#,
                if n == 0 { "" } else { "," },
                quote(window.word())
            );
            units(&mut out, &sums, |unit| {
                use_sum(&state, &bucket, start, true, &|c, n| {
                    units_in(&sums, c, n, unit)
                })
            });
            let _ = write!(out, r#","spend_cents":{cents}"#);
            if let Some(cap) = cap_of(Metric::Requests) {
                let _ = write!(out, r#","requests_cap":{cap}"#);
            }
            out.push_str(r#","unit_caps":["#);
            let mut first_cap = true;
            for l in group.limits.iter().filter(|l| {
                l.per.unwrap_or(Per::Total) == window
                    && (matches!(l.metric, Metric::Tokens | Metric::Unit)
                        || (l.metric == Metric::Budget && l.unit.is_some()))
            }) {
                let comma = if first_cap { "" } else { "," };
                first_cap = false;
                let _ = write!(out, r#"{comma}{{"unit":{},"cap":{}}}"#, quote(l.word()), l.amount);
            }
            out.push(']');
            if let Some(cap) = cap_of(Metric::Budget) {
                let _ = write!(
                    out,
                    r#","budget_cap":{cap},"budget_remaining_cents":{}"#,
                    cap.saturating_sub(cents)
                );
            }
            out.push('}');
        }
        drop((cards, state, book, sums));
        let _ = write!(out, r#"],"as_of":{now}}}"#);
        Some(out)
    }

    /// Whether `instance` has a non-empty rate sheet in force without a lane for `name`.
    pub fn unpriced(&self, instance: &str, name: &str) -> bool {
        if !self.has_cards.load(Ordering::Acquire) {
            return false;
        }
        let cards = read(&self.cards);
        cards
            .iter()
            .find(|(inst, _)| inst == instance)
            .is_some_and(|(_, sheet)| !sheet.lanes.is_empty() && sheet.lane(name).is_none())
    }

    /// The unit's fee count and price: a route that moves no money is priced at nothing; one that does is billed
    /// one fee when it was served, and its classes at its lane's rates (unpriced when the sheet has no lane for it).
    #[cfg(test)]
    fn price(&self, unit: &Unit) -> (u32, Option<(Vec<u128>, u128)>) {
        price_with(&read(&self.cards), unit)
    }

    impl_one! {
        /// An admin write that changed state: one sealed unit of the `admin` instance, answered `status`.
        pub fn seal_admin(&self, status: u16) { self.seal(Unit { arrived_ms: now_ms(), instance: ADMIN.to_owned(), status, ..Unit::default() }); }
    }

    /// Validates the same node-bound cursor for pagination and stream resumption.
    pub fn record_position(&self, cursor: &str) -> Result<u64, (&'static str, &'static str)> {
        let bad = ("malformed_cursor", "the cursor is malformed");
        let (node, next) = cursor
            .strip_prefix("rc1.")
            .and_then(|c| c.split_once('.'))
            .ok_or(bad)?;
        let node = u64::from_str_radix(node, 16).map_err(|_| bad)?;
        let next = next.parse().map_err(|_| bad)?;
        if node != self.node {
            return Err(("cursor_mismatch", "the cursor belongs to another node"));
        }
        Ok(next)
    }

    /// Checks retained record window bounds for stream/cursor resumption.
    pub fn records_check(&self, from: Option<u64>) -> Result<u64, (&'static str, String)> {
        self.flush_intake();
        let state = self.state();
        let oldest = state.sealed.front().map_or(1, |s| s.seq);
        if let Some(pos) = from {
            if pos < oldest {
                return Err(("cursor_expired", format!("rc1.{:016x}.{oldest}", self.node)));
            }
            return Ok(pos);
        }
        Ok(oldest)
    }

    /// Validates a records query (`query`) and parses pagination + filter predicates.
    pub fn validate_records_query(&self, query: &str, allow_wait: bool) -> Result<usize, (&'static str, &'static str)> {
        self.parse_records_query(query, allow_wait).map(|(limit, _, _)| limit)
    }

    fn parse_records_query<'a>(
        &self,
        query: &'a str,
        allow_wait: bool,
    ) -> Result<(usize, Option<u64>, RecordFilters<'a>), (&'static str, &'static str)> {
        let mut f = RecordFilters::default();
        let (mut limit, mut cursor) = (LIMIT_DEFAULT, None);
        let bad_num = ("invalid_query_value", "a numeric query parameter is not an integer in its range");
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            match name {
                "limit" => {
                    limit = value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=LIMIT_MAX).contains(n))
                        .ok_or(bad_num)?;
                }
                "cursor" => cursor = Some(self.record_position(value)?),
                "from_ms" => f.from_ms = Some(value.parse::<u64>().map_err(|_| bad_num)?),
                "to_ms" => f.to_ms = Some(value.parse::<u64>().map_err(|_| bad_num)?),
                "wait" if allow_wait => {
                    let _ = value.parse::<u64>().ok().filter(|&w| w <= 30).ok_or(bad_num)?;
                }
                "key" | "instance" | "group" | "target" | "outcome" | "kind" | "provider"
                | "reason" | "unit" => f.exact.push((name, value)),
                _ => {
                    let Some(attr) = name.strip_prefix("attr.").filter(|attr| !attr.is_empty())
                    else {
                        return Err(("invalid_query_value", "an unknown query parameter"));
                    };
                    let declared = read(&self.attributes);
                    if !declared.iter().any(|a| a.name == attr) {
                        return Err((
                            "invalid_query_value",
                            "an attribute filter names a fact no plane declares its records carry",
                        ));
                    }
                    f.exact.push((name, value));
                }
            }
        }
        Ok((limit, cursor, f))
    }

    fn record_admits(&self, f: &RecordFilters<'_>, sealed: &Sealed) -> bool {
        let unit = &sealed.unit;
        if f.from_ms.is_some_and(|from_ms| unit.arrived_ms < from_ms)
            || f.to_ms.is_some_and(|to_ms| unit.arrived_ms >= to_ms)
        {
            return false;
        }
        f.exact.iter().all(|(name, want)| {
            if let Some(attr) = name.strip_prefix("attr.") {
                return unit.attributes.iter().any(|(n, v)| n == attr && v == *want);
            }
            match *name {
                "key" => unit.key.as_deref() == Some(*want),
                "group" => unit.group.as_deref() == Some(*want),
                "provider" => unit.provider.as_deref() == Some(*want),
                "outcome" => outcome(unit.end) == *want,
                "target" => target(unit).as_deref() == Some(*want),
                "reason" => record_reason(unit.end) == Some(*want),
                "unit" => {
                    let id = format!(
                        "node_{:016x}.{:032x}.{}",
                        self.node, self.boot_nonce, unit.request_id
                    );
                    id == *want
                }
                _ => unit.instance == *want,
            }
        })
    }

    /// The live records stream: filtered sealed records from position `from` on, at most `max`,
    /// returning `(next_pos, event_id, json)` or `cursor_expired`.
    pub fn records_from(
        &self,
        query: &str,
        from: u64,
        max: usize,
    ) -> Result<Vec<(u64, String, String)>, (&'static str, String)> {
        let (_, _, f) = self
            .parse_records_query(query, false)
            .map_err(|(r, m)| (r, m.to_owned()))?;
        self.flush_intake();
        let state = self.state();
        if let Some(front) = state.sealed.front() {
            if from < front.seq {
                return Err((
                    "cursor_expired",
                    format!("rc1.{:016x}.{}", self.node, front.seq),
                ));
            }
        }
        Ok(state
            .sealed
            .iter()
            .filter(|s| s.seq >= from && self.record_admits(&f, s))
            .take(max)
            .map(|sealed| {
                let mut text = String::new();
                self.record(&mut text, sealed);
                let next = sealed.seq + 1;
                (next, format!("rc1.{:016x}.{next}", self.node), text)
            })
            .collect())
    }

    /// Drains any units queued on the request path into `state`, waiting for any in-flight drain.
    pub(super) fn flush_intake(&self) {
        if self.intake_len.load(Ordering::Acquire) == 0
            && !self.intake_draining.load(Ordering::Acquire)
        {
            return;
        }
        let _drain = lock(&self.intake_drain);
        self.intake_draining.store(true, Ordering::Release);
        let batch = {
            let mut q = lock(&self.intake);
            self.intake_len.store(0, Ordering::Release);
            std::mem::replace(&mut *q, Vec::with_capacity(256))
        };
        if !batch.is_empty() {
            self.seal_batch(batch);
        }
        self.intake_draining.store(false, Ordering::Release);
    }

    /// The notary's drain: the queued units sealed, then the plane audit rows they carried journaled, off the
    /// request path (a sync journal write blocks the serving runtime's thread on its store round trips).
    pub(super) async fn drain_intake(&self) {
        self.flush_intake();
        let rows = {
            let mut active = lock(&self.plane_draining.0);
            let rows = std::mem::take(&mut *lock(&self.plane_rows));
            if !rows.is_empty() {
                *active += 1;
            }
            rows
        };
        if rows.is_empty() {
            return;
        }
        struct Done<'a>(&'a (Mutex<usize>, std::sync::Condvar));
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                *lock(&self.0 .0) -= 1;
                self.0 .1.notify_all();
            }
        }
        let _done = Done(&self.plane_draining);
        for (idx, row) in rows.iter().enumerate() {
            if let Err(why) = self.try_admin_typed_async(&plane_row(row)).await {
                eprintln!(" WARN busbar: plane audit persist deferred: {why}");
                self.requeue_plane_rows(&rows[idx..]);
                break;
            }
        }
    }

    fn requeue_plane_rows(&self, failed: &[PlaneRow]) {
        const PLANE_ROWS_MAX: usize = 4096;
        let mut q = lock(&self.plane_rows);
        let mut combined = Vec::with_capacity((failed.len() + q.len()).min(PLANE_ROWS_MAX));
        combined.extend(failed.iter().cloned());
        combined.append(&mut *q);
        if combined.len() > PLANE_ROWS_MAX {
            let drop_n = combined.len() - PLANE_ROWS_MAX;
            combined.drain(..drop_n);
        }
        *q = combined;
    }

    pub(super) fn try_drain_plane_rows(&self) -> Result<(), String> {
        self.flush_intake();
        loop {
            let rows = std::mem::take(&mut *lock(&self.plane_rows));
            if !rows.is_empty() {
                for (idx, r) in rows.iter().enumerate() {
                    if let Err(why) = self.try_admin_typed(&plane_row(r)) {
                        self.requeue_plane_rows(&rows[idx..]);
                        return Err(why);
                    }
                }
                continue;
            }
            let mut active = lock(&self.plane_draining.0);
            if *active == 0 {
                return Ok(());
            }
            while *active > 0 {
                active = self
                    .plane_draining
                    .1
                    .wait(active)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }

    impl_one! {
        /// Sends the chain's tip line to the `STREAM_AUDIT` exporter, when one is attached.
        fn export_tip(&self, chain: &chain::Chain) { let Some(sink) = self.audit_sink.load_full() else { return; }; if let Some(ev) = chain.event(chain.seq, self.boot_nonce.to_be_bytes()) { sink.send(ev); } }
    }

    fn era_at(staged: &[prices::Entry], book: &prices::Book, at_ms: u64) -> Option<(u64, String)> {
        if staged.is_empty() && book.entries.is_empty() {
            return None;
        }
        staged
            .iter()
            .rev()
            .find(|e| e.from <= at_ms)
            .map(|e| {
                let id = format!("{}{}", prices::VERSION_PREFIX, prices::id(&e.key));
                (e.from, id)
            })
            .or_else(|| book.era(at_ms))
    }

    fn record_money_rows(
        &self,
        state: &mut State,
        cells: Vec<(money::Cell, i128)>,
        uses: Vec<(money::Use, i128)>,
        unit_day: u64,
        era: &Option<(u64, String)>,
        linked_ms: u64,
        store: bool,
    ) {
        for (mut c, d) in cells {
            if let Some((from, version)) = era {
                (c.priced_from_ms, c.version) = (*from, version.clone());
            }
            let live = state.live_meter.entry(c.clone()).or_default();
            *live = live.saturating_add(d.unsigned_abs());
            if store {
                let slot = state.pending.entry(money::Row::Meter(c)).or_default();
                *slot = slot.saturating_add(d);
                self.latch.stamp(linked_ms);
            }
        }
        for (mut c, d) in uses {
            if c.counter != money::Counter::Requests {
                if let Some((_, version)) = era {
                    c.era = format!("{unit_day}@{version}");
                }
            }
            let by_bucket = state.live_use.entry(c.bucket.clone()).or_default();
            let by_window = by_bucket.entry(c.window).or_default();
            let live = by_window.entry(c.clone()).or_default();
            *live = live.saturating_add(d.unsigned_abs());
            if store {
                let slot = state.pending.entry(money::Row::Use(c)).or_default();
                *slot = slot.saturating_add(d);
                self.latch.stamp(linked_ms);
            }
        }
    }

    /// Meters a durable run's single-billed `RunUsage` classes onto the payer's `/usage` and budget ledgers
    /// without sealing a duplicate unit record or incrementing the request counter.
    pub fn meter_run(&self, unit: &Unit, classes: &[(String, u64)]) {
        let cells = money::run_cells_of(unit, classes);
        let buckets = budget_buckets(
            &self.tree().groups,
            unit.group.as_deref(),
            unit.key.as_deref(),
            unit.arrived_ms / 1000,
        );
        let uses = money::run_uses_of(unit, classes, &buckets);
        if cells.is_empty() && uses.is_empty() {
            return;
        }
        let linked_ms = now_ms();
        let unit_day = (unit.arrived_ms / 1000) / DAY_S * DAY_S;
        let era = Self::era_at(&lock(&self.staged), &read(&self.prices), linked_ms);
        let mut state = self.state();
        self.record_money_rows(
            &mut state,
            cells,
            uses,
            unit_day,
            &era,
            linked_ms,
            self.latch.live(),
        );
    }

    /// Prices, links, meters, and records a batch of ended units under a single `state` lock acquisition.
    fn seal_batch(&self, batch: Vec<(Unit, u64)>) {
        let (tree, staged, prices_book, cards, declared) = (
            self.tree(),
            lock(&self.staged),
            read(&self.prices),
            read(&self.cards),
            read(&self.attributes),
        );
        let mut prepared = Vec::with_capacity(batch.len());
        for (mut unit, linked_ms) in batch {
            let (fee_count, costs) = price_with(&cards, &unit);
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
            let era = Self::era_at(&staged, &prices_book, linked_ms);
            let buckets = budget_buckets(
                &tree.groups,
                unit.group.as_deref(),
                unit.key.as_deref(),
                unit.arrived_ms / 1000,
            );
            prepared.push((unit, linked_ms, fee_count, costs, era, buckets));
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
                rows.push((outcome, action.clone(), resource.clone(), who, id, at));
            }
        }
        if self.notary_live.load(Ordering::Acquire) && self.journal_has_store() {
            lock(&self.plane_rows).append(&mut rows);
        }
        rows.iter()
            .for_each(|row| self.admin_typed(&plane_row(row)));
        let store = self.latch.live();
        let reg = crate::metrics::registry();
        let record_metrics = !reg.is_off();
        let (hub, mut emitted) = (self.exports.load_full(), Vec::new());
        let mut state = self.state();
        for (unit, chained_ms, fee_count, costs, era, buckets) in prepared {
            state.seq += 1;
            let sealed = Sealed {
                seq: state.seq,
                unit,
                fee_count,
                costs,
            };
            if state.chain.link_unit(&sealed, self.node, chained_ms) {
                self.export_tip(&state.chain);
            }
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
            let sealed = Arc::new(sealed);
            if hub.is_some() && sealed.unit.instance != ADMIN {
                emitted.push(Arc::clone(&sealed));
            }
            if state.sealed.len() >= RECORDS_MAX {
                state.sealed.pop_front();
            }
            state.sealed.push_back(sealed);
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
        // Rendered off the ledger lock: the correlation id written first, then the record (its opening brace cut).
        for (hub, sealed) in emitted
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
            self.record(&mut line, sealed);
            if line.as_bytes().get(at) == Some(&b'{') {
                line.remove(at);
                hub.emit_stream(busbar_plugin_sdk::export::STREAM_LOGS, line.into_bytes());
            }
            if hub.has_traces() {
                emit_unit_traces(hub, &sealed.unit);
            }
        }
        self.records_notify.notify_waiters();
    }

    /// Audit (step 10): the unit is priced and sealed.
    pub fn seal(&self, unit: Unit) {
        let linked_ms = if unit.arrived_ms != 0 {
            unit.arrived_ms.saturating_add(unit.total_us / 1000)
        } else {
            now_ms()
        };
        if !self.notary_live.load(Ordering::Acquire) {
            self.seal_batch(vec![(unit, linked_ms)]);
            return;
        }
        let overflow = {
            let mut q = lock(&self.intake);
            q.push((unit, linked_ms));
            let len = q.len();
            self.intake_len.store(len, Ordering::Release);
            len >= INTAKE_MAX
        };
        if overflow {
            self.flush_intake();
        } else {
            self.records_notify.notify_waiters();
        }
    }

    /// `GET /records?wait=<1..=30>`: waits up to `wait_secs` for a matching sealed record to appear.
    pub async fn records_wait(
        &self,
        query: &str,
        wait_secs: u64,
    ) -> Result<String, (&'static str, &'static str)> {
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs.min(30));
        loop {
            let notified = self.records_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let page = self.records(query)?;
            if !page.contains(r#""items":[]"#) {
                return Ok(page);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(page);
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(std::time::Duration::from_millis(200));
            let _ = tokio::time::timeout(slice, notified).await;
        }
    }

    /// `GET /records`: one page of the sealed units, oldest first, that the query's filters admit,
    /// from its `cursor` on, at most its `limit`. `Err`: the query is refused.
    pub fn records(&self, query: &str) -> Result<String, (&'static str, &'static str)> {
        let (limit, cursor, f) = self.parse_records_query(query, true)?;
        let from = cursor.unwrap_or(1);
        self.flush_intake();
        let state = self.state();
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
                self.record(&mut items, sealed);
                count += 1;
            }
        }
        drop(state);
        Ok(format!(
            r#"{{"source":{{"deployment_id":null,"node_id":"node_{:016x}","process_boot_nonce":"{:032x}"}},"items":[{items}],"next_cursor":"rc1.{:016x}.{next}","complete":{complete}}}"#,
            self.node, self.boot_nonce, self.node
        ))
    }

    /// One unit record in rc1's `UnitRecord` shape (every member stated on every plane).
    fn record(&self, out: &mut String, sealed: &Sealed) {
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
            sealed.seq,
            self.node,
            self.boot_nonce,
            unit.request_id,
            unit.request_id,
            unit.arrived_ms,
            quote(&unit.instance),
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
        let spend = sealed
            .costs
            .as_ref()
            .map(|(_, t)| quote(&decimal(*t, 1000)));
        let _ = write!(
            body,
            r#"}},"fee_count":{}}},"spend_micros":{},"rate_card_version":null,"priced_by":null,"priced":{}"#,
            sealed.fee_count,
            spend.as_deref().unwrap_or("null"),
            sealed.costs.is_some(),
        );
        let hash = busbar_crypto::sha256(body.as_bytes());
        let _ = write!(out, r#"{body},"hash":"{}"}}"#, body::hex(&hash));
    }

    /// `GET /usage`: today's (UTC) bucket: the total, each member's and each key's requests and spend, and each
    /// class's count and cost. A refused unit is no request of it. `name_of` names a key id.
    /// `GET /usage`: today's metering bucket aggregated by member and key.
    pub fn usage(&self, name_of: &dyn Fn(&str) -> Option<String>) -> String {
        self.flush_intake();
        let now = now_ms() / 1000;
        let start = now / DAY_S * DAY_S;
        let cells = {
            let state = self.state();
            meter_cells(&state)
                .filter(|(cell, _)| cell.day == start)
                .map(|(cell, n)| (cell.clone(), n))
                .collect::<Vec<_>>()
        };
        let (book, cards) = (read(&self.prices), read(&self.cards));
        self.render_usage(now, start, &cells, &book, &cards, name_of)
    }

    /// `GET /usage?window=...&as_of=...`: validates `window` / `as_of`, reloads evicted days from
    /// `store` when needed, and aggregates off the `state` lock.
    pub async fn usage_query(
        &self,
        store: Option<&crate::store::CoreStore>,
        query: &str,
        name_of: &dyn Fn(&str) -> Option<String>,
    ) -> Result<String, (&'static str, &'static str)> {
        self.flush_intake();
        let now = now_ms() / 1000;
        let current_day = now / DAY_S * DAY_S;
        let (start, as_of) = parse_usage_query(query, current_day)?;
        let book = {
            let guard = read(&self.prices);
            match as_of {
                Some(key) => guard
                    .at_boundary(key)
                    .ok_or(("invalid_query_value", "as_of: unknown rate-card history key"))?,
                None => guard.clone(),
            }
        };
        let (has_own, mut cells) = {
            let state = self.state();
            let has_own = state.live_meter.keys().any(|c| c.day == start);
            let mut cells: Vec<(money::Cell, u128)> = state
                .live_meter
                .iter()
                .filter(|(c, _)| c.day == start)
                .map(|(c, n)| (c.clone(), *n))
                .collect();
            if start == current_day {
                cells.extend(
                    state
                        .past
                        .iter()
                        .filter(|(c, _)| c.day == start)
                        .map(|(c, n)| (c.clone(), *n)),
                );
            }
            (has_own, cells)
        };
        if start < current_day {
            if let Some(store) = store {
                let own = if has_own { self.node } else { 0 };
                let stored = money::hydrate_day(store, start, own)
                    .await
                    .map_err(|_| ("store_unavailable", "failed to load historical metering day"))?;
                let mut merged: BTreeMap<money::Cell, u128> = stored;
                for (c, n) in cells {
                    let slot = merged.entry(c).or_default();
                    *slot = slot.saturating_add(n);
                }
                cells = merged.into_iter().collect();
            }
        }
        let cards = read(&self.cards);
        Ok(self.render_usage(now, start, &cells, &book, &cards, name_of))
    }

    fn render_usage(
        &self,
        now: u64,
        start: u64,
        cells: &[(money::Cell, u128)],
        book: &prices::Book,
        cards: &[(String, RateCard)],
        name_of: &dyn Fn(&str) -> Option<String>,
    ) -> String {
        let mut total = Tally::default();
        let mut members: BTreeMap<(String, String, String), Tally> = BTreeMap::new();
        let mut keys: BTreeMap<String, Tally> = BTreeMap::new();
        let mut max_key: Option<[u8; 20]> = None;
        for (cell, n) in cells {
            let n = *n;
            let (instance, member, provider) = cell.member();
            let cost = match book.sheet_with_key(
                &cell.version,
                cell.day.saturating_mul(1000),
                instance,
            ) {
                Some((sheet, entry_key)) => {
                    max_key = Some(max_key.map_or(entry_key, |prev| prev.max(entry_key)));
                    price_sheet(&sheet, member, &cell.counter, n)
                }
                None => priced(cards, cell, n),
            };
            total.add_cell(cell, n, cost);
            if !member.is_empty() {
                let at = (instance.to_owned(), member.to_owned(), provider.to_owned());
                members.entry(at).or_default().add_cell(cell, n, cost);
            }
            keys.entry(cell.key_id.clone())
                .or_default()
                .add_cell(cell, n, cost);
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
            let served = declared
                .iter()
                .filter(|a| a.served && a.instance == *instance);
            for (at, attribute) in served.enumerate() {
                let comma = if at == 0 { "" } else { "," };
                let _ = write!(out, "{comma}{}:{}", quote(&attribute.name), quote(member));
            }
            out.push_str("},");
            tally.write_members(&mut out);
            out.push('}');
        }
        drop(declared);
        let mut sorted_keys: Vec<_> = keys.into_iter().collect();
        if sorted_keys.len() > 1000 {
            sorted_keys.sort_by(|(ka, ta), (kb, tb)| tb.spend.cmp(&ta.spend).then_with(|| ka.cmp(kb)));
        }
        let truncated = sorted_keys.len() > 1000;
        let tail = if truncated { sorted_keys.split_off(1000) } else { Vec::new() };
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
        out
    }

    /// `GET /keys/{id}/usage`: the key's requests and spend (in minor units) over rc1's `total` window (every unit
    /// held; a refused unit is no request of it).
    pub fn key_usage(&self, id: &str, group: Option<&str>) -> String {
        self.flush_intake();
        let (sums, book, state, cards) = (
            self.sums(),
            read(&self.prices),
            self.state(),
            read(&self.cards),
        );
        // rc1's reader of the `total` period: the key's own bucket at its lifetime window 0, every node's committed
        // cells and this one's, priced at the dated rate card when recorded.
        let spend = use_sum(&state, id, 0, true, &|c, n| {
            priced_use_in(&book, &cards, c, n)
        });
        drop((cards, book));
        let requests = use_sum(&state, id, 0, true, &requests_of);
        let mut out = format!(
            r#"{{"id":{},"budget_period":"total","window_start":0,"as_of":{},"group":{},"spend_cents":{},"units":"#,
            quote(id),
            now_ms() / 1000,
            opt(group),
            spend / NANOS_PER_MINOR,
        );
        units(&mut out, &sums, |unit| {
            use_sum(&state, id, 0, true, &|c, n| units_in(&sums, c, n, unit))
        });
        drop((state, sums));
        let _ = write!(out, r#","requests":{requests},"rate_headroom":null}}"#);
        out
    }

    fn reconciliation_and_totals(&self) -> (Vec<String>, Vec<String>) {
        self.flush_intake();
        let (book, state, cards) = (read(&self.prices), self.state(), read(&self.cards));
        let mut buckets: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for (b, wins) in state.budgets.iter().chain(state.live_use.iter()) {
            if !b.starts_with("group:") && wins.contains_key(&0) {
                buckets.insert(b.as_str());
            }
        }
        let (mut rows, mut refused) = (Vec::new(), Vec::new());
        for bucket in buckets {
            let (mut nanos, mut fees, mut bad) = (0u128, 0u64, None::<(&str, String)>);
            let iter = state
                .budgets
                .get(bucket)
                .and_then(|w| w.get(&0))
                .into_iter()
                .flatten()
                .chain(
                    state
                        .live_use
                        .get(bucket)
                        .and_then(|w| w.get(&0))
                        .into_iter()
                        .flatten(),
                );
            for (c, &n) in iter {
                match &c.counter {
                    money::Counter::Requests => {}
                    money::Counter::Billable => {
                        fees = fees.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                        nanos = nanos.saturating_add(priced_use_in(&book, &cards, c, n));
                    }
                    money::Counter::Unit(_) if c.member().1.is_empty() => {
                        fees = fees.saturating_add(u64::try_from(n / MICROS).unwrap_or(u64::MAX));
                        nanos = nanos.saturating_add(priced_use_in(&book, &cards, c, n));
                    }
                    money::Counter::Unit(_) => {
                        let (instance, member) = c.member();
                        let sheet = use_sheet(&book, &cards, c, instance);
                        let missing = sheet.as_ref().is_some_and(|s| {
                            !s.lanes.is_empty() && s.lane(member).is_none()
                        });
                        if n > 0 && missing {
                            bad.get_or_insert_with(|| {
                                (
                                    member,
                                    format!("rate card for `{instance}` has no lane for `{member}`"),
                                )
                            });
                        } else if let Some(s) = sheet {
                            nanos = nanos.saturating_add(price_sheet(&s, member, &c.counter, n));
                        }
                    }
                }
            }
            if let Some((lane, why)) = bad {
                refused.push(format!(
                    r#"{{"bucket":{},"dimension":"nano-units","scope":"total","day":0,"lane":{},"refusal":{}}}"#,
                    quote(bucket),
                    quote(lane),
                    quote(&why)
                ));
            } else {
                let micros = nanos / 1000;
                if micros > 0 || nanos > 0 || fees > 0 {
                    let pn = micros.saturating_mul(1000);
                    let row = format!(
                        concat!(
                            r#"{{"bucket":{},"day":0,"lane":"","provider":"","#,
                            r#""priced_nanos":"{pn}","priced_micros":"{micros}","fee_count":{fees}}}"#
                        ),
                        quote(bucket),
                        pn = pn, micros = micros, fees = fees,
                    );
                    rows.push(row);
                }
            }
        }
        (rows, refused)
    }

    pub fn ledger_totals(&self) -> String {
        let (rows, refused) = self.reconciliation_and_totals();
        format!(
            r#"{{"rows":[{}],"refused":[{}]}}"#,
            rows.join(","),
            refused.join(",")
        )
    }

    pub fn ledger_reconciliation(&self) -> String {
        let (_, refused) = self.reconciliation_and_totals();
        format!(
            r#"{{"holds":{},"discrepancies":[],"refused":[{}]}}"#,
            refused.is_empty(),
            refused.join(",")
        )
    }
}

/// Prices `unit` against a pre-locked slice of rate `cards`.
fn price_with(cards: &[(String, RateCard)], unit: &Unit) -> (u32, Option<(Vec<u128>, u128)>) {
    if !unit.money {
        return (0, Some((vec![0; unit.classes.len()], 0)));
    }
    let hit = cards.iter().find(|(i, _)| *i == unit.instance);
    let sheet = hit.map(|(_, s)| s);
    let req_fee = unit.request_fees.unwrap_or_else(|| {
        u32::from(
            matches!(unit.end, End::Completed | End::CallerGone)
                && unit.status < 400
                && sheet.is_some_and(|sheet| sheet.fee_minor > 0),
        )
    });
    let sess_fee = unit.session_fees;
    let fee_count = req_fee.saturating_add(sess_fee);
    let fee = |n: u32, minor: u128| {
        u128::from(n)
            .saturating_mul(minor)
            .saturating_mul(NANOS_PER_MINOR)
    };
    let fee_total = sheet.map_or(0, |c| {
        fee(req_fee, c.fee_minor).saturating_add(fee(sess_fee, c.session_fee_minor))
    });
    let lane = sheet
        .zip(unit.member.as_deref())
        .and_then(|(sheet, member)| sheet.lane(member));
    let Some(lane) = lane else {
        let fee = (fee_total > 0).then(|| (vec![0; unit.classes.len()], fee_total));
        return (fee_count, fee);
    };
    let costs: Vec<u128> = unit
        .classes
        .iter()
        .map(|(class, micros)| {
            let rate = lane.iter().find(|(c, _)| c == class).map_or(0, |(_, r)| *r);
            u128::from(*micros).saturating_mul(rate) / MICROS
        })
        .collect();
    let total = costs.iter().copied().fold(fee_total, u128::saturating_add);
    (fee_count, Some((costs, total)))
}

/// One row of `/usage`: requests, spend and each class's count and cost (micro-units and nano-units).
#[derive(Debug, Default)]
struct Tally {
    requests: u64,
    spend: u128,
    classes: BTreeMap<String, (u128, u128)>,
}

impl Tally {
    /// A metering cell's `n`, costing `cost` nano-units.
    fn add_cell(&mut self, cell: &money::Cell, n: u128, cost: u128) {
        self.spend = self.spend.saturating_add(cost);
        match &cell.counter {
            money::Counter::Requests => {
                self.requests = self
                    .requests
                    .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            }
            // A fee (the flat base, or a fee unit on the plane's fee lane) is spend, never a class.
            money::Counter::Billable => {}
            money::Counter::Unit(_) if cell.member().1.is_empty() => {}
            money::Counter::Unit(class) => {
                let row = self.classes.entry(class.clone()).or_insert((0, 0));
                (row.0, row.1) = (row.0.saturating_add(n), row.1.saturating_add(cost));
            }
        }
    }

    /// `{requests, spend_micros, classes}` as one object.
    fn write(&self, out: &mut String) {
        out.push('{');
        self.write_members(out);
        out.push('}');
    }

    /// The members of [`Tally::write`], without the braces.
    fn write_members(&self, out: &mut String) {
        let _ = write!(
            out,
            r#""requests":{},"spend_micros":{},"classes":{{"#,
            self.requests,
            self.spend / 1000
        );
        for (n, (class, (count, cost))) in self.classes.iter().enumerate() {
            let _ = write!(
                out,
                r#"{}{}:{{"count":{},"cost":{}}}"#,
                if n == 0 { "" } else { "," },
                quote(class),
                decimal(*count, MICROS),
                cost / 1000
            );
        }
        out.push('}');
    }
    fn merge(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.spend = self.spend.saturating_add(other.spend);
        for (class, (count, cost)) in &other.classes {
            let row = self.classes.entry(class.clone()).or_insert((0, 0));
            (row.0, row.1) = (row.0.saturating_add(*count), row.1.saturating_add(*cost));
        }
    }
}

#[derive(Default)]
struct RecordFilters<'a> {
    from_ms: Option<u64>,
    to_ms: Option<u64>,
    exact: Vec<(&'a str, &'a str)>,
}

fn record_reason(end: End) -> Option<&'static str> {
    match end {
        End::Completed => None,
        End::Refused(code) => Some(code),
        End::Failed => Some("upstream_failed"),
        End::CallerGone => Some("caller_gone"),
    }
}

fn parse_usage_query(
    query: &str,
    current_day: u64,
) -> Result<(u64, Option<[u8; 20]>), (&'static str, &'static str)> {
    let (mut window, mut as_of) = (None, None);
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let Some((k, v)) = part.split_once('=') else {
            return Err(("invalid_query_value", "malformed query parameter"));
        };
        match k {
            "window" => {
                if window.is_some() {
                    return Err(("invalid_query_value", "duplicate `window` parameter"));
                }
                let start = v
                    .parse::<u64>()
                    .ok()
                    .filter(|&w| w % DAY_S == 0 && w <= current_day)
                    .ok_or((
                        "invalid_query_value",
                        "window must be a past or current UTC-day start epoch",
                    ))?;
                window = Some(start);
            }
            "as_of" => {
                if as_of.is_some() {
                    return Err(("invalid_query_value", "duplicate `as_of` parameter"));
                }
                let key = prices::parse_key(v).ok_or((
                    "invalid_query_value",
                    "as_of must be a 40-hex-digit rate-card entry key",
                ))?;
                as_of = Some(key);
            }
            _ => return Err(("invalid_query_value", "unknown query parameter")),
        }
    }
    Ok((window.unwrap_or(current_day), as_of))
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
    /// A budget cell's micro-units of the unit `name` (a class its plane sums under it), never a fee.
    fn units_in(sums: &[UnitSum], cell: &money::Use, n: u128, name: &str) -> u128 { match (&cell.counter, cell.member()) { (money::Counter::Unit(c), (inst, m)) if !m.is_empty() && summed(sums, inst, c, name) => n, _ => 0, } }
}

impl_one! {
    /// Whether class `class` of plane instance `instance` counts toward the sum `name` it declared (or is it, undeclared).
    fn summed(sums: &[UnitSum], instance: &str, class: &str, name: &str) -> bool { let sum = sums.iter().find(|sum| sum.instance == instance && sum.name == name); sum.map_or(class == name, |sum| sum.classes.iter().any(|c| c == class)) }
}

impl_one! {
    /// What `n` of a hydrated cell's counter costs at the rate sheet in force (nano-units; 0 unpriced): its fees at the
    /// sheet's fee, its class at its lane's rate (rc1 prices metering at read).
    fn priced(cards: &[(String, RateCard)], cell: &money::Cell, n: u128) -> u128 { let (instance, member, _) = cell.member(); price(cards, instance, member, &cell.counter, n) }
}

impl_one! {
    /// [`priced`] for a hydrated budget cell, resolving its historical rate-card era when present.
    #[cfg(test)]
    fn priced_use(cards: &[(String, RateCard)], cell: &money::Use, n: u128) -> u128 {
        priced_use_in(&prices::Book::default(), cards, cell, n)
    }
}

fn use_sheet(
    book: &prices::Book,
    cards: &[(String, RateCard)],
    cell: &money::Use,
    instance: &str,
) -> Option<RateCard> {
    if !cell.era.is_empty() {
        let (wall, ver) = match cell.era.split_once('@') {
            Some((day, ver)) => (day.parse::<u64>().unwrap_or(0).saturating_mul(1000), ver),
            None => (cell.window.saturating_mul(1000), cell.era.as_str()),
        };
        if let Some(sheet) = book.sheet(ver, wall, instance) {
            return Some(sheet);
        }
    }
    cards
        .iter()
        .find(|(at, _)| at == instance)
        .map(|(_, sheet)| sheet.clone())
}

fn priced_use_in(
    book: &prices::Book,
    cards: &[(String, RateCard)],
    cell: &money::Use,
    n: u128,
) -> u128 {
    let (instance, member) = cell.member();
    use_sheet(book, cards, cell, instance)
        .map_or(0, |sheet| price_sheet(&sheet, member, &cell.counter, n))
}

/// What `n` of `counter` on plane `instance`'s lane of `member` costs (nano-units; 0 unpriced): a fee unit on the fee
/// lane (no member) at the sheet's fee, a class at its lane's rate.
fn price(
    cards: &[(String, RateCard)],
    instance: &str,
    member: &str,
    counter: &money::Counter,
    n: u128,
) -> u128 {
    cards
        .iter()
        .find(|(at, _)| at == instance)
        .map_or(0, |(_, sheet)| price_sheet(sheet, member, counter, n))
}

fn price_sheet(sheet: &RateCard, member: &str, counter: &money::Counter, n: u128) -> u128 {
    let base_fee = if sheet.fee_minor > 0 {
        sheet.fee_minor
    } else {
        sheet.session_fee_minor
    };
    match counter {
        money::Counter::Requests => 0,
        money::Counter::Billable => n.saturating_mul(base_fee).saturating_mul(NANOS_PER_MINOR),
        money::Counter::Unit(class) if member.is_empty() => {
            let fee = match class.as_str() {
                "per_session" => sheet.session_fee_minor,
                "per_request" => sheet.fee_minor,
                _ => 0,
            };
            n.saturating_mul(fee).saturating_mul(NANOS_PER_MINOR) / MICROS
        }
        money::Counter::Unit(class) => {
            let lane = sheet.lane(member).unwrap_or_default();
            let rate = lane.iter().find(|(c, _)| c == class).map_or(0, |(_, r)| *r);
            n.saturating_mul(rate) / MICROS
        }
    }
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

/// Every budget window start any group's counted limits are in at `now` (seconds): the windows boot reads back.
fn budget_windows(groups: &[Group], now: u64) -> Vec<u64> {
    let mut out = vec![0];
    for limit in groups
        .iter()
        .flat_map(|g| &g.limits)
        .filter(|l| l.metric != Metric::Concurrent)
    {
        let start = bounds(limit.per, now).map_or(0, |(start, _)| start);
        if !out.contains(&start) {
            out.push(start);
        }
    }
    out
}

/// The budget buckets a unit of `key` in `group` charges at `now` (seconds): the key's own (its lifetime window 0, rc1's
/// key bucket), and each group of its chain at each window its limits count, once.
fn budget_buckets(
    groups: &[Group],
    group: Option<&str>,
    key: Option<&str>,
    now: u64,
) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = key.map(|key| (key.to_owned(), 0)).into_iter().collect();
    for g in chain(groups, group) {
        for limit in g.limits.iter().filter(|l| l.metric != Metric::Concurrent) {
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

/// A unit's record attributes as one JSON object, in declared order.
fn attributes(unit: &Unit) -> String {
    let mut out = String::from("{");
    for (n, (name, value)) in unit.attributes.iter().enumerate() {
        let sep = if n == 0 { "" } else { "," };
        let _ = write!(out, "{sep}{}:{}", quote(name), quote(value));
    }
    out.push('}');
    out
}

/// The lane a unit walked: `<instance>\u{1f}<member>`, or `<instance>\u{1f}` for a plane-answered unit.
fn target(unit: &Unit) -> Option<String> {
    if let Some(member) = &unit.member {
        Some(format!("{}\u{1f}{member}", unit.instance))
    } else if !unit.instance.is_empty() && unit.attempts == 0 && unit.end == End::Completed {
        Some(format!("{}\u{1f}", unit.instance))
    } else {
        None
    }
}

impl_one! { fn outcome(end: End) -> &'static str { match end { End::Completed => "completed", End::Refused(_) => "refused", End::Failed => "failed", End::CallerGone => "aborted", } } }

impl_one! { fn finish(end: End) -> &'static str { match end { End::Completed => "complete", End::CallerGone => "partial", End::Refused(_) | End::Failed => "error", } } }

/// The delivery state and reason.
fn delivery(unit: &Unit) -> (&'static str, Option<&'static str>) {
    match unit.end {
        End::CallerGone if unit.body_bytes > 0 => ("part", Some("caller_gone")),
        End::CallerGone => ("none", Some("caller_gone")),
        _ if unit.status == 0 => ("none", Some("transport_fault")),
        _ => ("whole", None),
    }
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
        win_add(&mut map, "team-a", 1, 100, 3);
        win_add(&mut map, "team-a", 1, 100, 2);
        assert_eq!(win_get(&map, "team-a", 1, 100), 5);
        assert_eq!(win_get(&map, "team-a", 1, 200), 0);
        win_add(&mut map, "team-a", 1, 200, 1);
        assert_eq!(win_get(&map, "team-a", 1, 200), 1);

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
        crate::journal::fixture::run(ledger.amend_prices(&store, &corr, "admin"))
            .expect("amend");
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
        let sheet = prices::stored_sheet(resolved).expect("sheet");
        let book = prices::Book::default();
        ledger.stage(&book, sheet, "boot");
        let e1 = lock(&ledger.staged).remove(0);
        let e1_hex = body::hex(&e1.key);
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
        let mut writer = crate::journal::fixture::run(async {
            assert!(prices::activate(&store, &book, &e1).await.expect("act"));
            ledger.reprice(&store).await;
            money::Writer::open(&store, ledger.node)
                .await
                .expect("writer")
        });
        ledger.latch.open(now_ms(), 60_000);
        ledger.seal(unit_past);
        let page = crate::journal::fixture::run(async {
            ledger.money_tick(&mut writer).await;
            assert!(ledger.state().live_meter.is_empty(), "historical partition evicted");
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
        assert!(page.contains(r#""window":{"start":86400,"end":172800}"#), "{page}");
        assert!(page.contains(&format!(r#""rate_card_version":"{e1_hex}""#)), "{page}");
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
        assert!(!by_reason.contains(r#""provider":"anthropic""#), "{by_reason}");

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
        lock(&held).lose = 4;
        crate::journal::fixture::run(ledger.drain_intake());
        assert!(
            !lock(&ledger.plane_rows).is_empty(),
            "failed store append must re-queue plane_rows instead of discarding them"
        );
    }
}
