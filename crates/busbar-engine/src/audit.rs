// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Audit and money (RC3-DESIGN §1.6 steps 7 and 10, design-M4): Admit's group limits (a key's group and its
//! ancestors: `requests` counted at admission, `concurrent` held until the unit ends, `budget` judged on the settled
//! spend of a route that moves money), and the unit record every exchange seals when it ends: its plane instance
//! and lane, its caller, its status and delivery, the usage the plane's LEDGER rows stated (the latest row of a
//! class stands) and its price on the plane's rate sheet. The records are held in memory for the process's life
//! (the memory store's lifetime), newest last, and read by the admin API's `/records`, `/usage` and
//! `/keys/{id}/usage` in rc1's shapes.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use busbar_config::{Group, Limit, Metric, RateCard};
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

/// A lock or a read or write guard taken, a poisoned one as it stands.
pub(crate) fn lock<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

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
const LIMIT_DEFAULT: usize = 100;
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

/// Registers the distribution's plane root terms and instance names.
pub fn register_plane_names(names: &'static [(&'static str, &'static str)]) {
    if !names.is_empty() {
        let _ = PLANE_NAMES.set(names);
    }
}

/// The first plane root term in the distribution's linked table.
pub fn first_plane_term() -> Option<&'static str> {
    PLANE_NAMES.get()?.first().map(|&(term, _)| term)
}

/// The instance name for the plane whose root term is `term` (the plane's key: the lane's prefix).
pub fn instance_of(term: &str) -> &str {
    if let Some(names) = PLANE_NAMES.get() {
        return names
            .iter()
            .find_map(|&(root, name)| (root == term).then_some(name))
            .unwrap_or(term);
    }
    use crate::frozen_customer_text as f;
    if term == f::LEGACY_TERM {
        f::LEGACY_INSTANCE
    } else if term == f::LEGACY_TERM_B {
        f::LEGACY_INSTANCE_B
    } else if term == f::LEGACY_TERM_C {
        f::LEGACY_INSTANCE_C
    } else if term == f::LEGACY_TERM_D {
        f::LEGACY_INSTANCE_D
    } else {
        term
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

/// The counters the limits read.
#[derive(Debug, Default)]
struct State {
    seq: u64,
    sealed: VecDeque<Sealed>,
    /// Each `requests` limit's window start and count, by group and limit position.
    admitted: BTreeMap<(String, usize), (u64, u128)>,
    /// Each group's requests in flight.
    inflight: BTreeMap<String, u128>,
    /// In-flight unit budget reservations `(group, limit_index) -> (window_start, micros)`.
    reserved: BTreeMap<(String, usize), (u64, u128)>,
    /// The audit chain every sealed unit links a line to.
    chain: chain::Chain,
    /// The amendment chain: every content access by a hook or an export.
    amendments: amend::Amendments,
    /// The ledger cells sealed since the money writer last took them (their unsaved stamp is the latch's).
    pending: BTreeMap<money::Row, i128>,
    /// Every ledger cell this process sealed, committed or not: with `past` and `budgets`, what readers sum (rc1's
    /// readers: every node's committed rows plus this node's own and held totals).
    live: BTreeMap<money::Row, u128>,
    /// Every node's committed metering totals as boot read them (rc1's hydrate).
    past: BTreeMap<money::Cell, u128>,
    /// Every node's committed usage of the budget windows current at boot (rc1's hydrated budget cells).
    budgets: BTreeMap<money::Use, u128>,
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
    audit_sink: arc_swap::ArcSwapOption<tokio::sync::mpsc::Sender<crate::export::AuditEvent>>,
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
            if let Some((since, count)) = state.admitted.get_mut(&(group, at)) {
                if *since == start {
                    *count = count.saturating_sub(1);
                }
            }
        }
    }

    /// Converts a borrowed hold into an owned hold for a spawned long-lived session.
    pub fn into_owned(mut self, ledger: Arc<Ledger>) -> OwnedHold {
        OwnedHold {
            ledger,
            held: std::mem::take(&mut self.held),
            reserved: std::mem::take(&mut self.reserved),
        }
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
        if let Some((since, held_amt)) = state.reserved.get_mut(&(group.clone(), *at)) {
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn next_trace_id() -> u64 {
    static SEED: std::sync::LazyLock<u64> = std::sync::LazyLock::new(|| {
        busbar_crypto::random::<8>().map_or(0x9e37_79b9_7f4a_7c15, u64::from_le_bytes)
    });
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let id = *SEED ^ seq.wrapping_mul(0x517c_c1b7_2722_0a95);
    if id == 0 {
        1
    } else {
        id
    }
}

fn emit_one_span(
    hub: &crate::export::ExportHub,
    trace_id: u64,
    span_id: u64,
    parent_span_id: Option<u64>,
    name: &str,
    is_forward: bool,
    (start_us, duration_us): (u64, u64),
    (set_name, req_id, extra_attrs): (&str, &str, &[(String, String)]),
) {
    let start_ns = start_us.saturating_mul(1_000);
    let busy_ns = duration_us.saturating_mul(1_000);
    let end_ns = start_ns.saturating_add(busy_ns);
    let parent_kv = parent_span_id
        .map(|p| format!(r#","parent_span_id":"{p:016x}""#))
        .unwrap_or_default();
    let name_q = quote(name);
    let set_label = crate::frozen_customer_text::METRIC_LABEL_GROUP;
    let set_q = quote(set_name);
    let req_q = quote(req_id);
    let mut attrs = format!(
        r#"{{"key":"code.file.path","value":"crates/busbar-engine/src/exchange.rs"}},{{"key":"code.module.name","value":"busbar_engine::exchange"}},{{"key":"code.line.number","value":1}},{{"key":"thread.id","value":1}},{{"key":"busbar.target","value":"busbar_engine::exchange"}},{{"key":"busbar.busy_ns","value":{busy_ns}}},{{"key":"busbar.idle_ns","value":0}}"#
    );
    // PM ruling OBS-ENTRY-SPANS: entry spans carry no non-metadata attributes; `forward` carries set/request/label attrs.
    let plain = if is_forward {
        use std::fmt::Write as _;
        let _ = write!(
            attrs,
            r#",{{"key":"busbar.{set_label}","value":{set_q}}},{{"key":"busbar.request_id","value":{req_q}}}"#
        );
        for (k, v) in extra_attrs {
            if k == set_label
                || k == "request_id"
                || k == "target"
                || k == "busy_ns"
                || k == "idle_ns"
            {
                continue;
            }
            let k_q = quote(&format!("busbar.{k}"));
            let v_q = quote(v);
            let _ = write!(attrs, r#",{{"key":{k_q},"value":{v_q}}}"#);
        }
        format!(
            r#"{{"trace_id":"{trace_id:016x}","span_id":"{span_id:016x}"{parent_kv},"name":{name_q},"start":{start_us},"duration_us":{duration_us},"{set_label}":{set_q},"request_id":{req_q}}}"#
        )
    } else {
        format!(
            r#"{{"trace_id":"{trace_id:016x}","span_id":"{span_id:016x}"{parent_kv},"name":{name_q},"start":{start_us},"duration_us":{duration_us}}}"#
        )
    };
    let full = format!(
        r#"{{"trace_id":"{trace_id:016x}","span_id":"{span_id:016x}"{parent_kv},"name":{name_q},"start":{start_us},"duration_us":{duration_us},"span":{{"trace_id":"{trace_id:016x}","span_id":"{span_id:016x}"{parent_kv},"name":{name_q},"start_ns":{start_ns},"end_ns":{end_ns},"attributes":[{attrs}],"events":[],"status":{{"code":"unset","message":""}}}}}}"#
    );
    hub.emit_trace(plain.as_bytes(), full.as_bytes());
}

fn emit_unit_traces(hub: &crate::export::ExportHub, unit: &Unit) {
    let trace_id = next_trace_id();
    let start_us = unit.arrived_ms.saturating_mul(1_000).max(1);
    let duration_us = unit.total_us;
    let set_name = unit.named.as_deref().unwrap_or("none");
    let req_id = if unit.request_id != 0 {
        format!("r_{:016x}", unit.request_id)
    } else {
        format!("r_{trace_id:016x}")
    };
    let parent_id = unit.entry_span.as_deref().map(|entry_name| {
        let entry_id = next_trace_id();
        emit_one_span(
            hub,
            trace_id,
            entry_id,
            None,
            entry_name,
            false,
            (start_us, duration_us),
            (set_name, &req_id, &[]),
        );
        entry_id
    });
    if unit.attempts > 0 {
        let forward_id = next_trace_id();
        emit_one_span(
            hub,
            trace_id,
            forward_id,
            parent_id,
            "forward",
            true,
            (start_us, duration_us),
            (set_name, &req_id, &unit.labels),
        );
    }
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

    /// Attaches or clears the `STREAM_AUDIT` exporter sink (`ExportHub`).
    pub fn set_audit_sink(
        &self,
        sink: Option<tokio::sync::mpsc::Sender<crate::export::AuditEvent>>,
    ) {
        self.audit_sink.store(sink.map(Arc::new));
    }

    /// Attaches or clears the telemetry [`crate::export::ExportHub`] (`STREAM_LOGS` / `STREAM_TRACES`).
    pub fn set_exports(&self, hub: Option<Arc<crate::export::ExportHub>>) {
        self.exports.store(hub);
    }

    /// Sets the node's audit chain name (configured `node.id`, default `"admin"`).
    pub fn set_chain_name(&self, name: &str) {
        self.journal.set_chain_name(name);
    }

    /// Hydrates and persists the admin/node audit journal in `store`.
    pub fn attach_journal_store(&self, store: Arc<crate::store::CoreStore>) -> Result<(), String> {
        self.journal.attach_store(store)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn tree(&self) -> RwLockReadGuard<'_, Tree> {
        read(&self.tree)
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

    /// The ledger things (`instance`, class) the opened planes state (D_LEDGER).
    pub fn declare(&self, things: Vec<(String, String)>) {
        *write(&self.things) = things;
    }

    /// The per-call unit estimates (`expected_units`) configured across planes.
    pub fn set_expected(&self, expected: Vec<(String, u64)>) {
        *write(&self.expected) = expected;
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

    /// The rate era in force at `at_ms` (rc1's `RawRateEra`): its effective start and the version metering rows name it
    /// by (`busbar.rate_card.entry.v1:<id>`). `None` before the history is read.
    pub fn era(&self, at_ms: u64) -> Option<(u64, String)> {
        if let Some(e) = lock(&self.staged).iter().rev().find(|e| e.from <= at_ms) {
            return Some((
                e.from,
                format!("{}{}", prices::VERSION_PREFIX, prices::id(&e.key)),
            ));
        }
        read(&self.prices).era(at_ms)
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

    fn sums(&self) -> RwLockReadGuard<'_, Vec<UnitSum>> {
        read(&self.sums)
    }

    /// The admin generation the group tree was last taken at.
    pub fn generation(&self) -> u64 {
        self.tree().generation
    }

    /// Admit judges against `groups` from now on, `frozen` refused outright (taken at admin `generation`).
    pub fn govern(&self, generation: u64, groups: Vec<Group>, frozen: Vec<String>) {
        let mut tree = write(&self.tree);
        *tree = Tree {
            generation,
            groups,
            frozen,
        };
    }

    /// The budget windows current at `now` (seconds), for boot's read of every node's usage.
    fn budget_windows(&self, now: u64) -> Vec<u64> {
        budget_windows(&self.tree().groups, now)
    }

    /// Whether `unit`'s cumulative spend (plus already-settled spend) has reached any hard budget on `group`.
    pub fn budget_dried(&self, group: Option<&str>, unit: &Unit) -> bool {
        if !unit.money || group.is_none() {
            return false;
        }
        self.flush_intake();
        let tree = self.tree();
        let chain = chain(&tree.groups, group);
        if chain.iter().all(|g| g.limits.is_empty()) {
            return false;
        }
        let now = now_ms() / 1000;
        let state = self.state();
        let cards = read(&self.cards);
        let (_, costs) = price_with(&cards, unit);
        let unit_total = costs.map_or(0, |(_, total)| total);
        for g in &chain {
            for limit in &g.limits {
                if limit.finish_on_exhaustion {
                    continue;
                }
                if limit.metric == Metric::Budget && limit.unit.is_none() {
                    let start = bounds(limit.per.as_deref(), now).map_or(0, |(start, _)| start);
                    let bucket = bucket_of(g, limit);
                    let spent = use_sum(&state, &bucket, start, true, &|c, n| {
                        priced_use(&cards, c, n)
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
            if unsaved != 0 && self.latch.stalled(unsaved, now_ms()) {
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
        self.flush_intake();
        let (tree, sums) = (self.tree(), self.sums());
        let chain = chain(&tree.groups, group);
        if let Some(missing) = group.filter(|_| chain.is_empty()) {
            return fail(
                Metric::Budget,
                format!("Your quota configuration is incomplete (group '{missing}' is not configured). Please contact your administrator."),
                false,
                false,
            );
        }
        if let Some(g) = chain.iter().find(|g| tree.frozen.contains(&g.name)) {
            return fail(
                Metric::Requests,
                format!("Your API key does not currently have access to this resource (group '{}' is disabled).", g.name),
                true,
                false,
            );
        }
        if chain.iter().all(|g| g.limits.is_empty()) {
            return Ok(hold);
        }
        let now = now_ms() / 1000;
        let expected = read(&self.expected).clone();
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
        let mut state = self.state();
        let cards = money.then(|| read(&self.cards));
        let fee_est = cards.as_deref().map_or(0u128, |k| {
            k.iter()
                .map(|(_, c)| c.fee_minor)
                .max()
                .unwrap_or(0)
                .saturating_mul(NANOS_PER_MINOR)
        });
        for g in &chain {
            for (at, limit) in g.limits.iter().enumerate() {
                let start = bounds(limit.per.as_deref(), now).map_or(0, |(start, _)| start);
                let bucket = bucket_of(g, limit);
                let over = match limit.metric {
                    Metric::Concurrent => {
                        state.inflight.get(&g.name).copied().unwrap_or(0) >= limit.amount
                    }
                    Metric::Requests => {
                        let counted = state
                            .admitted
                            .get(&(g.name.clone(), at))
                            .filter(|(since, _)| *since == start)
                            .map_or(0, |(_, count)| *count);
                        // This process's admissions, and every other node's committed requests of the window.
                        counted + use_sum(&state, &bucket, start, false, &requests_of)
                            >= limit.amount
                    }
                    Metric::Budget if limit.unit.is_some() => {
                        let word = limit.word();
                        let counted = use_sum(&state, &bucket, start, true, &|c, n| {
                            units_in(&sums, c, n, word)
                        });
                        let held = state
                            .reserved
                            .get(&(g.name.clone(), at))
                            .filter(|(since, _)| *since == start)
                            .map_or(0, |(_, v)| *v);
                        let est = estimate_of(word);
                        let cap = limit.amount * MICROS;
                        if est > 0 {
                            counted.saturating_add(held).saturating_add(est) > cap
                        } else {
                            counted.saturating_add(held) >= cap
                        }
                    }
                    Metric::Budget if money => {
                        let spent = use_sum(&state, &bucket, start, true, &|c, n| {
                            cards.as_deref().map_or(0, |k| priced_use(k, c, n))
                        });
                        let held = state
                            .reserved
                            .get(&(g.name.clone(), at))
                            .filter(|(since, _)| *since == start)
                            .map_or(0, |(_, v)| *v);
                        let cap = limit.amount * NANOS_PER_MINOR;
                        if fee_est > 0 {
                            spent.saturating_add(held).saturating_add(fee_est) > cap
                        } else {
                            spent.saturating_add(held) >= cap
                        }
                    }
                    // rc1: admitted work may pass the cap; a unit is refused once the window's count reached it.
                    Metric::Tokens | Metric::Unit => {
                        let word = limit.word();
                        let counted = use_sum(&state, &bucket, start, true, &|c, n| {
                            units_in(&sums, c, n, word)
                        });
                        counted >= limit.amount * MICROS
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
                if limit.metric == Metric::Requests {
                    let start = bounds(limit.per.as_deref(), now).map_or(0, |(start, _)| start);
                    let counted = state
                        .admitted
                        .entry((g.name.clone(), at))
                        .or_insert((start, 0));
                    if counted.0 != start {
                        *counted = (start, 0);
                    }
                    counted.1 += 1;
                    hold.admitted.push((g.name.clone(), at, start));
                } else if limit.metric == Metric::Budget {
                    let est = match limit.unit.as_deref() {
                        Some(word) => estimate_of(word),
                        None if money => fee_est,
                        None => 0,
                    };
                    if est > 0 {
                        let start = bounds(limit.per.as_deref(), now).map_or(0, |(start, _)| start);
                        let slot = state
                            .reserved
                            .entry((g.name.clone(), at))
                            .or_insert((start, 0));
                        if slot.0 != start {
                            *slot = (start, 0);
                        }
                        slot.1 = slot.1.saturating_add(est);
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
        let mut windows: Vec<&str> = Vec::new();
        for limit in group
            .limits
            .iter()
            .filter(|l| l.metric != Metric::Concurrent)
        {
            let window = limit.per.as_deref().unwrap_or("total");
            if !windows.contains(&window) {
                windows.push(window);
            }
        }
        let enabled = !tree.frozen.iter().any(|frozen| frozen == name);
        let mut out = format!(
            r#"{{"group":{},"enabled":{enabled},"buckets":["#,
            quote(name)
        );
        // Lock order everywhere: tree, sums, then state.
        let (sums, state) = (self.sums(), self.state());
        for (n, window) in windows.into_iter().enumerate() {
            let start = bounds(Some(window), now).map_or(0, |(start, _)| start);
            let bucket = bucket_id(name, window, None);
            // Every node's committed usage of the window and this process's (rc1's budget cells), priced at read.
            let cards = read(&self.cards);
            let spent = use_sum(&state, &bucket, start, true, &|c, n| {
                priced_use(&cards, c, n)
            });
            drop(cards);
            let requests = use_sum(&state, &bucket, start, true, &requests_of);
            let requests = u64::try_from(requests).unwrap_or(u64::MAX);
            let cents = spent / NANOS_PER_MINOR;
            let cap_of = |metric: Metric| {
                group
                    .limits
                    .iter()
                    .find(|l| l.metric == metric && l.per.as_deref().unwrap_or("total") == window)
                    .map(|l| l.amount)
            };
            let _ = write!(
                out,
                r#"{}{{"window":{},"requests":{requests},"units":"#,
                if n == 0 { "" } else { "," },
                quote(window)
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
            match cap_of(Metric::Tokens) {
                Some(cap) => {
                    let word = Metric::Tokens.word();
                    let _ = write!(out, r#","unit_caps":[{{"unit":"{word}","cap":{cap}}}]"#);
                }
                None => out.push_str(r#","unit_caps":[]"#),
            }
            if let Some(cap) = cap_of(Metric::Budget) {
                let left = cap.saturating_sub(cents);
                let _ = write!(
                    out,
                    r#","budget_cap":{cap},"budget_remaining_cents":{left}"#
                );
            }
            out.push('}');
        }
        drop((state, sums));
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

    /// An admin write that changed state: one sealed unit of the `admin` instance, answered `status`.
    pub fn seal_admin(&self, status: u16) {
        self.seal(Unit {
            arrived_ms: now_ms(),
            instance: ADMIN.to_owned(),
            status,
            ..Unit::default()
        });
    }

    /// The live records stream: the sealed records from position `from` on (a `/records` cursor's), at most `max`,
    /// each with the position after it, its event id (the cursor that resumes after it) and its text.
    pub fn records_from(&self, from: u64, max: usize) -> Vec<(u64, String, String)> {
        self.flush_intake();
        let state = self.state();
        let mut out = Vec::new();
        for sealed in state.sealed.iter().filter(|s| s.seq >= from).take(max) {
            let mut text = String::new();
            self.record(&mut text, sealed);
            let next = sealed.seq + 1;
            out.push((next, format!("rc1.{:016x}.{next}", self.node), text));
        }
        out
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

    /// Meters a durable run's single-billed `RunUsage` classes onto the payer's `/usage` and budget ledgers
    /// without sealing a duplicate unit record or incrementing the request counter.
    pub fn meter_run(&self, unit: &Unit, classes: &[(String, u64)]) {
        let cells = money::run_cells_of(unit, classes);
        let buckets = {
            let tree = self.tree();
            budget_buckets(
                &tree.groups,
                unit.group.as_deref(),
                unit.key.as_deref(),
                unit.arrived_ms / 1000,
            )
        };
        let uses = money::run_uses_of(unit, classes, &buckets);
        if cells.is_empty() && uses.is_empty() {
            return;
        }
        let linked_ms = now_ms();
        let staged = lock(&self.staged);
        let prices_book = read(&self.prices);
        let has_era = !staged.is_empty() || !prices_book.entries.is_empty();
        let era = if has_era {
            staged
                .iter()
                .rev()
                .find(|entry| entry.from <= linked_ms)
                .map(|entry| {
                    (
                        entry.from,
                        format!("{}{}", prices::VERSION_PREFIX, prices::id(&entry.key)),
                    )
                })
                .or_else(|| prices_book.era(linked_ms))
        } else {
            None
        };
        drop((prices_book, staged));
        let store = self.latch.live();
        let mut state = self.state();
        let meters = cells.into_iter().map(|(mut c, d)| {
            if let Some((from, version)) = &era {
                (c.priced_from_ms, c.version) = (*from, version.clone());
            }
            (money::Row::Meter(c), d)
        });
        let use_rows = uses.into_iter().map(|(c, d)| (money::Row::Use(c), d));
        for (row, d) in meters.chain(use_rows) {
            let live = state.live.entry(row.clone()).or_default();
            *live = live.saturating_add(d.unsigned_abs());
            if store {
                let slot = state.pending.entry(row).or_default();
                *slot = slot.saturating_add(d);
                self.latch.stamp(linked_ms);
            }
        }
    }

    /// Prices, links, meters, and records a batch of ended units under a single `state` lock acquisition.
    fn seal_batch(&self, batch: Vec<(Unit, u64)>) {
        let tree = self.tree();
        let staged = lock(&self.staged);
        let prices_book = read(&self.prices);
        let cards = read(&self.cards);
        let declared = read(&self.attributes);
        let has_era = !staged.is_empty() || !prices_book.entries.is_empty();
        let mut prepared = Vec::with_capacity(batch.len());
        for (mut unit, linked_ms) in batch {
            let (fee_count, costs) = price_with(&cards, &unit);
            for attribute in declared.iter().filter(|a| a.instance == unit.instance) {
                let value = if attribute.served {
                    unit.member.as_ref()
                } else {
                    unit.named.as_ref().or(unit.member.as_ref())
                };
                if let Some(value) = value.filter(|value| !value.is_empty()) {
                    unit.attributes
                        .push((attribute.name.clone(), value.clone()));
                }
            }
            // The budget buckets the unit charges: its key's, and each limited group of its chain at each window its limits
            // count.
            let (group, key) = (unit.group.as_deref(), unit.key.as_deref());
            // The rate era the unit is metered under (rc1's `RawRateEra`, recorded on its metering cells).
            let era = if has_era {
                staged
                    .iter()
                    .rev()
                    .find(|entry| entry.from <= linked_ms)
                    .map(|entry| {
                        (
                            entry.from,
                            format!("{}{}", prices::VERSION_PREFIX, prices::id(&entry.key)),
                        )
                    })
                    .or_else(|| prices_book.era(linked_ms))
            } else {
                None
            };
            let buckets = budget_buckets(&tree.groups, group, key, unit.arrived_ms / 1000);
            prepared.push((unit, linked_ms, fee_count, costs, era, buckets));
        }
        drop((prices_book, staged, tree, declared, cards));
        // PERF-1-AUDIT C.2: a unit's plane-emitted audit evidence precedes its sealed record.
        for (unit, _, _, _, _, _) in &prepared {
            if unit.plane_audits.is_empty() {
                continue;
            }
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
                self.admin_typed(&AdminRow {
                    action,
                    resource,
                    outcome,
                    actor,
                    request_id: Some(&unit_id),
                    kind: Some("plane"),
                    instance: Some(&unit.instance),
                    ..AdminRow::default()
                });
            }
        }
        let store = self.latch.live();
        let reg = crate::metrics::registry();
        let record_metrics = !reg.is_off();
        let mut state = self.state();
        for (unit, linked_ms, fee_count, costs, era, buckets) in prepared {
            state.seq += 1;
            let sealed = Sealed {
                seq: state.seq,
                unit,
                fee_count,
                costs,
            };
            // Its audit line, linked (hashed, never signed) as it is sealed; the notary stamps it off the request path.
            state.chain.link_unit(&sealed, self.node, linked_ms);
            if let Some(sink) = self.audit_sink.load().as_deref() {
                if let Some(ev) = state.chain.last_event(self.boot_nonce.to_be_bytes()) {
                    let _ = sink.try_send(ev);
                }
            }
            // Its money: the cells the readers sum, and, where a store keeps it, the writer's next batch.
            let meters = money::cells_of(&sealed).into_iter().map(|(mut c, d)| {
                if let Some((from, version)) = &era {
                    (c.priced_from_ms, c.version) = (*from, version.clone());
                }
                (money::Row::Meter(c), d)
            });
            let uses = money::uses_of(&sealed, &buckets)
                .into_iter()
                .map(|(c, d)| (money::Row::Use(c), d));
            for (cell, delta) in meters.chain(uses) {
                let live = state.live.entry(cell.clone()).or_default();
                *live = live.saturating_add(delta.unsigned_abs());
                if store {
                    let slot = state.pending.entry(cell).or_default();
                    *slot = slot.saturating_add(delta);
                    self.latch.stamp(linked_ms);
                }
            }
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
            if let Some(hub) = self.exports.load().as_deref() {
                if sealed.unit.instance != ADMIN {
                    let mut line = String::with_capacity(800);
                    self.record(&mut line, &sealed);
                    if let Some(rest) = line.strip_prefix('{') {
                        let tagged = format!(
                            r#"{{"correlation_id":"r_{:016x}",{rest}"#,
                            sealed.unit.request_id
                        );
                        hub.emit_stream(
                            busbar_plugin_sdk::export::STREAM_LOGS,
                            tagged.into_bytes(),
                        );
                    }
                    if hub.has_traces() {
                        emit_unit_traces(hub, &sealed.unit);
                    }
                }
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

    /// `GET /records`: one page of the sealed units, oldest first, that the query's filters (`key`, `instance`,
    /// `group`, `target`, `outcome`) admit, from its `cursor` on, at most its `limit`. `Err`: the query is refused (rc1's reason, its message).
    pub fn records(&self, query: &str) -> Result<String, (&'static str, &'static str)> {
        let mut filters: Vec<(&str, &str)> = Vec::new();
        let (mut limit, mut from) = (LIMIT_DEFAULT, 1u64);
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            match name {
                "limit" => {
                    limit = value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| *n <= LIMIT_MAX)
                        .ok_or((
                            "invalid_query_value",
                            "a numeric query parameter is not an integer in its range",
                        ))?
                        .max(1);
                }
                "cursor" => {
                    from = record_position(value)
                        .ok_or(("malformed_cursor", "the cursor is malformed"))?;
                }
                "key" | "instance" | "group" | "target" | "outcome" | "kind" => {
                    filters.push((name, value));
                }
                "wait" | "from_ms" | "to_ms" | "provider" | "reason" | "unit" => {}
                // rc1: an attribute filter is judged against what the planes declare their records carry.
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
                    filters.push((name, value));
                }
            }
        }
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
            let unit = &sealed.unit;
            let admits = filters.iter().all(|(name, want)| {
                if let Some(attr) = name.strip_prefix("attr.") {
                    return unit.attributes.iter().any(|(n, v)| n == attr && v == *want);
                }
                let have = match *name {
                    "key" => unit.key.as_deref(),
                    "group" => unit.group.as_deref(),
                    "outcome" => Some(outcome(unit.end)),
                    "target" => None,
                    _ => Some(unit.instance.as_str()),
                };
                if *name == "target" {
                    return target(unit).as_deref() == Some(*want);
                }
                have == Some(*want)
            });
            if admits {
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
        let _ = write!(
            body,
            r#"{{"schema":"{SCHEMA}","seq":"{}","unit":"node_{:016x}.{:032x}.{}","unit_key":"{}","arrived_at_ms":{},"arrived_at_precision":"ms","op_class":"{}","category":"{}","kind":{},"instance":{},"target":{},"provider":{},"group":{},"key":{},"minted_via":{minted},"delegate":null,"user":null,"labels":{{}},"attributes":{},"outcome":"{}","finish":"{}","reason":"#,
            sealed.seq,
            self.node,
            self.boot_nonce,
            unit.request_id,
            unit.request_id,
            unit.arrived_ms,
            if unit.instance == ADMIN {
                "admin"
            } else {
                "data"
            },
            if unit.instance == ADMIN {
                "admin"
            } else {
                "plane"
            },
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
        let status = if unit.status == 0 {
            "null".to_owned()
        } else {
            unit.status.to_string()
        };
        let _ = write!(
            body,
            r#","status":{status},"delivery":{{"state":"{state}","reason":{},"body_bytes":{}}},"timing":{{"ttft_us":null,"total_us":{},"queue_us":null}},"attempts":[],"attempts_total":{},"usage":{{"classes":{{"#,
            opt(reason),
            unit.body_bytes,
            if unit.total_us == 0 {
                "null".to_owned()
            } else {
                unit.total_us.to_string()
            },
            unit.attempts,
        );
        let classes: BTreeMap<&str, u64> = unit
            .classes
            .iter()
            .map(|(class, micros)| (class.as_str(), *micros))
            .collect();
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
            .map(|(_, total)| quote(&decimal(*total, 1000)));
        let _ = write!(
            body,
            r#"}},"fee_count":{}}},"spend_micros":{},"rate_card_version":null,"priced_by":null,"priced":{}"#,
            sealed.fee_count,
            spend.as_deref().unwrap_or("null"),
            sealed.costs.is_some(),
        );
        let hash = busbar_crypto::sha256(body.as_bytes());
        out.push_str(&body);
        out.push_str(r#","hash":""#);
        for byte in hash {
            let _ = write!(out, "{byte:02x}");
        }
        out.push_str("\"}");
    }

    /// `GET /usage`: today's (UTC) bucket: the total, each member's and each key's requests and spend, and each
    /// class's count and cost. A refused unit is no request of it. `name_of` names a key id.
    pub fn usage(&self, name_of: &dyn Fn(&str) -> Option<String>) -> String {
        self.flush_intake();
        let now = now_ms() / 1000;
        let start = now / DAY_S * DAY_S;
        let mut total = Tally::default();
        // A member row: its plane instance, member and provider.
        let mut members: Vec<((String, String, String), Tally)> = Vec::new();
        let mut keys: Vec<(String, Tally)> = Vec::new();
        // rc1's readers: the day's metering cells of every node (committed) and this one (sealed), priced at the sheet in
        // force.
        let book = read(&self.prices);
        let state = self.state();
        let cards = read(&self.cards);
        for (cell, n) in meter_cells(&state).filter(|(cell, _)| cell.day == start) {
            // Priced at the rate sheet of the era it was metered under (rc1), else the sheet in force.
            let (instance, member, _) = cell.member();
            let era = book.sheet(&cell.version, cell.day.saturating_mul(1000), instance);
            let cost = match era {
                Some(sheet) => price(
                    &[(instance.to_owned(), sheet)],
                    instance,
                    member,
                    &cell.counter,
                    n,
                ),
                None => priced(&cards, cell, n),
            };
            let (instance, member, provider) = cell.member();
            total.add_cell(cell, n, cost);
            // A fee on the plane's fee lane names no member: it is the total's and the key's.
            if !member.is_empty() {
                let at = (instance.to_owned(), member.to_owned(), provider.to_owned());
                tally_of(&mut members, at).add_cell(cell, n, cost);
            }
            tally_of(&mut keys, cell.key_id.clone()).add_cell(cell, n, cost);
        }
        drop((cards, state, book));
        let mut out = format!(
            r#"{{"window":{{"start":{start},"end":{}}},"as_of":{now},"currency":"USD","rate_card_version":null,"total":"#,
            start + DAY_S
        );
        total.write(&mut out);
        out.push_str(r#","by_member":["#);
        // D394: a member row holds the facts constant over it, those core fills from the serving member.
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
        out.push_str(r#"],"by_key":["#);
        for (n, (key, tally)) in keys.iter().enumerate() {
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
        out.push_str(r#"],"by_key_truncated":false}"#);
        out
    }

    /// `GET /keys/{id}/usage`: the key's requests and spend (in minor units) over rc1's `total` window (every unit
    /// held; a refused unit is no request of it).
    pub fn key_usage(&self, id: &str, group: Option<&str>) -> String {
        self.flush_intake();
        let (sums, state) = (self.sums(), self.state());
        // rc1's reader of the `total` period: the key's own bucket at its lifetime window 0, every node's committed
        // cells and this one's, priced at the sheet in force.
        let cards = read(&self.cards);
        let spend = use_sum(&state, id, 0, true, &|c, n| priced_use(&cards, c, n));
        drop(cards);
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
}

/// Prices `unit` against a pre-locked slice of rate `cards`.
fn price_with(cards: &[(String, RateCard)], unit: &Unit) -> (u32, Option<(Vec<u128>, u128)>) {
    if !unit.money {
        return (0, Some((vec![0; unit.classes.len()], 0)));
    }
    let sheet = cards
        .iter()
        .find(|(instance, _)| *instance == unit.instance)
        .map(|(_, sheet)| sheet);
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
        return (
            fee_count,
            (fee_total > 0).then(|| (vec![0; unit.classes.len()], fee_total)),
        );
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
}

fn tally_of<K: PartialEq>(rows: &mut Vec<(K, Tally)>, key: K) -> &mut Tally {
    let at = match rows.iter().position(|(k, _)| *k == key) {
        Some(at) => at,
        None => {
            rows.push((key, Tally::default()));
            rows.len() - 1
        }
    };
    &mut rows[at].1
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
    let sealed = state
        .live
        .iter()
        .filter(|_| live)
        .filter_map(|(row, n)| match row {
            money::Row::Use(cell) => Some((cell, n)),
            money::Row::Meter(_) => None,
        });
    let cells = state.budgets.iter().chain(sealed);
    let mine = cells.filter(|(c, _)| c.bucket == group && c.window == start);
    mine.fold(0u128, |sum, (c, n)| sum.saturating_add(value(c, *n)))
}

/// Every metering cell the usage readers sum: every node's committed totals as boot read them, and every cell this
/// process sealed (rc1's readers: the committed rows plus this node's own and held totals).
fn meter_cells(state: &State) -> impl Iterator<Item = (&money::Cell, u128)> {
    let sealed = state.live.iter().filter_map(|(row, n)| match row {
        money::Row::Meter(cell) => Some((cell, *n)),
        money::Row::Use(_) => None,
    });
    state.past.iter().map(|(cell, n)| (cell, *n)).chain(sealed)
}

/// A budget cell's requests.
fn requests_of(cell: &money::Use, n: u128) -> u128 {
    if cell.counter == money::Counter::Requests {
        n
    } else {
        0
    }
}

/// A budget cell's micro-units of the unit `name` (a class its plane sums under it), never a fee.
fn units_in(sums: &[UnitSum], cell: &money::Use, n: u128, name: &str) -> u128 {
    match (&cell.counter, cell.member()) {
        (money::Counter::Unit(class), (instance, member))
            if !member.is_empty() && summed(sums, instance, class, name) =>
        {
            n
        }
        _ => 0,
    }
}

/// Whether class `class` of plane instance `instance` counts toward the sum `name` it declared (or is it, undeclared).
fn summed(sums: &[UnitSum], instance: &str, class: &str, name: &str) -> bool {
    let sum = sums
        .iter()
        .find(|sum| sum.instance == instance && sum.name == name);
    sum.map_or(class == name, |sum| sum.classes.iter().any(|c| c == class))
}

/// What `n` of a hydrated cell's counter costs at the rate sheet in force (nano-units; 0 unpriced): its fees at the
/// sheet's fee, its class at its lane's rate (rc1 prices metering at read).
fn priced(cards: &[(String, RateCard)], cell: &money::Cell, n: u128) -> u128 {
    let (instance, member, _) = cell.member();
    price(cards, instance, member, &cell.counter, n)
}

/// [`priced`] for a hydrated budget cell.
fn priced_use(cards: &[(String, RateCard)], cell: &money::Use, n: u128) -> u128 {
    let (instance, member) = cell.member();
    price(cards, instance, member, &cell.counter, n)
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
    let Some(sheet) = cards
        .iter()
        .find(|(at, _)| at == instance)
        .map(|(_, sheet)| sheet)
    else {
        return 0;
    };
    match counter {
        money::Counter::Requests => 0,
        money::Counter::Billable => {
            let fee = if sheet.fee_minor > 0 {
                sheet.fee_minor
            } else {
                sheet.session_fee_minor
            };
            n.saturating_mul(fee).saturating_mul(NANOS_PER_MINOR)
        }
        money::Counter::Unit(class) if member.is_empty() => {
            let fee = if class == "per_session" {
                sheet.session_fee_minor
            } else if sheet.fee_minor > 0 {
                sheet.fee_minor
            } else {
                sheet.session_fee_minor
            };
            n.saturating_mul(fee).saturating_mul(NANOS_PER_MINOR) / MICROS
        }
        money::Counter::Unit(class) => {
            let rates = sheet.lane(member).unwrap_or_default();
            let rate = rates
                .iter()
                .find(|(c, _)| c == class)
                .map_or(0, |(_, rate)| *rate);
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
        let start = bounds(limit.per.as_deref(), now).map_or(0, |(start, _)| start);
        if !out.contains(&start) {
            out.push(start);
        }
    }
    out
}

/// The bucket `limit` of `group` counts in (a limit with no window word counts for all time).
fn bucket_of(group: &Group, limit: &Limit) -> String {
    bucket_id(&group.name, limit.per.as_deref().unwrap_or("total"), None)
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
            let at = (
                bucket_of(g, limit),
                bounds(limit.per.as_deref(), now).map_or(0, |(start, _)| start),
            );
            if !out.contains(&at) {
                out.push(at);
            }
        }
    }
    out
}

/// The window `per` names around `now` (seconds): its first second and the next window's (`minute`, `hour` and `day`
/// roll on UTC boundaries, `month` on the UTC calendar month); `None` for `total`, which never rolls.
fn bounds(per: Option<&str>, now: u64) -> Option<(u64, u64)> {
    let len = match per? {
        "minute" => 60,
        "hour" => 3600,
        "day" => DAY_S,
        "month" => return Some(month(now)),
        _ => return None,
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
    let (name, per) = (&group.name, limit.per.as_deref().unwrap_or("total"));
    let text = match limit.metric {
        Metric::Concurrent => format!(
            "Too many concurrent requests (group '{name}' is at its in-flight limit). Please retry shortly."
        ),
        Metric::Budget => match limit.unit.as_deref() {
            Some(unit) => format!(
                "You have exceeded your current quota (group '{name}' budget of {unit} per {per} exhausted). Please check \
                 your plan and billing details."
            ),
            None => format!(
                "You have exceeded your current quota (group '{name}' budget per {per} exhausted). Please check \
                 your plan and billing details."
            ),
        },
        _ => format!(
            "Rate limit exceeded (group '{name}': {} per {per}). Please retry after the indicated time.",
            limit.word()
        ),
    };
    let retry_s = match limit.metric {
        Metric::Concurrent => None,
        _ => bounds(limit.per.as_deref(), now).map(|(_, end)| (end - now).max(1)),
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

/// The position a `/records` cursor (or a records stream's `Last-Event-ID`) names: the next record's sequence.
pub fn record_position(cursor: &str) -> Option<u64> {
    let (_, next) = cursor.strip_prefix("rc1.")?.split_once('.')?;
    next.parse().ok()
}

/// A unit's record attributes as one JSON object, in declared order.
fn attributes(unit: &Unit) -> String {
    let mut out = String::from("{");
    for (n, (name, value)) in unit.attributes.iter().enumerate() {
        let _ = write!(
            out,
            "{}{}:{}",
            if n == 0 { "" } else { "," },
            quote(name),
            quote(value)
        );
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

fn outcome(end: End) -> &'static str {
    match end {
        End::Completed => "completed",
        End::Refused(_) => "refused",
        End::Failed => "failed",
        End::CallerGone => "aborted",
    }
}

fn finish(end: End) -> &'static str {
    match end {
        End::Completed => "complete",
        End::CallerGone => "partial",
        End::Refused(_) | End::Failed => "error",
    }
}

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

/// A JSON string, or `null`.
fn opt(text: Option<&str>) -> String {
    text.map_or_else(|| "null".to_owned(), quote)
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
            per: Some("day".into()),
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
            per: Some("day".into()),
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
}
