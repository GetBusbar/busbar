// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hash-chained admin audit log served by `GET /audit` (`AuditEntry` / `AuditPageView`), oldest first.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};

use busbar_plugin_sdk::json;

use super::{lock, now_ms, quote, Ledger};
use crate::store::{self as st, CoreStore};

const ROWS_MAX: usize = 100_000;
const LIMIT_DEFAULT: usize = 200;
const LIMIT_MAX: usize = 1000;
const CURSOR_MAX: usize = 11 * 1024;
const CURSOR_KEYS_MAX: usize = 16;
#[cfg(test)]
const GENESIS: &str = "";

#[derive(Clone, Debug)]
struct Row {
    seq: u64,
    at_ms: u64,
    hash: String,
    chain: String,
    action: String,
    resource: String,
    severity: String,
    kind: String,
    instance: String,
    text: String,
}

#[derive(Default)]
struct AuditFilter {
    actions: Option<Vec<String>>,
    resource: Option<String>,
    chain: Option<String>,
    severity: Option<String>,
    kind: Option<String>,
    instance: Option<String>,
}

impl Row {
    // `action` matches exact name or dot-separated family prefix (e.g. `key` matches `key.create`).
    impl_one! {
        fn admitted(&self, f: &AuditFilter) -> bool { let family = f.actions.as_ref().is_none_or(|wants| wants.iter().any(|want| self.action == *want || self.action.strip_prefix(want.as_str()).is_some_and(|rest| rest.starts_with('.')))); family && f.resource.as_deref().is_none_or(|want| self.resource == want) && f.chain.as_deref().is_none_or(|want| self.chain == want) && f.severity.as_deref().is_none_or(|want| self.severity == want) && f.kind.as_deref().is_none_or(|want| self.kind == want) && f.instance.as_deref().is_none_or(|want| self.instance == want) }
    }
}

impl_one! {
    /// The position an audit stream's `Last-Event-ID` (or an `/audit` cursor) names: `a1.<chain>.<seq>`.
    pub fn audit_position(id: &str) -> Option<u64> { let (c, s) = id.strip_prefix("a1.")?.rsplit_once('.')?; (!c.is_empty()).then(|| s.parse().ok()).flatten() }
    /// Parses a chain-bound audit position `a1.<chain>.<seq>`, distinguishing malformed syntax from another chain (`cursor_mismatch`).
    pub fn audit_position_for(id: &str, expected_chain: &str) -> Result<u64, (&'static str, &'static str)> { let bad = ("malformed_cursor", "invalid pagination cursor"); let (c, s) = id.strip_prefix("a1.").and_then(|r| r.rsplit_once('.')).ok_or(bad)?; if c.is_empty() { return Err(bad); } let seq = s.parse::<u64>().map_err(|_| bad)?; if c != expected_chain { return Err(("cursor_mismatch", "cursor belongs to another audit chain")); } Ok(seq) }
    fn sha256_hex(bytes: &[u8]) -> String { busbar_plugin_sdk::codec::hex_lower(&busbar_crypto::sha256(bytes)) }
}

pub(crate) const AUDIT_STORE_INSTANCE: &str = "busbar.audit-journal";
const AUDIT_STORE_SCHEMA: &str = "journal.v1";
const AUDIT_CHAINS_SCHEMA: &str = "journal.chains.v1";
const BOOT_NODE_INSTANCE: &str = "busbar.boot";
const BOOT_NODE_SCHEMA: &str = "busbar.node.v1";

/// Retained staged append after an uncertain Store outcome so a retry reconciles the exact row before allocating a new seq.
#[derive(Clone, Debug)]
struct PendingWrite {
    at_ms: u64,
    prev_seq: u64,
    prev_hash: String,
    schema: String,
    key: [u8; 8],
    bytes: Vec<u8>,
    row: Row,
    hash: String,
    stable_retry: bool,
}

struct StagedBatchRow {
    op_id: u64,
    stable_retry: bool,
    prev_seq: u64,
    prev_hash: String,
    key: [u8; 8],
    bytes: Vec<u8>,
    row: Row,
    hash: String,
}

#[derive(Clone, Debug)]
struct OwnedAdminRow {
    action: String,
    resource: String,
    outcome: String,
    actor: String,
    config_generation: Option<u64>,
    request_id: Option<String>,
    idempotency_key: Option<String>,
    kind: Option<String>,
    instance: Option<String>,
    data: String,
    severity: Option<String>,
    message: String,
    client_request_id: Option<String>,
    trace_id: Option<String>,
    operation_id: Option<String>,
    unconditional: Option<bool>,
}

impl OwnedAdminRow {
    impl_one! {
        fn from_ref(r: &AdminRow<'_>) -> Self { Self { action: r.action.to_owned(), resource: r.resource.to_owned(), outcome: r.outcome.to_owned(), actor: r.actor.to_owned(), config_generation: r.config_generation, request_id: r.request_id.map(str::to_owned), idempotency_key: r.idempotency_key.map(str::to_owned), kind: r.kind.map(str::to_owned), instance: r.instance.map(str::to_owned), data: r.data.to_owned(), severity: r.severity.map(str::to_owned), message: r.message.to_owned(), client_request_id: r.client_request_id.map(str::to_owned), trace_id: r.trace_id.map(str::to_owned), operation_id: r.operation_id.map(str::to_owned), unconditional: r.unconditional } }
        fn as_ref(&self) -> AdminRow<'_> { AdminRow { action: &self.action, resource: &self.resource, outcome: &self.outcome, actor: &self.actor, config_generation: self.config_generation, request_id: self.request_id.as_deref(), idempotency_key: self.idempotency_key.as_deref(), kind: self.kind.as_deref(), instance: self.instance.as_deref(), data: &self.data, severity: self.severity.as_deref(), message: &self.message, client_request_id: self.client_request_id.as_deref(), trace_id: self.trace_id.as_deref(), operation_id: self.operation_id.as_deref(), unconditional: self.unconditional } }
    }
}

type Receipt = (u64, u64, String);
type BatchOutcome = (usize, Option<String>, Vec<(u64, Receipt)>);

enum JournalReply {
    Sync(std::sync::mpsc::SyncSender<Result<Receipt, String>>),
    Async(tokio::sync::oneshot::Sender<Result<Receipt, String>>),
}

impl JournalReply {
    impl_one! { fn send(self, res: Result<Receipt, String>) -> bool { match self { Self::Sync(tx) => tx.send(res).is_ok(), Self::Async(tx) => tx.send(res).is_ok() } } }
}

struct JournalReq {
    row: OwnedAdminRow,
    logical_id: Option<u64>,
    reply: JournalReply,
}

const JOURNAL_QUEUE_MAX: usize = 1024;

enum JournalCmd {
    Append(Box<JournalReq>),
    AppendBatch(
        Vec<(OwnedAdminRow, Option<u64>)>,
        tokio::sync::oneshot::Sender<(usize, Option<String>)>,
    ),
    Drain(std::sync::mpsc::SyncSender<Result<(), String>>),
}

#[derive(Default)]
struct JournalQueue {
    state: Mutex<(VecDeque<JournalCmd>, bool)>,
    not_empty: Condvar,
    not_full: Condvar,
    async_space: tokio::sync::Notify,
}

impl JournalQueue {
    impl_one! {
        fn close(&self) { lock(&self.state).1 = true; self.not_empty.notify_all(); self.not_full.notify_all(); self.async_space.notify_waiters(); }
        fn close_and_drain(&self) { let dropped = { let mut g = lock(&self.state); g.1 = true; std::mem::take(&mut g.0) }; self.not_empty.notify_all(); self.not_full.notify_all(); self.async_space.notify_waiters(); drop(dropped); }
        fn pop(&self) -> Option<JournalCmd> { let mut g = lock(&self.state); while g.0.is_empty() && !g.1 { g = self.not_empty.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner); } let item = g.0.pop_front()?; drop(g); self.not_full.notify_one(); self.async_space.notify_one(); Some(item) }
        fn push_sync(&self, cmd: JournalCmd) -> Result<(), String> { let mut g = lock(&self.state); while g.0.len() >= JOURNAL_QUEUE_MAX && !g.1 { g = self.not_full.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner); } if g.1 { return Err("audit journal worker stopped".to_owned()); } g.0.push_back(cmd); self.not_empty.notify_one(); Ok(()) }
        fn push_deadline(&self, cmd: JournalCmd, deadline: std::time::Instant) -> Result<(), String> { let mut g = lock(&self.state); while g.0.len() >= JOURNAL_QUEUE_MAX && !g.1 { let left = deadline.saturating_duration_since(std::time::Instant::now()); if left.is_zero() { return Err("audit journal shutdown timed out while enqueuing barrier".to_owned()); } g = self.not_full.wait_timeout(g, left).unwrap_or_else(std::sync::PoisonError::into_inner).0; } if g.1 { return Err("audit journal worker stopped".to_owned()); } g.0.push_back(cmd); self.not_empty.notify_one(); Ok(()) }
    }

    async fn push_async(&self, cmd: JournalCmd) -> Result<(), String> {
        let mut cmd = Some(cmd);
        loop {
            let notified = self.async_space.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = lock(&self.state);
                if g.1 {
                    return Err("audit journal worker stopped".to_owned());
                }
                if g.0.len() < JOURNAL_QUEUE_MAX {
                    if let Some(c) = cmd.take() {
                        g.0.push_back(c);
                    }
                    self.not_empty.notify_one();
                    return Ok(());
                }
            }
            notified.await;
        }
    }
}

struct JournalWorker {
    queue: Arc<JournalQueue>,
    done: Arc<(Mutex<bool>, Condvar)>,
    timed_out: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

crate::opaque_debug!(JournalWorker => "JournalWorker");

impl Drop for JournalWorker {
    impl_one! { fn drop(&mut self) { self.queue.close(); if let Some(h) = self.handle.take() { if !self.timed_out.load(Ordering::Acquire) { let _ = h.join(); } } } }
}

#[derive(Default)]
struct CursorKeys(Mutex<Vec<[u8; 32]>>);
impl std::fmt::Debug for CursorKeys {
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("CursorKeys(<redacted>)") } }
}

const REMOTE_CHUNK_CAP: usize = 256;
type RowChunk = Arc<[Arc<Row>]>;
type Rows = VecDeque<Arc<Row>>;
type Roster = (Vec<String>, BTreeSet<String>, usize);
type BootRoster = (BTreeSet<String>, BTreeSet<String>, usize);
/// What an async page read before it took the sync page builder: the roster, and each named chain's rows.
type Loaded = (Roster, BTreeMap<String, Rows>);
type WriteStart = Result<(u64, Arc<CoreStore>), (u64, u64, String)>;
/// One scanned page of SSE audit stream rows: `(last_scanned_seq, [(seq, k2_cursor, json_row)])`.
pub type StreamPage = (u64, super::StreamRows);

#[derive(Clone, Debug, Default)]
struct RemoteSnapshot {
    chunks: Arc<[RowChunk]>,
    head_offset: usize,
}

impl RemoteSnapshot {
    impl_one! {
        fn first_seq(&self) -> Option<u64> { self.chunks.first().and_then(|c| c.get(self.head_offset)).map(|r| r.seq) }
        fn collect_after(&self, after: u64, max: usize, f: &AuditFilter, sign_key: &[u8; 32]) -> Result<StreamPage, (&'static str, String)> { let (mut last_scanned, mut out) = (after, Vec::new()); let cstart = self.chunks.partition_point(|c| c.last().is_some_and(|r| r.seq <= after)); for (ci, chunk) in self.chunks[cstart..].iter().enumerate() { let off = if cstart == 0 && ci == 0 { self.head_offset } else { 0 }; let slice = chunk.get(off..).unwrap_or(&[]); let rstart = slice.partition_point(|r| r.seq <= after); for r in &slice[rstart..] { if out.len() >= max { return Ok((last_scanned, out)); } last_scanned = r.seq; if r.admitted(f) { out.push((r.seq, encode_stream_cursor(sign_key, &r.chain, r.seq)?, format!("{}}}", r.text))); } } } Ok((last_scanned, out)) }
    }
}

#[derive(Clone, Debug)]
struct RemoteCache {
    snap: RemoteSnapshot,
    chain_digest: String,
    refreshed_at: std::time::Instant,
}

impl RemoteCache {
    impl_one! {
        fn snapshot(&self) -> RemoteSnapshot { self.snap.clone() }
        fn rows_digest(rows: &Rows) -> String { let mut b = Vec::with_capacity(rows.len() * 24); for r in rows { b.extend_from_slice(&r.seq.to_be_bytes()); push_len(&mut b, r.hash.as_bytes()); } sha256_hex(&b) }
        fn from_rows(scanned: Rows, chain_digest: String) -> Self { let mut chunks: Vec<RowChunk> = Vec::new(); let mut buf = Vec::new(); for r in scanned { if buf.is_empty() { buf.reserve(REMOTE_CHUNK_CAP); } buf.push(r); if buf.len() >= REMOTE_CHUNK_CAP { chunks.push(Arc::from(std::mem::take(&mut buf))); } } if !buf.is_empty() { chunks.push(Arc::from(buf)); } Self { snap: RemoteSnapshot { chunks: Arc::from(chunks), head_offset: 0 }, chain_digest, refreshed_at: std::time::Instant::now() } }
    }
}

#[derive(Debug, Default)]
struct JournalCore {
    // One dedicated worker: 0 idle/non-plane, 1 plane batch CPU, 2 plane store operation.
    plane_stage: AtomicU64,
    rows: Mutex<(Rows, u64, String)>,
    chain: RwLock<String>,
    store: Mutex<Option<Arc<CoreStore>>>,
    has_store: AtomicBool,
    next_op_id: AtomicU64,
    pending_writes: Mutex<BTreeMap<u64, PendingWrite>>,
    reconciled_receipts: Mutex<BTreeMap<u64, (u64, u64, String)>>,
    unresolved_err: Mutex<Option<String>>,
    dirty_gen: AtomicU64,
    synced_gen: AtomicU64,
    notify: tokio::sync::Notify,
    cursor_keys: CursorKeys,
    cursor_key_configured: AtomicBool,
    remote_chains: Mutex<BTreeMap<String, RemoteCache>>,
    remote_locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

/// The rows, and the hash of the newest, backed by a dedicated writer worker when durable Store is attached.
#[derive(Debug, Default)]
pub(super) struct Journal {
    core: Arc<JournalCore>,
    worker: Mutex<Option<JournalWorker>>,
}

impl_one! {
    fn fold_resync_row(expected_chain: &str, state: &mut (Rows, u64, String), last_known: u64, kb: &[u8], vb: &[u8]) -> Result<(), String> { let seq = <[u8; 8]>::try_from(kb).map(u64::from_be_bytes).map_err(|_| format!("corrupt audit journal key length {}", kb.len()))?; if seq <= last_known { return Ok(()); } let exp_prev = (!(state.0.is_empty() && state.1 == 0 && last_known == 0 && seq > 1)).then_some(state.2.as_str()); let (row, hash) = parse_stored_row_opt(expected_chain, kb, vb, exp_prev)?; if row.seq <= state.1 { return Err(format!("corrupt audit journal: seq {}", row.seq)); } push_row(state, row, hash); Ok(()) }
    fn random_cursor_key() -> Result<[u8; 32], (&'static str, String)> { busbar_crypto::random::<32>().map_err(|_| ("store_unavailable", "CSPRNG unavailable for audit cursor key".to_owned())) }
    fn discover_boot_roster(store: &Arc<CoreStore>) -> Result<BootRoster, String> { block_on(move || discover_boot_roster_async(store)) }
    async fn discover_boot_roster_async(store: &CoreStore) -> Result<BootRoster, String> { let now = store.now().await.map_err(|e| format!("store clock: {e:?}"))?.saturating_mul(1000); let init = (BTreeSet::new(), BTreeMap::new(), BTreeMap::new(), BTreeSet::new()); let (all, claims, leases, stops) = st::host_scan_fold(store,BOOT_NODE_INSTANCE, BOOT_NODE_SCHEMA, init, |(all, claims, leases, stops), kb, vb| { if let Some(rest) = kb.strip_prefix(b"claim:") { if let Ok(s) = std::str::from_utf8(rest) { if !s.is_empty() { all.insert(s.to_owned()); if let Some(a) = super::restart::Assignment::parse(vb) { claims.insert(s.to_owned(), (a.id, a.epoch, a.writer)); } } } } else if kb.starts_with(b"stable:") { if let Ok(s) = std::str::from_utf8(vb) { if !s.is_empty() { all.insert(s.to_owned()); } } } else if let Some(rest) = kb.strip_prefix(b"stop:") { if let Ok(id) = <[u8; 8]>::try_from(rest).map(u64::from_be_bytes) { stops.insert(id); } } else if let Some(rest) = kb.strip_prefix(b"writer:") { if rest.len() == 24 { if let (Ok(ep), Ok(wr)) = (<[u8; 8]>::try_from(&rest[..8]).map(u64::from_be_bytes), <[u8; 16]>::try_from(&rest[8..24])) { if let Some(exp) = super::restart::lease_expiry(vb) { leases.insert((ep, wr), exp); } } } } Ok(()) }).await?; let (mut active, mut live) = (BTreeSet::new(), 0usize); for (ch, (id, ep, wr)) in claims { if !stops.contains(&id) { if let Some(&exp) = leases.get(&(ep, wr)) { active.insert(ch); if exp > now { live += 1; } } } } Ok((all, active, live)) }
    /// Returns whether any live node holds an unexpired boot lease in `store`.
    pub fn has_live_peers_sync(store: &Arc<CoreStore>) -> Result<bool, String> { discover_boot_roster(store).map(|(_, _, live)| live > 0) }
    fn register_chain_sync(store: &Arc<CoreStore>, chain: &str) -> Result<(), String> { match st::host_cas_batch_sync(store, &[(AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, chain.as_bytes(), None, b"1")]) { Ok(true) => Ok(()), Ok(false) => if st::host_get_sync(store, AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, chain.as_bytes())?.is_some() { Ok(()) } else { Err(format!("failed to confirm audit chain `{chain}` registration")) }, Err(why) => if matches!(st::host_get_sync(store, AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, chain.as_bytes()), Ok(Some(_))) { Ok(()) } else { Err(format!("failed to register audit chain `{chain}`: {why}")) } } }
}

// Restore the outer stage on completion, cancellation, or unwinding. No writer lock is sampled.
struct PlaneStage<'a>(&'a AtomicU64, u64);
impl<'a> PlaneStage<'a> {
    fn enter(stage: &'a AtomicU64, next: u64) -> Self {
        Self(stage, stage.swap(next, Ordering::AcqRel))
    }
}
impl Drop for PlaneStage<'_> {
    fn drop(&mut self) {
        self.0.store(self.1, Ordering::Release);
    }
}

impl JournalCore {
    async fn plane_store_io<T>(&self, future: impl std::future::Future<Output = T>) -> T {
        let _stage = (self.plane_stage.load(Ordering::Acquire) != 0)
            .then(|| PlaneStage::enter(&self.plane_stage, 2));
        future.await
    }
    impl_one! {
        fn alloc_op_id(&self) -> u64 { self.next_op_id.fetch_add(1, Ordering::Relaxed).saturating_add(1) }
        fn rows(&self) -> MutexGuard<'_, (Rows, u64, String)> { lock(&self.rows) }
        fn mark_dirty(&self) { self.dirty_gen.fetch_add(1, Ordering::AcqRel); }
        fn is_dirty(&self) -> bool { self.dirty_gen.load(Ordering::Acquire) != self.synced_gen.load(Ordering::Acquire) }
        fn resync_if_dirty(&self) -> Result<(), String> { if !self.is_dirty() { return Ok(()); } block_on(move || self.resync_if_dirty_async()) }
        fn set_chain_name(&self, name: &str) { let mut guard = super::write(&self.chain); guard.clear(); guard.push_str(name); }
        fn chain_name(&self) -> String { let g = super::read(&self.chain); if g.is_empty() { "admin".to_owned() } else { g.clone() } }
        fn has_store(&self) -> bool { self.has_store.load(Ordering::Acquire) }
        fn resync_prep(&self) -> Option<(u64, Arc<CoreStore>, String, String, u64, String)> { if !self.is_dirty() { return None; } let gen = self.dirty_gen.load(Ordering::Acquire); let Some(store) = lock(&self.store).clone() else { self.synced_gen.fetch_max(gen, Ordering::Release); return None; }; let chain = self.chain_name(); let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}"); let g = self.rows(); Some((gen, store, chain, schema, g.1, g.2.clone())) }
        fn record_unresolved(&self, msg: &str) { let mut g = lock(&self.unresolved_err); if g.is_none() { *g = Some(msg.to_owned()); } }
        fn commit_staged(&self, prev_seq: u64, prev_hash: &str, row: Row, hash: String, has_store: bool, reseal: Option<OwnedAdminRow>) { let mut guard = self.rows(); if guard.1 == prev_seq && guard.2 == prev_hash { push_row(&mut guard, row, hash); drop(guard); self.notify.notify_waiters(); } else if has_store { self.mark_dirty(); } else if let Some(spec) = reseal { let (r, h) = build_row(row.chain, guard.1 + 1, &guard.2, &spec.as_ref(), row.at_ms); push_row(&mut guard, r, h); drop(guard); self.notify.notify_waiters(); } }
        fn commit_staged_batch(&self, start_seq: u64, start_hash: &str, staged: Vec<StagedBatchRow>) { let mut guard = self.rows(); if guard.1 == start_seq && guard.2 == start_hash { for s in staged { push_row(&mut guard, s.row, s.hash); } drop(guard); self.notify.notify_waiters(); } else { drop(guard); self.mark_dirty(); } }
        fn clear_pending_batch(&self, staged: &[StagedBatchRow]) { let mut pw = lock(&self.pending_writes); for s in staged { pw.remove(&s.op_id); } }
        fn remember_receipt(&self, op_id: u64, receipt: Receipt) { lock(&self.reconciled_receipts).insert(op_id, receipt); }
    }

    impl_one! {
        fn apply_resync(&self, added: Rows, gen: u64) -> Result<(), String> { let mut guard = self.rows(); let mut added_any = false; for row in added { if row.seq <= guard.1 { continue; } let meta = Some((row.chain.as_str(), row.action.as_str(), row.resource.as_str())); let exp_prev = (!(guard.1 == 0 && row.seq > 1)).then_some(guard.2.as_str()); let (h, _, _, _, _) = verify_row_body(&row.text, row.seq, exp_prev, meta)?; push_row(&mut guard, row, h); added_any = true; } self.synced_gen.fetch_max(gen, Ordering::Release); drop(guard); if added_any { self.notify.notify_waiters(); } Ok(()) }
        fn attach_store(&self, store: Arc<CoreStore>) -> Result<(), String> { let chain = self.chain_name(); let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}"); let exp_chain = chain.clone(); let (scanned, scanned_last, scanned_head) = st::host_scan_fold_sync(&store, AUDIT_STORE_INSTANCE, &schema, (VecDeque::new(), 0u64, String::new()), move |state, kb, vb| fold_resync_row(&exp_chain, state, 0, kb, vb))?; let mut rows = self.rows(); let (held, last, head) = &mut *rows; for row in scanned { if held.len() >= ROWS_MAX { held.pop_front(); } held.push_back(row); } *last = (*last).max(scanned_last); if !scanned_head.is_empty() { *head = scanned_head; } drop(rows); register_chain_sync(&store, &chain)?; if let Ok((hist, _, _)) = discover_boot_roster(&store) { for name in hist { if name != chain { let sch = format!("{AUDIT_STORE_SCHEMA}.{name}"); if let Ok(Some(_)) = st::host_get_sync(&store, AUDIT_STORE_INSTANCE, &sch, &1u64.to_be_bytes()) { let _ = register_chain_sync(&store, &name); } } } }; { let mut slot = lock(&self.store); *slot = Some(store); self.has_store.store(true, Ordering::Release); } Ok(()) }
        fn begin_write(&self, row: &AdminRow<'_>) -> Result<WriteStart, String> { validate_audit_data(row.data)?; let (at_ms, store) = (now_ms(), lock(&self.store).clone()); match store { Some(store) => Ok(Ok((at_ms, store))), None => { let chain = self.chain_name(); let mut guard = self.rows(); let seq = guard.1 + 1; let (r, hash) = build_row(chain, seq, &guard.2, row, at_ms); let out_hash = hash.clone(); push_row(&mut guard, r, hash); drop(guard); self.notify.notify_waiters(); Ok(Err((seq, at_ms, out_hash))) } } }
        fn stage_audit_row(&self, spec: &AdminRow<'_>, at_ms: u64, has_store: bool) -> Result<PreparedAudit<'_>, String> { let chain = self.chain_name(); let (prev_seq, prev_hash) = { let guard = self.rows(); (guard.1, guard.2.clone()) }; let (row, hash) = build_row(chain, prev_seq + 1, &prev_hash, spec, at_ms); let schema = format!("{AUDIT_STORE_SCHEMA}.{}", row.chain); let (key, bytes) = (row.seq.to_be_bytes(), encode_stored_row(&row)?); Ok(PreparedAudit { journal: self, prev_seq, prev_hash, schema, key, bytes, has_store, row, hash, reseal: (!has_store).then(|| OwnedAdminRow::from_ref(spec)) }) }
    }

    async fn resync_if_dirty_async(&self) -> Result<(), String> {
        let Some((gen, store, chain, schema, last, head)) = self.resync_prep() else {
            return Ok(());
        };
        let init = (VecDeque::new(), last, head);
        let fold = |st: &mut _, kb: &[u8], vb: &[u8]| fold_resync_row(&chain, st, last, kb, vb);
        let after = (last > 0).then(|| last.to_be_bytes());
        let (added, _, _) = st::host_scan_fold_after(
            &store,
            AUDIT_STORE_INSTANCE,
            &schema,
            after.as_ref().map(|k| k.as_slice()),
            init,
            fold,
        )
        .await?;
        self.apply_resync(added, gen)
    }

    impl_one! {
    async fn reconcile_pending_for_shutdown(&self) -> Result<(), String> { let mut pending_ids: Vec<(u64, u64)> = lock(&self.pending_writes).iter().map(|(&id, p)| (p.row.seq, id)).collect(); pending_ids.sort_unstable(); if let Some(store) = (!pending_ids.is_empty()).then(|| lock(&self.store).clone()).flatten() { let i = AUDIT_STORE_INSTANCE; for (_, pid) in pending_ids { let Some(p) = lock(&self.pending_writes).get(&pid).cloned() else { continue }; match st::host_get(&store, i, &p.schema, &p.key).await { Ok(Some(existing)) if existing == p.bytes => { self.commit_staged(p.prev_seq, &p.prev_hash, p.row, p.hash, true, None); lock(&self.pending_writes).remove(&pid); }
                    Ok(Some(_)) => { self.mark_dirty(); return Err("audit journal shutdown found superseded pending write".to_owned()); } Ok(None) => match st::host_cas(&store, i, &p.schema, &p.key, None, &p.bytes).await { Ok(true) => { self.commit_staged(p.prev_seq, &p.prev_hash, p.row, p.hash, true, None); lock(&self.pending_writes).remove(&pid); } Ok(false) => { self.mark_dirty(); return Err("audit journal shutdown pending write conflicted".to_owned()); } Err(why) => { self.mark_dirty(); return Err(why); } }, Err(why) => return Err(why), } } } else if !pending_ids.is_empty() { lock(&self.pending_writes).clear(); }
        if !lock(&self.pending_writes).is_empty() { return Err("audit journal shutdown ended with unconfirmed pending writes".to_owned()); }
        if let Some(err) = lock(&self.unresolved_err).clone() { return Err(err); } Ok(()) } async fn append_serialized( &self, row: &AdminRow<'_>, logical_id: Option<u64>, ) -> Result<(u64, u64, String), String> { let (at_ms, store) = match self.begin_write(row)? { Ok(pair) => pair, Err(receipt) => return Ok(receipt), }; let stable_retry = logical_id.is_some(); let op_id = logical_id.unwrap_or_else(|| self.alloc_op_id()); if stable_retry { if let Some(receipt) = { lock(&self.reconciled_receipts).remove(&op_id) } { return Ok(receipt); } } let i = AUDIT_STORE_INSTANCE;
        let mut pending_ids: Vec<(u64, u64)> = lock(&self.pending_writes).iter().map(|(&id, p)| (p.row.seq, id)).collect(); pending_ids.sort_unstable(); let (mut matched_receipt, mut chain_broken) = (None, false); for (_, pid) in pending_ids { let Some(p) = lock(&self.pending_writes).get(&pid).cloned() else { continue }; if chain_broken { lock(&self.pending_writes).remove(&pid); self.mark_dirty(); if pid != op_id && !p.stable_retry { self.record_unresolved("audit journal dropped dependent pending write after predecessor conflict"); } continue; } match self.plane_store_io(st::host_get(&store, i, &p.schema, &p.key)).await { Ok(Some(existing)) if existing == p.bytes => { let receipt = (p.row.seq, p.at_ms, p.hash.clone()); self.commit_staged(p.prev_seq, &p.prev_hash, p.row, p.hash, true, None); lock(&self.pending_writes).remove(&pid); if pid == op_id { matched_receipt = Some(receipt); } else if p.stable_retry { lock(&self.reconciled_receipts).insert(pid, receipt); } }
                Ok(Some(_)) => { lock(&self.pending_writes).remove(&pid); self.mark_dirty(); chain_broken = true; if pid != op_id { self.record_unresolved("audit journal found superseded pending write"); } } Ok(None) if pid == op_id || p.stable_retry => { match self.plane_store_io(st::host_cas(&store, i, &p.schema, &p.key, None, &p.bytes)).await { Ok(true) => { let receipt = (p.row.seq, p.at_ms, p.hash.clone()); self.commit_staged(p.prev_seq, &p.prev_hash, p.row, p.hash, true, None); lock(&self.pending_writes).remove(&pid); if pid == op_id { matched_receipt = Some(receipt); } else { lock(&self.reconciled_receipts).insert(pid, receipt); } }
                        Ok(false) => { lock(&self.pending_writes).remove(&pid); self.mark_dirty(); chain_broken = true; if pid != op_id { self.record_unresolved("audit journal pending write conflicted"); } } Err(why) => { self.mark_dirty(); if !stable_retry { self.record_unresolved("audit journal pending reconcile CAS failed"); } return Err(why); } } } Ok(None) => { lock(&self.pending_writes).remove(&pid); chain_broken = true; self.record_unresolved("audit journal pending write was not persisted"); } Err(why) => { if !stable_retry { self.record_unresolved("audit journal pending reconcile read failed"); } return Err(why); } } }
        if let Some(receipt) = matched_receipt { return Ok(receipt); } let mut unsure = DirtyOnDrop(self, true); for _ in 0..8 { if let Err(why) = self.plane_store_io(self.resync_if_dirty_async()).await { if !stable_retry { self.record_unresolved("audit journal resync failed"); } return Err(why); } let s = self.stage_audit_row(row, at_ms, true)?; lock(&self.pending_writes).insert(op_id, PendingWrite { at_ms, prev_seq: s.prev_seq, prev_hash: s.prev_hash.clone(), schema: s.schema.clone(), key: s.key, bytes: s.bytes.clone(), row: s.row.clone(), hash: s.hash.clone(), stable_retry, }); match self.plane_store_io(st::host_cas(&store, i, &s.schema, &s.key, None, &s.bytes)).await {
                Ok(true) => { let receipt = (s.row.seq, at_ms, s.hash.clone()); s.commit(); lock(&self.pending_writes).remove(&op_id); unsure.1 = false; return Ok(receipt); } Ok(false) => { lock(&self.pending_writes).remove(&op_id); let seq = s.row.seq; match s.resync_if_present_async(&store).await { Ok(true) => { self.mark_dirty(); } Ok(false) => { if !stable_retry { self.record_unresolved("audit journal seq conflicted and missing"); } return Err(format!("audit journal seq {seq} conflicted but is missing")); } Err(why) => { if !stable_retry { self.record_unresolved("audit journal conflict resync failed"); } return Err(why); } } }
                Err(why) => match st::host_get(&store, i, &s.schema, &s.key).await { Ok(Some(existing)) if existing == s.bytes => { let receipt = (s.row.seq, at_ms, s.hash.clone()); s.commit(); lock(&self.pending_writes).remove(&op_id); unsure.1 = false; return Ok(receipt); } Ok(Some(existing)) => { lock(&self.pending_writes).remove(&op_id); if let Err(e) = s.apply_existing(Some(existing)) { if !stable_retry { self.record_unresolved("audit journal conflict apply failed"); } return Err(e); } }
                    Ok(None) => { lock(&self.pending_writes).remove(&op_id); unsure.1 = false; if !stable_retry { self.record_unresolved("audit journal write failed and was not persisted"); } return Err(why); } Err(_) => return Err(why), }, } }
        if !stable_retry { self.record_unresolved("audit journal write conflict after retries"); } Err("audit journal write conflict after retries".to_owned()) }
    async fn append_batch_serialized(&self, batch: &[(OwnedAdminRow, Option<u64>)]) -> BatchOutcome { let _stage = PlaneStage::enter(&self.plane_stage, 1); const CHUNK: usize = 64; let mut receipts = Vec::new(); if batch.is_empty() { return (0, None, receipts); } let Some(store) = lock(&self.store).clone() else { let mut done = 0usize; for (row, op_id) in batch { match self.append_serialized(&row.as_ref(), *op_id).await { Ok(rcpt) => { if let Some(id) = *op_id { receipts.push((id, rcpt)); } done += 1; } Err(why) => return (done, Some(why), receipts), } } return (done, None, receipts); }; let mut done = 0usize; while done < batch.len() { let rem = &batch[done..]; let can_batch = rem.len() > 1 && lock(&self.pending_writes).is_empty() && lock(&self.reconciled_receipts).is_empty(); if !can_batch { for (row, op_id) in rem { match self.append_serialized(&row.as_ref(), *op_id).await { Ok(rcpt) => { if let Some(id) = *op_id { receipts.push((id, rcpt)); } done += 1; } Err(why) => return (done, Some(why), receipts), } } return (done, None, receipts); } let chunk = &rem[..rem.len().min(CHUNK)]; if chunk.iter().any(|(r, _)| validate_audit_data(&r.data).is_err()) { for (row, op_id) in rem { match self.append_serialized(&row.as_ref(), *op_id).await { Ok(rcpt) => { if let Some(id) = *op_id { receipts.push((id, rcpt)); } done += 1; } Err(why) => return (done, Some(why), receipts), } } return (done, None, receipts); } else if let Err(why) = self.plane_store_io(self.resync_if_dirty_async()).await { return (done, Some(why), receipts); } let at_ms = now_ms(); let chain = self.chain_name(); let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}"); let (start_seq, start_hash) = { let g = self.rows(); (g.1, g.2.clone()) }; let mut staged = Vec::with_capacity(chunk.len()); let (mut prev_seq, mut prev_hash) = (start_seq, start_hash.clone()); for (owned, op_id) in chunk { let oid = op_id.unwrap_or_else(|| self.alloc_op_id()); let (row, hash) = build_row(chain.clone(), prev_seq + 1, &prev_hash, &owned.as_ref(), at_ms); let bytes = match encode_stored_row(&row) { Ok(b) => b, Err(why) => return (done, Some(why), receipts), }; let key = row.seq.to_be_bytes(); let next_hash = hash.clone(); staged.push(StagedBatchRow { op_id: oid, stable_retry: op_id.is_some(), prev_seq, prev_hash, key, bytes, row, hash }); prev_seq += 1; prev_hash = next_hash; } { let mut pw = lock(&self.pending_writes); for s in &staged { pw.insert(s.op_id, PendingWrite { at_ms, prev_seq: s.prev_seq, prev_hash: s.prev_hash.clone(), schema: schema.clone(), key: s.key, bytes: s.bytes.clone(), row: s.row.clone(), hash: s.hash.clone(), stable_retry: s.stable_retry }); } } let writes: Vec<st::HostCasWrite<'_>> = staged.iter().map(|s| (AUDIT_STORE_INSTANCE, schema.as_str(), s.key.as_slice(), None, s.bytes.as_slice())).collect(); match self.plane_store_io(st::host_cas_batch(&store, &writes)).await { Ok(true) => { for s in &staged { if s.stable_retry { receipts.push((s.op_id, (s.row.seq, at_ms, s.hash.clone()))); } } self.clear_pending_batch(&staged); self.commit_staged_batch(start_seq, &start_hash, staged); done += chunk.len(); } Ok(false) => { self.clear_pending_batch(&staged); self.mark_dirty(); for (row, op_id) in rem { match self.append_serialized(&row.as_ref(), *op_id).await { Ok(rcpt) => { if let Some(id) = *op_id { receipts.push((id, rcpt)); } done += 1; } Err(why) => return (done, Some(why), receipts), } } return (done, None, receipts); } Err(why) => { let (mut all_match, mut any_present, mut read_err) = (true, false, false); for s in &staged { match self.plane_store_io(st::host_get(&store, AUDIT_STORE_INSTANCE, &schema, &s.key)).await { Ok(Some(existing)) if existing == s.bytes => { any_present = true; } Ok(Some(_)) => { all_match = false; any_present = true; break; } Ok(None) => { all_match = false; } Err(_) => { all_match = false; read_err = true; break; } } } if all_match { for s in &staged { if s.stable_retry { receipts.push((s.op_id, (s.row.seq, at_ms, s.hash.clone()))); } } self.clear_pending_batch(&staged); self.commit_staged_batch(start_seq, &start_hash, staged); done += chunk.len(); } else if read_err { self.mark_dirty(); return (done, Some(why), receipts); } else if any_present { self.clear_pending_batch(&staged); self.mark_dirty(); for (row, op_id) in rem { match self.append_serialized(&row.as_ref(), *op_id).await { Ok(rcpt) => { if let Some(id) = *op_id { receipts.push((id, rcpt)); } done += 1; } Err(why) => return (done, Some(why), receipts), } } return (done, None, receipts); } else { self.clear_pending_batch(&staged); return (done, Some(why), receipts); } } } } (done, None, receipts) }
    fn prune_remote_caches(&self) { let mut map = lock(&self.remote_chains); if map.len() > 64 { let stale = std::time::Duration::from_secs(60); map.retain(|_, c| c.refreshed_at.elapsed() < stale); while map.len() > 128 { let oldest_key = map.iter().min_by_key(|(_, c)| c.refreshed_at).map(|(k, _)| k.clone()); let Some(k) = oldest_key else { break }; map.remove(&k); } let mut locks = lock(&self.remote_locks); locks.retain(|k, v| map.contains_key(k) || Arc::strong_count(v) > 1); } }
    async fn load_chain_snapshot_async(&self, chain: &str, after: u64) -> Result<RemoteSnapshot, String> { if chain == self.chain_name() { let guard = self.rows(); let start = guard.0.partition_point(|r| r.seq <= after); let mut slice = Vec::with_capacity(guard.0.len().saturating_sub(start) + usize::from(start > 0)); if start > 0 { if let Some(front) = guard.0.front() { slice.push(Arc::clone(front)); } } slice.extend(guard.0.iter().skip(start).cloned()); if slice.is_empty() { return Ok(RemoteSnapshot::default()); } return Ok(RemoteSnapshot { chunks: Arc::from([Arc::from(slice)]), head_offset: 0 }); }
        let Some(store) = lock(&self.store).clone() else { return Ok(RemoteSnapshot::default()); }; let ttl = std::time::Duration::from_millis(250); if let Some(c) = lock(&self.remote_chains).get(chain).filter(|c| c.refreshed_at.elapsed() < ttl) { return Ok(c.snapshot()); } let gate = Arc::clone(lock(&self.remote_locks).entry(chain.to_owned()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))); let _refresh = gate.lock().await; let prev_digest = { let map = lock(&self.remote_chains); if let Some(c) = map.get(chain) { if c.refreshed_at.elapsed() < ttl { return Ok(c.snapshot()); } Some(c.chain_digest.clone()) } else { None } };
        let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}"); let (scanned, _, _) = st::host_scan_fold_after(&store, AUDIT_STORE_INSTANCE, &schema, None, (VecDeque::new(), 0u64, String::new()), |s, kb, vb| fold_resync_row(chain, s, 0, kb, vb)).await?; let digest = RemoteCache::rows_digest(&scanned); if prev_digest.as_deref() == Some(digest.as_str()) { let mut map = lock(&self.remote_chains); if let Some(entry) = map.get_mut(chain) { entry.refreshed_at = std::time::Instant::now(); return Ok(entry.snapshot()); } } let entry = RemoteCache::from_rows(scanned, digest); let out = entry.snapshot();
        lock(&self.remote_chains).insert(chain.to_owned(), entry); self.prune_remote_caches(); Ok(out) } async fn live_nodes_async(&self) -> Result<usize, String> { let Some(store) = lock(&self.store).clone() else { return Ok(1); }; let now = store.now().await.map_err(|e| format!("store clock: {e:?}"))?.saturating_mul(1000); let init = (BTreeMap::new(), BTreeMap::new(), BTreeSet::new()); let (claims, leases, stops) = st::host_scan_fold(&store, BOOT_NODE_INSTANCE, BOOT_NODE_SCHEMA, init, |(claims, leases, stops), kb, vb| { if let Some(rest) = kb.strip_prefix(b"claim:") { if let Ok(s) = std::str::from_utf8(rest) { if !s.is_empty() {
                        if let Some(a) = super::restart::Assignment::parse(vb) { claims.insert(s.to_owned(), (a.id, a.epoch, a.writer)); } } } } else if let Some(rest) = kb.strip_prefix(b"stop:") { if let Ok(id) = <[u8; 8]>::try_from(rest).map(u64::from_be_bytes) { stops.insert(id); } } else if let Some(rest) = kb.strip_prefix(b"writer:") { if rest.len() == 24 { if let (Ok(ep), Ok(wr)) = (<[u8; 8]>::try_from(&rest[..8]).map(u64::from_be_bytes), <[u8; 16]>::try_from(&rest[8..24])) { if let Some(exp) = super::restart::lease_expiry(vb) { leases.insert((ep, wr), exp); } } } } Ok(()) }).await?;
        let live = claims.into_values().filter(|(id, ep, wr)| !stops.contains(id) && leases.get(&(*ep, *wr)).is_some_and(|&exp| exp > now)).count(); Ok(live.max(1)) } fn set_cursor_keys(&self, keys: Option<&[[u8; 32]]>) { let mut slot = lock(&self.cursor_keys.0); if let Some(ks) = keys.filter(|k| !k.is_empty()) { let mut next: Vec<[u8; 32]> = ks.to_vec(); for k in slot.iter() { if !next.contains(k) { next.push(*k); } } next.truncate(CURSOR_KEYS_MAX); *slot = next; self.cursor_key_configured.store(true, Ordering::Release); } else { slot.clear(); self.cursor_key_configured.store(false, Ordering::Release); } }
        fn cursor_keys(&self) -> Result<Vec<[u8; 32]>, (&'static str, String)> { let mut slot = lock(&self.cursor_keys.0); if slot.is_empty() { slot.push(random_cursor_key()?); } Ok(slot.clone()) } fn configured_cursor_keys(&self) -> Option<Vec<[u8; 32]>> { self.cursor_key_configured.load(Ordering::Acquire).then(|| lock(&self.cursor_keys.0).clone()).filter(|v| !v.is_empty()) } fn cursor_key_configured(&self) -> bool { self.cursor_key_configured.load(Ordering::Acquire) }
        fn load_chain_rows(&self, chain: &str) -> Result<Rows, String> { if chain == self.chain_name() { return Ok(self.rows().0.clone()); } let Some(store) = lock(&self.store).clone() else { return Ok(VecDeque::new()); }; let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}"); let exp_chain = chain.to_owned(); let (scanned, _, _) = st::host_scan_fold_sync(&store, AUDIT_STORE_INSTANCE, &schema, (VecDeque::new(), 0u64, String::new()), move |s, kb, vb| fold_resync_row(&exp_chain, s, 0, kb, vb))?; Ok(scanned) }
        fn fleet_roster(&self) -> Result<Roster, String> { block_on(move || self.fleet_roster_async()) }
        async fn fleet_roster_async(&self) -> Result<Roster, String> { let own = self.chain_name(); let (mut set, mut active, mut live) = (BTreeSet::from([own.clone()]), BTreeSet::from([own]), 1usize); let store = lock(&self.store).clone(); if let Some(store) = store { let found = st::host_scan_fold(&store, AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, Vec::new(), |acc, kb, _| { if let Ok(s) = std::str::from_utf8(kb) { if !s.is_empty() { acc.push(s.to_owned()); } } Ok(()) }).await?; set.extend(found); let (boot_all, boot_active, boot_live) = discover_boot_roster_async(&store).await?; set.extend(boot_all); active.extend(boot_active); live = boot_live.max(1); if !set.contains("admin") { set.insert("admin".to_owned()); } } Ok((set.into_iter().collect(), active, live)) }
    }
}

impl Journal {
    pub(super) fn plane_writer_activity(&self) -> (u64, u64) {
        let stage = self.core.plane_stage.load(Ordering::Acquire);
        (u64::from(stage != 0), u64::from(stage == 2))
    }
    impl_one! {
        fn alloc_op_id(&self) -> u64 { self.core.alloc_op_id() }
        fn rows(&self) -> MutexGuard<'_, (Rows, u64, String)> { self.core.rows() }
        fn resync_if_dirty(&self) -> Result<(), String> { self.core.resync_if_dirty() }
        pub(super) fn set_chain_name(&self, name: &str) { self.core.set_chain_name(name); }
        fn chain_name(&self) -> String { self.core.chain_name() }
        fn has_store(&self) -> bool { self.core.has_store() }
        pub(super) fn attach_store(&self, store: Arc<CoreStore>) -> Result<(), String> { self.core.attach_store(store) }
        fn load_chain_rows(&self, chain: &str) -> Result<Rows, String> { self.core.load_chain_rows(chain) }
        fn fleet_roster(&self) -> Result<Roster, String> { self.core.fleet_roster() }
        fn set_cursor_keys(&self, keys: Option<&[[u8; 32]]>) { self.core.set_cursor_keys(keys); }
        fn cursor_keys(&self) -> Result<Vec<[u8; 32]>, (&'static str, String)> { self.core.cursor_keys() }
        fn configured_cursor_keys(&self) -> Option<Vec<[u8; 32]>> { self.core.configured_cursor_keys() }
        fn cursor_key_configured(&self) -> bool { self.core.cursor_key_configured() }
        fn queue(&self) -> Result<Arc<JournalQueue>, String> { let mut slot = lock(&self.worker); if let Some(w) = slot.as_ref() { return Ok(Arc::clone(&w.queue)); } let queue = Arc::new(JournalQueue::default()); let done = Arc::new((Mutex::new(false), Condvar::new())); let timed_out = Arc::new(AtomicBool::new(false)); let (q_bg, d_bg, core) = (Arc::clone(&queue), Arc::clone(&done), Arc::clone(&self.core)); let handle = std::thread::Builder::new().name("busbar-audit-journal".into()).spawn(move || { struct Done(Arc<(Mutex<bool>, Condvar)>, Arc<JournalQueue>); impl Drop for Done { fn drop(&mut self) { self.1.close_and_drain(); *lock(&self.0.0) = true; self.0.1.notify_all(); } } let _done = Done(d_bg, Arc::clone(&q_bg)); let Ok(rt) = busbar_host::rt::current_thread() else { while let Some(cmd) = q_bg.pop() { match cmd { JournalCmd::Append(req) => { let _ = req.reply.send(Err("store runtime failed".to_owned())); } JournalCmd::AppendBatch(_, rtx) => { let _ = rtx.send((0, Some("store runtime failed".to_owned()))); } JournalCmd::Drain(rtx) => { let _ = rtx.send(Err("store runtime failed".to_owned())); } } } return; }; while let Some(cmd) = q_bg.pop() { match cmd { JournalCmd::Append(req) => { let res = rt.block_on(core.append_serialized(&req.row.as_ref(), req.logical_id)); let saved = req.logical_id.zip(res.as_ref().ok().cloned()); if !req.reply.send(res) { if let Some((op_id, receipt)) = saved { core.remember_receipt(op_id, receipt); } } } JournalCmd::AppendBatch(batch, rtx) => { let (done, err, receipts) = rt.block_on(core.append_batch_serialized(&batch)); if rtx.send((done, err)).is_err() { for (op_id, receipt) in receipts { core.remember_receipt(op_id, receipt); } } } JournalCmd::Drain(rtx) => { let _ = rtx.send(rt.block_on(core.reconcile_pending_for_shutdown())); } } } }).map_err(|e| format!("audit journal worker failed: {e}"))?; let cloned = Arc::clone(&queue); *slot = Some(JournalWorker { queue, done, timed_out, handle: Some(handle) }); Ok(cloned) }
        pub(super) fn drain_pending(&self, deadline: std::time::Instant) -> Result<(), String> { let mut w = lock(&self.worker).as_ref().map(|w| (Arc::clone(&w.queue), Arc::clone(&w.done), Arc::clone(&w.timed_out))); if w.is_none() && (!lock(&self.core.pending_writes).is_empty() || lock(&self.core.unresolved_err).is_some()) { if std::time::Instant::now() >= deadline { return Err("audit journal shutdown reconciliation timed out".to_owned()); } let _ = self.queue()?; w = lock(&self.worker).as_ref().map(|w| (Arc::clone(&w.queue), Arc::clone(&w.done), Arc::clone(&w.timed_out))); } let Some((queue, done, timed_out)) = w else { return Ok(()); }; let (rtx, rrx) = std::sync::mpsc::sync_channel(1); if let Err(why) = queue.push_deadline(JournalCmd::Drain(rtx), deadline) { timed_out.store(true, Ordering::Release); queue.close(); return Err(why); } let left = deadline.saturating_duration_since(std::time::Instant::now()); let res = match rrx.recv_timeout(left) { Ok(r) => r, Err(_) => { timed_out.store(true, Ordering::Release); queue.close(); return Err("audit journal shutdown reconciliation timed out".to_owned()); } }; queue.close(); let mut g = lock(&done.0); while !*g { let left = deadline.saturating_duration_since(std::time::Instant::now()); if left.is_zero() { timed_out.store(true, Ordering::Release); return Err("audit journal worker did not stop within shutdown deadline".to_owned()); } g = done.1.wait_timeout(g, left).unwrap_or_else(std::sync::PoisonError::into_inner).0; } drop(g); if let Some(mut old) = lock(&self.worker).take() { if let Some(h) = old.handle.take() { let _ = h.join(); } } res }
    }
}

impl_one! {
    fn encode_stored_row(row: &Row) -> Result<Vec<u8>, String> { let mut s = String::with_capacity(row.text.len() + row.chain.len() + row.action.len() + row.resource.len() + 64); s.push_str(r#"{"action":"#); busbar_host::errors::quote_into(&mut s, &row.action); s.push_str(r#","chain":"#); busbar_host::errors::quote_into(&mut s, &row.chain); s.push_str(r#","resource":"#); busbar_host::errors::quote_into(&mut s, &row.resource); s.push_str(r#","text":"#); busbar_host::errors::quote_into(&mut s, &row.text); s.push('}'); Ok(s.into_bytes()) }
    fn push_len(b: &mut Vec<u8>, bytes: &[u8]) { b.extend_from_slice(&(bytes.len() as u64).to_be_bytes()); b.extend_from_slice(bytes); }
    fn push_opt(b: &mut Vec<u8>, opt: Option<&[u8]>) { match opt { Some(bytes) => { b.push(1); push_len(b, bytes); } None => b.push(0), } }
}

fn canonical_val(v: &json::Value, out: &mut String) -> Result<(), String> {
    if let Some(obj) = v.as_object() {
        let mut pairs: Vec<_> = obj.iter().collect();
        pairs.sort_by_key(|(k, _)| *k);
        out.push('{');
        for (i, (k, val)) in pairs.into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json::to_string(k).map_err(|e| format!("audit key: {e}"))?);
            out.push(':');
            canonical_val(val, out)?;
        }
        out.push('}');
    } else if let Some(arr) = v.as_array() {
        out.push('[');
        for (i, val) in arr.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            canonical_val(val, out)?;
        }
        out.push(']');
    } else {
        out.push_str(&json::to_string(v).map_err(|e| format!("audit data: {e}"))?);
    }
    Ok(())
}

impl_one! { fn canonical_json(raw: &str) -> Result<String, String> { let val = json::parse_value(raw.as_bytes()).map_err(|e| format!("audit data: {e}"))?; let mut out = String::new(); canonical_val(&val, &mut out)?; Ok(out) } }

struct SealFields<'a> {
    prev: &'a str,
    seq: u64,
    ts: u64,
    at_ms: u64,
    core: [&'a str; 4],
    opts: [Option<&'a str>; 5],
    sections: &'a [&'a str],
    severity: &'a str,
    message: &'a str,
    data_canon: &'a str,
    s4_opts: [Option<&'a str>; 6],
    unconditional: bool,
}

impl_one! {
    fn seal_hash(scheme: u64, s: &SealFields<'_>) -> Result<String, String> { match scheme { 1 if s.core[..3].iter().any(|x| x.contains('|')) => Err("scheme 1 pipe in field".into()), 1 => Ok(sha256_hex(format!("{}|{}|{}|{}|{}|{}|{}", s.prev, s.seq, s.ts, s.core[0], s.core[1], s.core[2], s.core[3]).as_bytes())), 2..=4 => { let mut b = format!("{}|{}", s.prev, s.seq).into_bytes(); b.push(match scheme { 2 => 0, 3 => 3, _ => 4 }); push_len(&mut b, &s.ts.to_be_bytes()); for f in s.core { push_len(&mut b, f.as_bytes()); } if scheme >= 3 { for opt in s.opts { push_opt(&mut b, opt.map(str::as_bytes)); } b.extend_from_slice(&(s.sections.len() as u64).to_be_bytes()); for sec in s.sections { push_len(&mut b, sec.as_bytes()); } push_len(&mut b, s.severity.as_bytes()); push_len(&mut b, s.message.as_bytes()); push_len(&mut b, s.data_canon.as_bytes()); } let is_s4 = scheme == 4; if is_s4 { b.extend_from_slice(&s.at_ms.to_be_bytes()); for opt in &s.s4_opts[..4] { push_opt(&mut b, opt.map(str::as_bytes)); } b.push(u8::from(s.unconditional)); for opt in &s.s4_opts[4..] { push_opt(&mut b, opt.map(str::as_bytes)); } } Ok(sha256_hex(&b)) } _ => Err(format!("unsupported scheme {scheme}")) } }
    fn build_row(chain: String, seq: u64, prev: &str, row: &AdminRow<'_>, at_ms: u64) -> (Row, String) { let opt = |v: Option<&str>| v.map_or_else(|| "null".to_owned(), quote); let data = if row.data.is_empty() { std::borrow::Cow::Borrowed("{}") } else { std::borrow::Cow::Owned(canonical_json(row.data).unwrap_or_else(|_| "{}".to_owned())) }; let (ts, severity) = (at_ms / 1000, row.severity.unwrap_or("info")); let cg_str = row.config_generation.map(|g| g.to_string()); let uncond_s = row.unconditional.map_or("null", |b| if b { "true" } else { "false" }); let seal = SealFields { prev, seq, ts, at_ms, core: [row.action, row.resource, row.outcome, row.actor], opts: [cg_str.as_deref(), row.request_id, row.idempotency_key, row.kind, row.instance], sections: &[], severity, message: row.message, data_canon: &data, s4_opts: [row.client_request_id, row.trace_id, row.operation_id, None, None, None], unconditional: row.unconditional.unwrap_or(false) }; let hash = seal_hash(4, &seal).unwrap_or_default(); let mut text = String::with_capacity(512); let _ = write!(text, r#"{{"chain":{},"seq":{seq},"ts":{ts},"at_ms":{at_ms},"action":{},"resource":{},"outcome":{},"principal":{},"prev_hash":"{prev}","scheme":4,"config_generation":{},"sections_changed":[],"request_id":{},"client_request_id":{},"idempotency_key":{},"operation_id":{},"trace_id":{},"kind":{},"instance":{},"severity":{},"message":{},"unconditional":{uncond_s},"data":{data},"hash":"{hash}""#, quote(&chain), quote(row.action), quote(row.resource), quote(row.outcome), quote(row.actor), opt(cg_str.as_deref()), opt(row.request_id), opt(row.client_request_id), opt(row.idempotency_key), opt(row.operation_id), opt(row.trace_id), opt(row.kind), opt(row.instance), quote(severity), quote(row.message)); let row = Row { seq, at_ms, hash: hash.clone(), chain, action: row.action.into(), resource: row.resource.into(), severity: severity.into(), kind: row.kind.unwrap_or("").into(), instance: row.instance.unwrap_or("").into(), text }; (row, hash) }
}

fn json_str<'a>(d: &'a json::Value, k: &str) -> Option<&'a str> {
    d.get(k).and_then(json::Value::as_str)
}

impl_one! {
    // Rejects duplicate keys anywhere in an already-parsed RFC 8259 JSON document.
    fn check_no_dup_keys(src: &[u8]) -> Result<(), String> { let mut stack: Vec<Option<std::collections::HashSet<String>>> = Vec::new(); let (mut i, mut expect_key) = (0, false); while let Some(&b) = src.get(i) { i += 1; match b { b'{' => { stack.push(Some(std::collections::HashSet::new())); expect_key = true; } b'[' => { stack.push(None); expect_key = false; } b'}' | b']' => { stack.pop(); expect_key = false; } b',' => expect_key = matches!(stack.last(), Some(Some(_))), b':' => expect_key = false, b'"' => { let start = i - 1; while let Some(&c) = src.get(i) { i += 1; if c == b'\\' { i += 1; } else if c == b'"' { break; } } if expect_key { let key = json::parse_value(&src[start..i.min(src.len())]).ok().and_then(|v| v.as_str().map(str::to_owned)).ok_or("invalid JSON key")?; if stack.last_mut().and_then(Option::as_mut).is_some_and(|s| !s.insert(key)) { return Err("duplicate JSON key".into()); } expect_key = false; } } _ => {} } } Ok(()) }
    fn verify_row_body(body: &str, expected_seq: u64, expected_prev: Option<&str>, expected_meta: Option<(&str, &str, &str)>) -> Result<(String, u64, String, String, String), String> { const KNOWN_FIELDS: &str = "chain seq ts at_ms action resource outcome principal prev_hash scheme config_generation sections_changed request_id client_request_id idempotency_key operation_id trace_id on_behalf_of before_digest after_digest kind instance severity message unconditional data hash"; let full = format!("{body}}}"); let d = json::parse_value(full.as_bytes()).map_err(|e| format!("body: {e}"))?; check_no_dup_keys(full.as_bytes())?; if d.as_object().is_none_or(|o| !o.iter().all(|(k, _)| KNOWN_FIELDS.split(' ').any(|w| w == k))) { return Err("unknown audit field".into()); } let u64_of = |k| d.get(k).and_then(json::Value::as_u64).ok_or_else(|| format!("missing {k}")); let req_s = |k| json_str(&d, k).ok_or_else(|| format!("missing {k}")); let opt_s = |k| match d.get(k) { None => Ok(None), Some(v) if v.is_null() => Ok(None), Some(v) => v.as_str().map(Some).ok_or_else(|| format!("invalid {k}")) }; let scheme = d.get("scheme").map_or(Ok(1), |v| v.as_u64().ok_or("invalid scheme"))?; let (seq, ts) = (u64_of("seq")?, u64_of("ts")?); let (ch, prev, act, res, out, actor, hash) = (req_s("chain")?, req_s("prev_hash")?, req_s("action")?, req_s("resource")?, req_s("outcome")?, req_s("principal")?, req_s("hash")?); let anchor_bad = expected_prev.is_none() && (seq <= 1 || prev.len() != 64 || !prev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))); if seq != expected_seq || expected_prev.is_some_and(|p| prev != p) || anchor_bad || expected_meta.is_some_and(|m| (ch, act, res) != m) || hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) { return Err("integrity check failed".into()); } let sections: Vec<&str> = match d.get("sections_changed") { None => Vec::new(), Some(v) if v.is_null() && scheme < 3 => Vec::new(), Some(v) => v.as_array().ok_or("invalid sections_changed")?.iter().map(|e| e.as_str().ok_or("invalid sections_changed")).collect::<Result<Vec<_>, _>>()? }; let mut data_canon = String::new(); match d.get("data") { Some(v) => canonical_val(v, &mut data_canon)?, None if scheme < 3 => data_canon.push_str("{}"), None => return Err("missing data".into()) } let at_ms = match d.get("at_ms") { None if scheme < 4 => ts.saturating_mul(1000), Some(v) if v.is_null() && scheme < 4 => ts.saturating_mul(1000), Some(v) => v.as_u64().ok_or("invalid at_ms")?, None => return Err("missing at_ms".into()) }; let str_or = |k, def| match d.get(k) { None if scheme < 3 => Ok(def), Some(v) => v.as_str().ok_or_else(|| format!("invalid {k}")), None => Err(format!("missing {k}")) }; let unconditional = match d.get("unconditional") { None => false, Some(v) if v.is_null() => false, Some(v) => v.as_bool().ok_or("invalid unconditional")? }; let (kind, instance, severity) = (opt_s("kind")?, opt_s("instance")?, str_or("severity", "info")?); let seal = SealFields { prev, seq, ts, at_ms, core: [act, res, out, actor], opts: [opt_s("config_generation")?, opt_s("request_id")?, opt_s("idempotency_key")?, kind, instance], sections: &sections, severity, message: str_or("message", "")?, data_canon: &data_canon, s4_opts: [opt_s("client_request_id")?, opt_s("trace_id")?, opt_s("operation_id")?, opt_s("on_behalf_of")?, opt_s("before_digest")?, opt_s("after_digest")?], unconditional }; let legacy_ok = scheme == 1 && body.strip_suffix(&format!(r#","hash":"{hash}""#)).is_some_and(|prefix| sha256_hex(prefix.as_bytes()) == hash); if !legacy_ok && seal_hash(scheme, &seal)? != hash { return Err("hash mismatch".into()); } Ok((hash.to_owned(), at_ms, severity.to_owned(), kind.unwrap_or("").to_owned(), instance.unwrap_or("").to_owned())) }
    fn parse_stored_row_opt(expected_chain: &str, key_bytes: &[u8], val_bytes: &[u8], expected_prev: Option<&str>) -> Result<(Row, String), String> { let seq = u64::from_be_bytes(<[u8; 8]>::try_from(key_bytes).map_err(|_| format!("corrupt audit journal key length {}", key_bytes.len()))?); let err = |why: &str| format!("corrupt audit journal row {seq}: {why}"); let doc = json::parse_value(val_bytes).map_err(|e| err(&format!("JSON: {e}")))?; check_no_dup_keys(val_bytes).map_err(|why| err(&why))?; let (Some(ch), Some(act), Some(res), Some(body)) = (json_str(&doc, "chain"), json_str(&doc, "action"), json_str(&doc, "resource"), json_str(&doc, "text")) else { return Err(err("missing fields")); }; if ch != expected_chain { return Err(err("chain mismatch")); } let (hash, at_ms, severity, kind, instance) = verify_row_body(body, seq, expected_prev, Some((ch, act, res))).map_err(|why| err(&why))?; Ok((Row { seq, at_ms, hash: hash.clone(), chain: ch.into(), action: act.into(), resource: res.into(), severity, kind, instance, text: body.into() }, hash)) }
    fn parse_stored_row(expected_chain: &str, key_bytes: &[u8], val_bytes: &[u8], expected_prev: &str) -> Result<(Row, String), String> { parse_stored_row_opt(expected_chain, key_bytes, val_bytes, Some(expected_prev)) }
    fn push_row(state: &mut (Rows, u64, String), row: impl Into<Arc<Row>>, hash: String) { let row: Arc<Row> = row.into(); if state.0.len() >= ROWS_MAX { state.0.pop_front(); } state.1 = row.seq; state.2 = hash; state.0.push_back(row); }
}

/// One staged audit row for atomic multi-record commit with a key mutation; holds no std mutex across store I/O.
pub(crate) struct PreparedAudit<'a> {
    journal: &'a JournalCore,
    prev_seq: u64,
    prev_hash: String,
    pub(crate) schema: String,
    pub(crate) key: [u8; 8],
    pub(crate) bytes: Vec<u8>,
    pub(crate) has_store: bool,
    row: Row,
    hash: String,
    reseal: Option<OwnedAdminRow>,
}

impl PreparedAudit<'_> {
    impl_one! {
        pub(crate) fn commit(self) { self.journal.commit_staged(self.prev_seq, &self.prev_hash, self.row, self.hash, self.has_store, self.reseal); }
        pub(crate) fn mark_dirty(self) { self.journal.mark_dirty(); }
        pub(crate) fn resync_if_present(self, store: &Arc<CoreStore>) -> Result<bool, String> { block_on(move || self.resync_if_present_async(store)) }
        fn apply_existing(self, existing: Option<Vec<u8>>) -> Result<bool, String> { let Some(existing) = existing else { return Ok(false); }; let mut guard = self.journal.rows(); if guard.1 >= self.row.seq { return Ok(true); } else if guard.1 != self.prev_seq || guard.2 != self.prev_hash { self.journal.mark_dirty(); return Ok(true); } let (prior, prior_hash) = parse_stored_row(&self.row.chain, &self.key, &existing, &guard.2)?; push_row(&mut guard, prior, prior_hash); Ok(true) }
    }

    async fn resync_if_present_async(self, store: &CoreStore) -> Result<bool, String> {
        let existing = st::host_get(store, AUDIT_STORE_INSTANCE, &self.schema, &self.key).await?;
        self.apply_existing(existing)
    }
}

// Runs a Store round trip from sync code on a scoped thread with its own runtime.
fn block_on<T: Send, F: std::future::Future<Output = Result<T, String>>>(
    task: impl FnOnce() -> F + Send,
) -> Result<T, String> {
    let run =
        || busbar_host::rt::current_thread().map_err(|e| format!("store runtime failed: {e}"));
    std::thread::scope(|s| s.spawn(|| run()?.block_on(task())).join())
        .map_err(|_| "store worker panicked".to_owned())?
}

/// Marks the journal dirty when dropped armed (an append failed after its CAS may have landed).
struct DirtyOnDrop<'a>(&'a JournalCore, bool);

impl Drop for DirtyOnDrop<'_> {
    impl_one! { fn drop(&mut self) { if self.1 { self.0.mark_dirty(); } } }
}

impl_one! {
    fn validate_audit_data(data: &str) -> Result<(), String> { if data.is_empty() { return Ok(()); } let raw = data.as_bytes(); if json::exceeds_max_depth(raw, 127) { return Err("audit data nesting exceeds limit".into()); } let v = json::parse_value(raw).map_err(|e| format!("audit data JSON: {e}"))?; check_no_dup_keys(raw)?; if v.as_object().is_none() { return Err("audit data must be a JSON object".into()); } Ok(()) }
}

/// One typed admin audit row ([`Ledger::admin_typed`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct AdminRow<'a> {
    pub action: &'a str,
    pub resource: &'a str,
    pub outcome: &'a str,
    pub actor: &'a str,
    pub config_generation: Option<u64>,
    pub request_id: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub instance: Option<&'a str>,
    pub data: &'a str,
    pub severity: Option<&'a str>,
    pub message: &'a str,
    pub client_request_id: Option<&'a str>,
    pub trace_id: Option<&'a str>,
    pub operation_id: Option<&'a str>,
    pub unconditional: Option<bool>,
}

/// The admin request a task serves, stated on every audit row the task writes for it.
#[derive(Debug, Default)]
pub struct RequestIds {
    request_id: String,
    idempotency_key: Option<String>,
    /// Whether a row was written for the request.
    audited: AtomicBool,
}

impl RequestIds {
    #[must_use]
    pub fn new(request_id: &str, idempotency_key: Option<&str>) -> Self {
        Self {
            request_id: request_id.to_owned(),
            idempotency_key: idempotency_key.map(str::to_owned),
            audited: AtomicBool::new(false),
        }
    }
}

tokio::task_local! {
    static REQUEST: Arc<RequestIds>;
}

/// Runs `serve` as the admin request `ids`: the audit rows it writes carry them.
pub async fn for_request<F: std::future::Future>(ids: RequestIds, serve: F) -> F::Output {
    REQUEST.scope(Arc::new(ids), serve).await
}

/// Whether an audit row was written for the admin request the running task serves.
#[must_use]
pub fn request_audited() -> bool {
    REQUEST
        .try_with(|ids| ids.audited.load(Ordering::Acquire))
        .unwrap_or(false)
}

/// The running request's ids, for a row about to be written.
fn request_ids() -> Option<Arc<RequestIds>> {
    let ids = REQUEST.try_with(Arc::clone).ok()?;
    ids.audited.store(true, Ordering::Release);
    Some(ids)
}

impl_one! {
    /// `row` with the running request's ids where it states none of its own.
    fn with_ids<'a>(row: &AdminRow<'a>, ids: Option<&'a RequestIds>) -> AdminRow<'a> { AdminRow { request_id: row.request_id.or_else(|| ids.map(|i| i.request_id.as_str())), idempotency_key: row.idempotency_key.or_else(|| ids.and_then(|i| i.idempotency_key.as_deref())),..*row } }
}

#[derive(Clone, Debug, Default)]
struct ChainProg {
    pre: Vec<(u64, u64)>,
    low: u64,
    contig: u64,
    head_hash: String,
    late_until: u64,
    extras: BTreeMap<u64, String>,
}

impl ChainProg {
    impl_one! {
        fn from_front(per_chain: &BTreeMap<String, Rows>, ch: &str, late_until: u64) -> Self { let fseq = per_chain.get(ch).and_then(|r| r.front()).map_or(1, |f| f.seq); Self { pre: Vec::new(), low: fseq, contig: fseq.saturating_sub(1), head_hash: String::new(), late_until, extras: BTreeMap::new() } }
        fn seen(&self, seq: u64) -> bool { self.pre.iter().any(|&(lo, hi)| seq >= lo && seq <= hi) || (seq >= self.low && seq <= self.contig) || self.extras.contains_key(&seq) }
        fn mark(&mut self, seq: u64, hash: &str) { if self.seen(seq) { return; } else if seq == self.contig.saturating_add(1) { self.contig = seq; while self.extras.remove(&self.contig.saturating_add(1)).is_some() { self.contig = self.contig.saturating_add(1); } } else if seq < self.low { self.pre.push((seq, seq)); self.pre.sort_unstable(); let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.pre.len()); for (lo, hi) in self.pre.drain(..) { match merged.last_mut() { Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi), _ => merged.push((lo, hi)) } } while let Some(&(lo, hi)) = merged.last() { if hi.saturating_add(1) >= self.low { self.low = lo; merged.pop(); } else { break; } } self.pre = merged; } else { self.extras.insert(seq, hash.get(..16).unwrap_or(hash).to_owned()); } let done_late = self.late_until > 0 && self.contig >= self.late_until && self.low <= 1 && self.pre.is_empty(); if done_late { self.late_until = 0; } }
        fn resync_to_front(&mut self, front_seq: u64, back_seq: u64, clear_extras: bool) { self.pre.clear(); self.low = front_seq; self.contig = front_seq.saturating_sub(1); self.head_hash.clear(); if clear_extras { self.extras.clear(); } else { self.extras.retain(|&s, _| s > self.contig); } while self.extras.remove(&self.contig.saturating_add(1)).is_some() { self.contig = self.contig.saturating_add(1); } if back_seq > self.contig { self.late_until = self.late_until.max(back_seq); } }
    }
}

impl_one! {
    fn hex_str(s: &str) -> String { busbar_plugin_sdk::codec::hex_lower(s.as_bytes()) }
    fn unhex_str(h: &str) -> Option<String> { if !h.is_ascii() || !h.len().is_multiple_of(2) { return None; } let mut out = Vec::with_capacity(h.len() / 2); for pair in h.as_bytes().as_chunks::<2>().0 { let s = std::str::from_utf8(pair).ok()?; out.push(u8::from_str_radix(s, 16).ok()?); } String::from_utf8(out).ok() }
    fn encode_wm(wm: &BTreeMap<String, ChainProg>) -> String { wm.iter().map(|(c, p)| { let mut s = if !p.pre.is_empty() { let ps: Vec<String> = p.pre.iter().map(|(lo, hi)| format!("{lo}_{hi}")).collect(); format!("{}:{}+{}-{}", hex_str(c), ps.join(";"), p.low, p.contig) } else if p.low > 1 { format!("{}:{}-{}", hex_str(c), p.low, p.contig) } else { format!("{}:{}", hex_str(c), p.contig) }; if !p.head_hash.is_empty() { let _ = write!(s, "@{}", p.head_hash); }
        if p.late_until > 0 { let _ = write!(s, "!{}", p.late_until); } for (e, h) in &p.extras { let _ = write!(s, "~{e}@{h}"); } s }).collect::<Vec<_>>().join(",") }
    fn parse_filter(name: &str, value: &str, filter: &mut AuditFilter) -> Result<bool, &'static str> { let bytes = busbar_plugin_sdk::codec::percent_decode_lossy(value.as_bytes(), true); let val = String::from_utf8_lossy(&bytes).into_owned(); let set = |slot: &mut Option<String>, v: String| { if slot.is_some() { return Err("duplicate query parameter"); } *slot = Some(v); Ok(true) }; match name { "action" => { if filter.actions.is_some() { return Err("duplicate `action` parameter"); } let list: Vec<String> = val.split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect(); if list.is_empty() { return Err("`action` must not be empty"); } filter.actions = Some(list); Ok(true) } "resource" => set(&mut filter.resource, val), "chain" => set(&mut filter.chain, val), "severity" => { if !matches!(val.as_str(), "info" | "warning" | "error") { return Err("invalid `severity`: expected info, warning, or error"); } set(&mut filter.severity, val) } "kind" => set(&mut filter.kind, val), "instance" => set(&mut filter.instance, val), _ => Ok(false) } }
    fn page_cursor_fp(f: &AuditFilter, descending: bool) -> String { let mut b = Vec::with_capacity(128); push_len(&mut b, b"audit"); b.push(u8::from(descending)); push_opt(&mut b, f.chain.as_deref().map(str::as_bytes)); let mut acts = f.actions.clone().unwrap_or_default(); acts.sort(); acts.dedup(); b.extend_from_slice(&(acts.len() as u64).to_be_bytes()); for a in &acts { push_len(&mut b, a.as_bytes()); } for o in [&f.resource, &f.severity, &f.kind, &f.instance] { push_opt(&mut b, o.as_deref().map(str::as_bytes)); } sha256_hex(&b)[..16].to_owned() }
}

type RetiredSig = (usize, usize, String, [u64; 4], Vec<u32>);
type RetiredReplay = (bool, Option<(String, u64)>, RetiredSig);

enum AuditPagePos {
    Single(u64, Option<(usize, String, u64)>),
    Fleet {
        ts: u64,
        chain: String,
        seq: u64,
        retired: String,
        ret_replay: Option<RetiredReplay>,
        wm: BTreeMap<String, ChainProg>,
    },
}

type RetiredField = (Option<RetiredSig>, Option<RetiredReplay>);
const RETIRED_FPS_MAX: usize = 512;

impl_one! {
    fn row_fp32(chain: &str, seq: u64, hash: &str) -> u32 { let mut k = Vec::with_capacity(chain.len() + hash.len() + 12); push_len(&mut k, chain.as_bytes()); k.extend_from_slice(&seq.to_be_bytes()); push_len(&mut k, hash.as_bytes()); let h = busbar_crypto::sha256(&k); u32::from_be_bytes([h[0], h[1], h[2], h[3]]) }
    fn bloom_set(bloom: &mut [u64; 4], chain: &str, front_seq: u64) { let mut k = Vec::with_capacity(chain.len() + 8); push_len(&mut k, chain.as_bytes()); k.extend_from_slice(&front_seq.to_be_bytes()); let h = busbar_crypto::sha256(&k); for &byte in h.iter().take(4) { let bit = usize::from(byte); bloom[bit >> 6] |= 1u64 << (bit & 63); } }
    fn fmt_bloom(b: &[u64; 4]) -> String { format!("{:016x}{:016x}{:016x}{:016x}", b[0], b[1], b[2], b[3]) }
    fn parse_bloom(s: &str) -> Option<[u64; 4]> { if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return None; } Some([u64::from_str_radix(&s[0..16], 16).ok()?, u64::from_str_radix(&s[16..32], 16).ok()?, u64::from_str_radix(&s[32..48], 16).ok()?, u64::from_str_radix(&s[48..64], 16).ok()?]) }
    fn fmt_fps(fps: &[u32]) -> String { let mut s = String::with_capacity(fps.len() * 8); for &f in fps { let _ = write!(s, "{f:08x}"); } s }
    fn parse_fps(s: &str) -> Option<Vec<u32>> { if !s.len().is_multiple_of(8) || s.len() / 8 > RETIRED_FPS_MAX || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return None; } let mut out = Vec::with_capacity(s.len() / 8); for chunk in s.as_bytes().as_chunks::<8>().0 { out.push(u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?); } Some(out) }
    fn retired_tuple_upto(per_chain: &BTreeMap<String, Rows>, active: &BTreeSet<String>, wm: &BTreeMap<String, ChainProg>, upto: (u64, &str, u64)) -> RetiredSig { let mut b = Vec::new(); let (mut chains, mut rows_n, mut bloom, mut row_fps) = (0usize, 0usize, [0u64; 4], Vec::new()); for (c, rows) in per_chain.iter().filter(|(c, _)| !active.contains(*c) && !wm.contains_key(*c)) { let mut hit = 0usize; let (mut fseq, mut bseq, mut bhash) = (0u64, 0u64, ""); for r in rows { if (r.at_ms, c.as_str(), r.seq) <= upto { if hit == 0 { fseq = r.seq; } bseq = r.seq; bhash = &r.hash; hit += 1; bloom_set(&mut bloom, c, r.seq); if row_fps.len() <= RETIRED_FPS_MAX { row_fps.push(row_fp32(c, r.seq, &r.hash)); } } } if hit == 0 { continue; } chains += 1; rows_n += hit; push_len(&mut b, c.as_bytes()); b.extend_from_slice(&fseq.to_be_bytes()); b.extend_from_slice(&bseq.to_be_bytes()); b.extend_from_slice(&(hit as u64).to_be_bytes()); push_len(&mut b, bhash.as_bytes()); } let mut fps = if row_fps.len() <= RETIRED_FPS_MAX { row_fps } else { Vec::new() }; fps.sort_unstable(); fps.dedup(); (chains, rows_n, if chains == 0 { String::new() } else { sha256_hex(&b)[..16].to_owned() }, bloom, fps) }
    fn retired_loss(per_chain: &BTreeMap<String, Rows>, _active: &BTreeSet<String>, wm: &BTreeMap<String, ChainProg>, upto: (u64, &str, u64), prev: &RetiredSig, _cur: &RetiredSig) -> bool { if prev.1 == 0 { return false; } let all = retired_tuple_upto(per_chain, &BTreeSet::new(), wm, upto); if all.0 < prev.0 || all.1 < prev.1 || (0..4).any(|i| (prev.3[i] & !all.3[i]) != 0) || (all.0 == prev.0 && all.1 == prev.1 && all.2 != prev.2) { return true; } else if prev.4.is_empty() { return all.2 != prev.2; } let mut cur_fps = BTreeSet::new(); for (c, rows) in per_chain.iter().filter(|(c, _)| !wm.contains_key(*c)) { for r in rows { if (r.at_ms, c.as_str(), r.seq) <= upto { cur_fps.insert(row_fp32(c, r.seq, &r.hash)); } } } prev.4.iter().any(|fp| !cur_fps.contains(fp)) }
    fn stream_cursor_fp(chain: &str) -> String { let mut b = Vec::with_capacity(chain.len() + 16); push_len(&mut b, b"audit.stream"); push_len(&mut b, chain.as_bytes()); sha256_hex(&b)[..16].to_owned() }
    fn encode_stream_cursor(key: &[u8; 32], chain: &str, seq: u64) -> Result<String, (&'static str, String)> { encode_k2_cursor(key, &stream_cursor_fp(chain), &format!("st.{chain}.{seq}")) }
    fn is_strict_u64(s: &str) -> bool { !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok() }
    fn is_legacy_k1_audit(raw: &str) -> bool { raw.strip_prefix("k1.audit.").and_then(|r| r.split_once("..")).is_some_and(|(fp, hx)| fp.len() == 16 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) && busbar_plugin_sdk::codec::hex_decode(hx.as_bytes()).and_then(|b| std::str::from_utf8(b.as_slice()).ok().map(str::to_owned)).is_some_and(|s| is_strict_u64(&s) || s.strip_prefix("s.").and_then(parse_single_rest).is_some() || s.strip_prefix("fd.").and_then(parse_fleet_desc).is_some() || s.strip_prefix("fa.").and_then(parse_fleet_asc).is_some() || s.strip_prefix("st.").and_then(|r| r.rsplit_once('.')).is_some_and(|(ch, sq)| !ch.is_empty() && is_strict_u64(sq)))) }
    fn is_legacy_v13_pos(raw: &str) -> bool { raw.strip_prefix("v1:").or_else(|| raw.strip_prefix("v2:")).or_else(|| raw.strip_prefix("v3:")).is_some_and(|r| is_strict_u64(r) || r.rsplit_once(':').or_else(|| r.rsplit_once('.')).is_some_and(|(ch, sq)| !ch.is_empty() && ch.bytes().all(|b| b.is_ascii_graphic()) && is_strict_u64(sq))) }
    fn parse_stream_cursor(raw: &str, keys: &[[u8; 32]], expected_chain: &str) -> Result<u64, (&'static str, String)> { let bad = || ("malformed_cursor", "invalid pagination cursor".to_owned()); if raw.starts_with("a1.") { audit_position_for(raw, expected_chain).map_err(|(c, m)| (c, m.to_owned()))?; return Err(("legacy_upgrade", String::new())); } else if is_legacy_k1_audit(raw) || is_legacy_v13_pos(raw) { return Err(("legacy_upgrade", String::new())); } let rest = raw.strip_prefix("k2.audit.").ok_or_else(bad)?; let (fp, b64) = rest.split_once('.').ok_or_else(bad)?; if fp.len() != 16 || !fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) { return Err(bad()); } let bytes = busbar_plugin_sdk::codec::base64url_decode(b64.as_bytes()).ok_or_else(bad)?; let slice = bytes.as_slice(); if slice.len() < 32 { return Err(bad()); } let (payload, tag) = slice.split_at(slice.len() - 32); if !keys.iter().any(|k| busbar_crypto::hmac_sha256_parts_verify(k, &[b"k2.audit.", fp.as_bytes(), b".", payload], tag).is_ok()) { return Err(bad()); } else if fp != stream_cursor_fp(expected_chain) { return Err(("cursor_mismatch", "cursor does not match this audit stream".to_owned())); } let text = std::str::from_utf8(payload).map_err(|_| bad())?; let (ch, seq_s) = text.strip_prefix("st.").and_then(|r| r.rsplit_once('.')).ok_or_else(bad)?; if ch != expected_chain { return Err(("cursor_mismatch", "cursor does not match this audit stream".to_owned())); } seq_s.parse::<u64>().map_err(|_| bad()) }
    fn fmt_retired_sig(sig: &RetiredSig) -> String { if sig.0 == 0 { String::new() } else { format!("v4:{}:{}:{}:{}:{}", sig.0, sig.1, sig.2, fmt_bloom(&sig.3), fmt_fps(&sig.4)) } }
    fn fmt_retired_replay(is_late: bool, pos: Option<&(String, u64)>, sig: &RetiredSig) -> String { let tag = if is_late { "r1" } else { "r0" }; let (ch, sq) = match pos { Some((c, s)) => (hex_str(c), *s), None => (String::new(), 0) }; format!("{tag}:{ch}:{sq}:{}:{}:{}:{}:{}", sig.0, sig.1, sig.2, fmt_bloom(&sig.3), fmt_fps(&sig.4)) }
    fn parse_retired_summary(s: &str) -> Option<RetiredSig> { if s.is_empty() { return Some((0, 0, String::new(), [0; 4], Vec::new())); } else if let Some(rest) = s.strip_prefix("v4:") { let mut p = rest.splitn(5, ':'); let (c, r, h, bl, fps) = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?, parse_bloom(p.next()?)?, parse_fps(p.next()?)?); return (h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| (c, r, h.to_owned(), bl, fps)); } let rest = s.strip_prefix("v3:")?; let mut p = rest.splitn(4, ':'); let (c, r, h, bl) = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?, parse_bloom(p.next()?)?); (h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then(|| (c, r, h.to_owned(), bl, Vec::new())) }
    fn parse_retired_field(s: &str) -> Option<RetiredField> { if let Some((is_late, rest)) = s.strip_prefix("r0:").map(|r| (false, r)).or_else(|| s.strip_prefix("r1:").map(|r| (true, r))) { let mut p = rest.splitn(7, ':'); let (ch_h, sq_s, c_s, r_s, h, bl_s, fps_s) = (p.next()?, p.next()?, p.next()?, p.next()?, p.next()?, p.next()?, p.next().unwrap_or("")); let pos = if ch_h.is_empty() { None } else { Some((unhex_str(ch_h)?, sq_s.parse().ok()?)) }; let (c, r, bl, fps) = (c_s.parse().ok()?, r_s.parse().ok()?, parse_bloom(bl_s)?, parse_fps(fps_s)?); let sig_ok = (c == 0 && h.is_empty()) || (h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))); return sig_ok.then(|| (None, Some((is_late, pos, (c, r, h.to_owned(), bl, fps))))); } Some((Some(parse_retired_summary(s)?), None)) }
    fn single_prefix_digest(rows: &Rows, upto: u64) -> (usize, String) { let (mut b, mut cnt) = (Vec::new(), 0usize); for r in rows.iter().take_while(|r| r.seq <= upto) { cnt += 1; b.extend_from_slice(&r.seq.to_be_bytes()); push_len(&mut b, r.hash.as_bytes()); } (cnt, sha256_hex(&b)[..16].to_owned()) }
    fn encode_k2_cursor(key: &[u8; 32], fp: &str, payload: &str) -> Result<String, (&'static str, String)> { let tag = busbar_crypto::hmac_sha256_parts(key, &[b"k2.audit.", fp.as_bytes(), b".", payload.as_bytes()]).map_err(|_| ("store_unavailable", "audit cursor MAC failed".to_owned()))?; let mut raw = Vec::with_capacity(payload.len() + 32); raw.extend_from_slice(payload.as_bytes()); raw.extend_from_slice(&tag); let mut out = format!("k2.audit.{fp}."); busbar_plugin_sdk::codec::push_base64url(&mut out, &raw); if out.len() > CURSOR_MAX { return Err(("cursor_capacity", "fleet audit cursor exceeds 11 KiB limit; read individual chains with chain=".to_owned())); } Ok(out) }
    fn parse_fleet_desc(pos_s: &str) -> Option<AuditPagePos> { let mut parts = pos_s.splitn(3, '.'); let (ts_s, seq_s, ch_h) = (parts.next()?, parts.next()?, parts.next()?); if !is_strict_u64(ts_s) || !is_strict_u64(seq_s) || ch_h.is_empty() { return None; } let chain = unhex_str(ch_h)?; if chain.is_empty() { return None; } Some(AuditPagePos::Fleet { ts: ts_s.parse().ok()?, seq: seq_s.parse().ok()?, chain, retired: String::new(), ret_replay: None, wm: BTreeMap::new() }) }
    fn parse_fleet_asc(pos_s: &str) -> Option<AuditPagePos> { let mut parts = pos_s.splitn(5, '.'); let (ts_s, seq_s, ch_h, ret, wm_s) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next()?); if !is_strict_u64(ts_s) || !is_strict_u64(seq_s) { return None; } let (_, ret_replay) = parse_retired_field(ret)?; let (ts, seq, chain) = (ts_s.parse::<u64>().ok()?, seq_s.parse::<u64>().ok()?, unhex_str(ch_h)?); if (ts > 0 || seq > 0) && chain.is_empty() { return None; } let hex16 = |h: &str| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')); let mut wm = BTreeMap::new(); for item in wm_s.split(',').filter(|s| !s.is_empty()) { let (k_h, v_s) = item.split_once(':')?; (!k_h.is_empty()).then_some(())?; let ch_k = unhex_str(k_h)?; (!ch_k.is_empty()).then_some(())?; let mut nums = v_s.split('~'); let base = nums.next()?; let (head_part, late_until) = match base.split_once('!') { Some((c_s, l_s)) => (c_s, is_strict_u64(l_s).then(|| l_s.parse::<u64>().ok()).flatten()?), None => (base, 0) }; let (range_s, head_hash) = match head_part.split_once('@') { Some((c_s, h_s)) => { hex16(h_s).then_some(())?; (c_s, h_s.to_owned()) } None => (head_part, String::new()) }; let (pre, main_s) = match range_s.split_once('+') { Some((ps, ms)) => { let mut ivs = Vec::new(); for seg in ps.split(';') { let (pl, pc) = seg.split_once('_')?; let (a, b) = (is_strict_u64(pl).then(|| pl.parse::<u64>().ok()).flatten()?.max(1), is_strict_u64(pc).then(|| pc.parse::<u64>().ok()).flatten()?); (a <= b).then_some(())?; ivs.push((a, b)); } (ivs, ms) } None => (Vec::new(), range_s) }; let (low, contig) = match main_s.split_once('-') { Some((l_s, c_s)) => (is_strict_u64(l_s).then(|| l_s.parse::<u64>().ok()).flatten()?.max(1), is_strict_u64(c_s).then(|| c_s.parse::<u64>().ok()).flatten()?), None => (1, is_strict_u64(main_s).then(|| main_s.parse::<u64>().ok()).flatten()?) }; let mut extras = BTreeMap::new(); for ex in nums { let (s_str, h_s) = ex.split_once('@')?; hex16(h_s).then_some(())?; let s = is_strict_u64(s_str).then(|| s_str.parse::<u64>().ok()).flatten()?; if (s >= low && s <= contig) || pre.iter().any(|&(lo, hi)| s >= lo && s <= hi) { return None; } extras.insert(s, h_s.to_owned()); } wm.insert(ch_k, ChainProg { pre, low, contig, head_hash, late_until, extras }); } Some(AuditPagePos::Fleet { ts, chain, seq, retired: ret.to_owned(), ret_replay, wm }) }
    fn parse_single_rest(rest: &str) -> Option<(&str, AuditPagePos)> { let (ch, tail) = rest.rsplit_once('.')?; (!ch.is_empty()).then_some(())?; match tail.split_once('~') { Some((seq_s, dig_s)) => { if !is_strict_u64(seq_s) { return None; } let (dig_core, late_u) = match dig_s.split_once('!') { Some((d, l)) => (d, l.parse::<u64>().ok()?), None => (dig_s, 0) }; let (cnt_s, h) = dig_core.split_once(':')?; (h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(())?; Some((ch, AuditPagePos::Single(seq_s.parse::<u64>().ok()?, Some((cnt_s.parse::<usize>().ok()?, h.to_owned(), late_u))))) } None => is_strict_u64(tail).then(|| (ch, AuditPagePos::Single(tail.parse::<u64>().unwrap_or(0), None))) } }
    fn parse_page_cursor(raw: &str, keys: &[[u8; 32]], expected_fp: &str, expected_scope: &str, is_fleet: bool, descending: bool) -> Result<AuditPagePos, (&'static str, String)> { let bad = || ("malformed_cursor", "invalid pagination cursor".to_owned()); if is_legacy_k1_audit(raw) { return Err(if !descending { ("k1_upgrade", String::new()) } else { bad() }); } let rest = raw.strip_prefix("k2.audit.").ok_or_else(bad)?; let (fp, b64) = rest.split_once('.').ok_or_else(bad)?; if fp.len() != 16 || !fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) { return Err(bad()); } let bytes = busbar_plugin_sdk::codec::base64url_decode(b64.as_bytes()).ok_or_else(bad)?; let slice = bytes.as_slice(); if slice.len() < 32 { return Err(bad()); } let (payload, tag) = slice.split_at(slice.len() - 32); if !keys.iter().any(|k| busbar_crypto::hmac_sha256_parts_verify(k, &[b"k2.audit.", fp.as_bytes(), b".", payload], tag).is_ok()) { return Err(bad()); } else if fp != expected_fp { return Err(("cursor_mismatch", "cursor does not match this audit query".to_owned())); } let text = std::str::from_utf8(payload).map_err(|_| bad())?; let mismatch = || ("cursor_mismatch", "cursor does not match this audit query".to_owned()); if is_fleet { if descending { text.strip_prefix("fd.").and_then(parse_fleet_desc).ok_or_else(mismatch) } else { text.strip_prefix("fa.").and_then(parse_fleet_asc).ok_or_else(mismatch) } } else { let (ch, pos) = text.strip_prefix("s.").and_then(parse_single_rest).ok_or_else(mismatch)?; if ch != expected_scope { return Err(mismatch()); } Ok(pos) } }
}

type ParsedAuditQuery = (AuditFilter, usize, Option<String>, bool);

impl_one! {
    fn parse_audit_query(query: &str, page: bool) -> Result<ParsedAuditQuery, (&'static str, String)> { let (mut f, mut limit, mut cursor, mut order_seen, mut wait_seen, mut desc) = (AuditFilter::default(), None, None, false, false, true); let min_limit = usize::from(page); let err = |m: &str| ("invalid_query_value", m.to_owned()); for part in query.split('&').filter(|p| !p.is_empty()) { let Some((k, v)) = part.split_once('=') else { return Err(err("malformed query parameter")); }; if parse_filter(k, v, &mut f).map_err(err)? { continue; } match k { "limit" if limit.is_none() => { if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) { return Err(err("invalid `limit`")); } limit = Some(v.parse::<usize>().unwrap_or(LIMIT_MAX).clamp(min_limit, LIMIT_MAX)); } "cursor" if page && cursor.is_none() => { let bytes = busbar_plugin_sdk::codec::percent_decode_lossy(v.as_bytes(), false); cursor = Some(std::str::from_utf8(bytes.as_slice()).map(str::to_owned).map_err(|_| err("invalid `cursor`"))?); } "order" if page && !order_seen && matches!(v, "asc" | "desc") => { order_seen = true; desc = v == "desc"; } "wait" if page && !wait_seen => { wait_seen = true; v.parse::<u64>().ok().filter(|&w| w <= 30).ok_or_else(|| err("wait: expected 0..30 seconds"))?; } _ => return Err(err("invalid or duplicate query parameter")), } } Ok((f, limit.unwrap_or(LIMIT_DEFAULT), cursor, desc)) }
}

impl Ledger {
    fn admin_row<'a>(
        action: &'a str,
        resource: &'a str,
        outcome: &'a str,
        actor: &'a str,
    ) -> AdminRow<'a> {
        AdminRow {
            action,
            resource,
            outcome,
            actor,
            ..AdminRow::default()
        }
    }

    impl_one! {
        pub(super) fn next_audit_op_id(&self) -> u64 { self.journal.alloc_op_id() }
        pub fn admin(&self, action: &str, resource: &str, outcome: &str, actor: &str) { self.admin_typed(&Self::admin_row(action, resource, outcome, actor)); }
        fn log_audit_err(action: &str, res: Result<(), String>) { if let Err(why) = res { busbar_host::say!(1, "busbar: audit journal persist failed for action '{action}': {why}"); } }
        pub fn admin_typed(&self, row: &AdminRow<'_>) { Self::log_audit_err(row.action, self.try_admin_typed(row)); }
        pub fn set_cursor_keys(&self, keys: Option<&[[u8; 32]]>) { self.journal.set_cursor_keys(keys); }
        pub(crate) fn configured_cursor_keys(&self) -> Option<Vec<[u8; 32]>> { self.journal.configured_cursor_keys() }
        pub(super) fn cursor_key_configured(&self) -> bool { self.journal.cursor_key_configured() }
        pub(crate) fn journal_has_store(&self) -> bool { self.journal.has_store() }
        pub(super) fn try_admin_op(&self, row: &AdminRow<'_>, op_id: Option<u64>) -> Result<(), String> { self.append_sync(row, op_id).map(|_| ()) }
        /// Durable-checked [`Ledger::admin_typed`]: create-only CAS append serialized on the dedicated journal writer.
        pub fn try_admin_typed(&self, row: &AdminRow<'_>) -> Result<(), String> { self.try_admin_op(row, None) }
        /// Like [`Ledger::try_admin`], returning `(seq, at_ms, hash)` of the committed row directly.
        pub fn try_admin_receipt(&self, action: &str, resource: &str, outcome: &str, actor: &str) -> Result<(u64, u64, String), String> { let spec = Self::admin_row(action, resource, outcome, actor); self.append_sync(&spec, None) }
    }

    pub async fn try_admin_receipt_async(
        &self,
        action: &str,
        resource: &str,
        outcome: &str,
        actor: &str,
    ) -> Result<(u64, u64, String), String> {
        let spec = Self::admin_row(action, resource, outcome, actor);
        self.append(&spec, None).await
    }

    pub async fn admin_async(&self, action: &str, resource: &str, outcome: &str, actor: &str) {
        self.admin_typed_async(&Self::admin_row(action, resource, outcome, actor))
            .await;
    }

    impl_one! {
    pub async fn admin_config_meta_async( &self, action: &str, resource: &str, outcome: &str, actor: &str, config_generation: Option<u64>, (client_request_id, trace_id, operation_id, unconditional): (Option<&str>, Option<&str>, Option<&str>, Option<bool>), ) { let mut spec = Self::admin_row(action, resource, outcome, actor); (spec.config_generation, spec.client_request_id, spec.trace_id, spec.operation_id, spec.unconditional) = (config_generation, client_request_id, trace_id, operation_id, unconditional); self.admin_typed_async(&spec).await; }
    pub async fn admin_config_async(&self, action: &str, resource: &str, outcome: &str, actor: &str, config_generation: Option<u64>) { self.admin_config_meta_async(action, resource, outcome, actor, config_generation, (None, None, None, None)).await; } impl_one! { pub fn try_admin(&self, action: &str, resource: &str, outcome: &str, actor: &str) -> Result<(), String> { self.try_admin_typed(&Self::admin_row(action, resource, outcome, actor)) } } pub async fn admin_typed_async(&self, row: &AdminRow<'_>) { Self::log_audit_err(row.action, self.try_admin_typed_async(row).await); } impl_one! {
        pub(crate) fn prepare_audit_with(&self, action: &str, resource: &str, actor: &str, config_generation: Option<u64>) -> Result<PreparedAudit<'_>, String> { let mut spec = Self::admin_row(action, resource, "applied", actor); spec.config_generation = config_generation; let ids = request_ids(); let spec = with_ids(&spec, ids.as_deref()); validate_audit_data(spec.data)?; self.journal.resync_if_dirty()?; self.journal.core.stage_audit_row(&spec, now_ms(), self.journal_has_store()) }
        fn append_sync(&self, row: &AdminRow<'_>, logical_id: Option<u64>) -> Result<(u64, u64, String), String> { let ids = request_ids(); let row = &with_ids(row, ids.as_deref()); if !self.journal_has_store() { if let Err(receipt) = self.journal.core.begin_write(row)? { return Ok(receipt); } } let q = self.journal.queue()?; let (rtx, rrx) = std::sync::mpsc::sync_channel(1); q.push_sync(JournalCmd::Append(Box::new(JournalReq { row: OwnedAdminRow::from_ref(row), logical_id, reply: JournalReply::Sync(rtx) })))?; rrx.recv().map_err(|_| "audit journal worker stopped".to_owned())? } }
    pub(super) async fn try_admin_ops_batch_async(&self, rows: &[(AdminRow<'_>, Option<u64>)]) -> (usize, Option<String>) { if rows.is_empty() { return (0, None); } else if !self.journal_has_store() { let mut done = 0usize; for (row, op_id) in rows { match self.append(row, *op_id).await { Ok(_) => done += 1, Err(why) => return (done, Some(why)), } } return (done, None); } let owned: Vec<(OwnedAdminRow, Option<u64>)> = rows.iter().map(|(r, id)| (OwnedAdminRow::from_ref(r), *id)).collect(); let q = match self.journal.queue() { Ok(q) => q, Err(why) => return (0, Some(why)), }; let (rtx, rrx) = tokio::sync::oneshot::channel(); if let Err(why) = q.push_async(JournalCmd::AppendBatch(owned, rtx)).await { return (0, Some(why)); } rrx.await.unwrap_or_else(|_| (0, Some("audit journal worker stopped".to_owned()))) }
    /// Async durable-checked [`Ledger::admin_typed`]: dispatches to the dedicated journal writer worker so
    /// caller `LocalSet` threads never hold a writer lock across Store awaits.
    pub async fn try_admin_typed_async(&self, row: &AdminRow<'_>) -> Result<(), String> { self.append(row, None).await.map(|_| ()) } async fn append(&self, row: &AdminRow<'_>, logical_id: Option<u64>) -> Result<(u64, u64, String), String> { let ids = request_ids(); let row = &with_ids(row, ids.as_deref()); if !self.journal_has_store() { if let Err(receipt) = self.journal.core.begin_write(row)? { return Ok(receipt); } } let (q, (rtx, rrx)) = (self.journal.queue()?, tokio::sync::oneshot::channel()); q.push_async(JournalCmd::Append(Box::new(JournalReq { row: OwnedAdminRow::from_ref(row), logical_id, reply: JournalReply::Async(rtx) }))).await?; rrx.await.map_err(|_| "audit journal worker stopped".to_owned())? }
    impl_one! {
        pub fn verify(&self) -> String { self.flush_intake(); let mut findings: Vec<String> = self.state().amendments.verify().map(|b| format!("amendment chain: {b}")).into_iter().collect(); if let Err(why) = self.journal.resync_if_dirty() { findings.push(format!("audit journal resync failed: {why}")); } let rows = self.journal.rows(); let mut prev = rows.0.front().is_some_and(|r| r.seq == 1).then(String::new); for r in &rows.0 { let meta = Some((r.chain.as_str(), r.action.as_str(), r.resource.as_str())); match verify_row_body(&r.text, r.seq, prev.as_deref(), meta) { Ok((hash, _, _, _, _)) => prev = Some(hash), Err(why) => { findings.push(format!("audit row {} failed verification: {why}", r.seq)); prev = None; } } } drop(rows); self.verify_chain(&mut findings); let refused = match self.reconciliation_and_totals() { Ok((_, r)) => r, Err((_, why)) => vec![why] }; let identity_holds = refused.is_empty(); for r in &refused { findings.push(format!("ledger reconciliation refused: {r}")); } let listed = findings.iter().map(|f| quote(f)).collect::<Vec<_>>().join(","); let ok = findings.is_empty() && identity_holds; format!(r#"{{"checkpoints":0,"since":null,"book_verified":false,"findings":[{listed}],"identity_holds":{identity_holds},"discrepancies":0,"ok":{ok}}}"#) }
    } impl_one! { fn prepare_audit_read(&self) -> Result<(), (&'static str, String)> { let err = |_| ("store_unavailable", "audit journal resync failed".to_owned()); self.try_drain_plane_rows().map_err(err)?; self.journal.resync_if_dirty().map_err(err) }
        fn check_audit_retained_snap(snap: &RemoteSnapshot, after: Option<u64>, chain: &str, sign_key: &[u8; 32]) -> Result<u64, (&'static str, String)> { let first = snap.first_seq(); if let Some(a) = after { if let Some(fseq) = first { if fseq > a.saturating_add(1) { return Err(("cursor_expired", encode_stream_cursor(sign_key, chain, fseq.saturating_sub(1))?)); } } return Ok(a); } Ok(first.map_or(0, |s| s.saturating_sub(1))) }
        fn check_audit_retained(rows: &Rows, after: Option<u64>, chain: &str, sign_key: &[u8; 32]) -> Result<u64, (&'static str, String)> { if let Some(a) = after { if let Some(front) = rows.front() { if front.seq > a.saturating_add(1) { return Err(("cursor_expired", encode_stream_cursor(sign_key, chain, front.seq.saturating_sub(1))?)); } } return Ok(a); } Ok(rows.front().map_or(0, |r| r.seq.saturating_sub(1))) } pub fn audit_chain(&self) -> String { self.journal.chain_name() }
        pub fn audit_position_checked(&self, id: &str, chain_filter: Option<&str>) -> Result<u64, (&'static str, &'static str)> { let expected = chain_filter.map_or_else(|| self.journal.chain_name(), str::to_owned); audit_position_for(id, &expected) } pub fn validate_audit_stream_query(&self, query: &str) -> Result<(usize, Option<String>), (&'static str, String)> { let (f, limit, _, _) = parse_audit_query(query, false)?; Ok((limit, f.chain)) }
        pub fn audit_check_for(&self, chain_filter: Option<&str>, after: Option<u64>) -> Result<u64, (&'static str, String)> { let (_, _, live_nodes) = self.journal.fleet_roster().map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; if !self.journal.cursor_key_configured() && live_nodes > 1 { return Err(("cursor_key_unshared", "multiple live nodes require auth.signing_key for /audit cursors".to_owned())); } let ckeys = self.journal.cursor_keys()?; self.prepare_audit_read()?; let chain = chain_filter.map_or_else(|| self.journal.chain_name(), str::to_owned); let rows = self.journal.load_chain_rows(&chain).map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; Self::check_audit_retained(&rows, after, &chain, &ckeys[0]) }
        pub fn audit_check(&self, after: Option<u64>) -> Result<u64, (&'static str, String)> { self.audit_check_for(None, after) } pub fn audit_from(&self, query: &str, after: u64, max: usize) -> Result<super::StreamRows, (&'static str, String)> { self.audit_from_scanned(query, after, max).map(|(_, rows)| rows) } pub fn audit_checked(&self, query: &str) -> Result<String, (&'static str, String)> { self.audit_page(query).map(|(page, _, _)| page) }
        /// Async `GET /audit` read that drains queued plane audit rows without blocking the carrier `LocalSet`.
        pub async fn audit_checked_async(&self, query: &str) -> Result<String, (&'static str, String)> { self.audit_page_async(query).await.map(|(page, _, _)| page) }
        /// `GET /audit`: one page of the admin chain's rows the query admits.
        pub fn audit(&self, query: &str) -> Result<String, (&'static str, &'static str)> { self.audit_page(query).map(|(page, _, _)| page).map_err(|(code, _)| (code, "audit query refused")) } } async fn prepare_audit_read_async(&self) -> Result<(), (&'static str, String)> { let err = |_| ("store_unavailable", "audit journal resync failed".to_owned()); self.drain_plane_rows_async().await.map_err(err)?; self.journal.core.resync_if_dirty_async().await.map_err(err) } pub async fn audit_stream_open_async(&self, chain_filter: Option<&str>, resume: Option<&str>) -> Result<u64, (&'static str, String)> { if !self.journal.cursor_key_configured() { let live_nodes = self.journal.core.live_nodes_async().await.map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; if live_nodes > 1 { return Err(("cursor_key_unshared", "multiple live nodes require auth.signing_key for /audit cursors".to_owned())); } } let ckeys = self.journal.cursor_keys()?;
        let chain = chain_filter.map_or_else(|| self.journal.chain_name(), str::to_owned); let asked = match resume { Some(raw) => match parse_stream_cursor(raw, &ckeys, &chain) { Ok(seq) => Some(seq), Err(("legacy_upgrade", _)) => { self.prepare_audit_read_async().await?; let snap = self.journal.core.load_chain_snapshot_async(&chain, 0).await.map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; return Err(("cursor_expired", encode_stream_cursor(&ckeys[0], &chain, snap.first_seq().map_or(0, |s| s.saturating_sub(1)))?)); } Err(e) => return Err(e), }, None => None, }; self.prepare_audit_read_async().await?;
        let snap = self.journal.core.load_chain_snapshot_async(&chain, asked.unwrap_or(0)).await.map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; Self::check_audit_retained_snap(&snap, asked, &chain, &ckeys[0]) } pub async fn audit_check_for_async(&self, chain_filter: Option<&str>, after: Option<u64>) -> Result<u64, (&'static str, String)> { if !self.journal.cursor_key_configured() { let live_nodes = self.journal.core.live_nodes_async().await.map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?;
            if live_nodes > 1 { return Err(("cursor_key_unshared", "multiple live nodes require auth.signing_key for /audit cursors".to_owned())); } } let ckeys = self.journal.cursor_keys()?; self.prepare_audit_read_async().await?; let chain = chain_filter.map_or_else(|| self.journal.chain_name(), str::to_owned); let snap = self.journal.core.load_chain_snapshot_async(&chain, after.unwrap_or(0)).await.map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; Self::check_audit_retained_snap(&snap, after, &chain, &ckeys[0]) }
    pub async fn audit_from_scanned_async(&self, query: &str, after: u64, max: usize) -> Result<StreamPage, (&'static str, String)> { let (f, _, _, _) = parse_audit_query(query, false)?; let ckeys = self.journal.cursor_keys()?; self.prepare_audit_read_async().await?; let chain = f.chain.clone().unwrap_or_else(|| self.journal.chain_name()); let snap = self.journal.core.load_chain_snapshot_async(&chain, after).await.map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; Self::check_audit_retained_snap(&snap, Some(after), &chain, &ckeys[0])?; snap.collect_after(after, max, &f, &ckeys[0]) } impl_one! {
        pub fn audit_from_scanned(&self, query: &str, after: u64, max: usize) -> Result<StreamPage, (&'static str, String)> { let (f, _, _, _) = parse_audit_query(query, false)?; let ckeys = self.journal.cursor_keys()?; self.prepare_audit_read()?; let chain = f.chain.clone().unwrap_or_else(|| self.journal.chain_name()); let rows = self.journal.load_chain_rows(&chain).map_err(|_| ("store_unavailable", "audit journal read failed".to_owned()))?; Self::check_audit_retained(&rows, Some(after), &chain, &ckeys[0])?; let (mut last_scanned, mut out) = (after, Vec::new()); for r in rows.iter().filter(|r| r.seq > after) { if out.len() >= max { break; } last_scanned = r.seq; if r.admitted(&f) { out.push((r.seq, encode_stream_cursor(&ckeys[0], &r.chain, r.seq)?, format!("{}}}", r.text))); } } Ok((last_scanned, out)) }
    } pub async fn audit_wait( &self, query: &str, wait_secs: u64, ) -> Result<String, (&'static str, String)> { let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs.min(30)); let own = parse_audit_query(query, true)?.0.chain.is_some_and(|c| c == self.journal.chain_name()); let slice = std::time::Duration::from_millis(if own { 200 } else { 250 }); loop { let notified = self.journal.core.notify.notified(); tokio::pin!(notified); notified.as_mut().enable(); let (page, count, descending) = self.audit_page_async(query).await?; if descending || count > 0 || tokio::time::Instant::now() >= deadline { return Ok(page); } let left = deadline .saturating_duration_since(tokio::time::Instant::now()) .min(slice); let _ = tokio::time::timeout(left, notified).await; } }
    async fn audit_page_async(&self, query: &str) -> Result<(String, usize, bool), (&'static str, String)> { let err = |_| ("store_unavailable", "audit journal read failed".to_owned()); let (f, ..) = parse_audit_query(query, true)?; self.prepare_audit_read_async().await?; let (core, mut rows) = (&self.journal.core, BTreeMap::new()); let roster = core.fleet_roster_async().await.map_err(err)?; let names = f.chain.map_or_else(|| roster.0.clone(), |c| vec![c]); for ch in names { let held: Rows = if ch == core.chain_name() { core.load_chain_rows(&ch).map_err(err)? } else { let snap = core.load_chain_snapshot_async(&ch, 0).await.map_err(err)?; snap.chunks.iter().flat_map(|c| c.iter().cloned()).collect() }; rows.insert(ch, held); } self.audit_page_prepared(query, Some((roster, rows))) }
    }

    impl_one! {
        fn audit_page(&self, query: &str) -> Result<(String, usize, bool), (&'static str, String)> { self.audit_page_prepared(query, None) }
        fn audit_page_prepared(&self, query: &str, loaded: Option<Loaded>) -> Result<(String, usize, bool), (&'static str, String)> { let prepared = loaded.is_some(); let (roster, mut cache) = loaded.unzip(); let mut load = |ch: &str| cache.as_mut().map_or_else(|| self.journal.load_chain_rows(ch), |rows| Ok(rows.remove(ch).unwrap_or_default())); let (f, limit, cursor_raw, descending) = parse_audit_query(query, true)?; let fp = page_cursor_fp(&f, descending); let is_fleet = f.chain.is_none(); let scope = f.chain.as_deref().unwrap_or("fleet"); let ckeys = self.journal.cursor_keys()?; let sign_key = ckeys[0]; let store_err = |_| ("store_unavailable", "audit journal read failed".to_owned()); let (names, active_chains, live_nodes) = roster.map_or_else(|| self.journal.fleet_roster(), Ok).map_err(store_err)?; if !self.journal.cursor_key_configured() && live_nodes > 1 { return Err(("cursor_key_unshared", "multiple live nodes require auth.signing_key for /audit cursors".to_owned())); } let after = match cursor_raw.as_deref().map(|c| parse_page_cursor(c, &ckeys, &fp, scope, is_fleet, descending)) { Some(Err(("k1_upgrade", _))) => { if !prepared { self.prepare_audit_read()?; } let oldest = if let Some(ref c) = f.chain { let rows = load(c).map_err(store_err)?; encode_k2_cursor(&sign_key, &fp, &format!("s.{c}.{}", rows.front().map_or(0, |r| r.seq.saturating_sub(1))))? } else { encode_k2_cursor(&sign_key, &fp, "fa.0.0...")? }; return Err(("cursor_expired", oldest)); } Some(r) => Some(r?), None => None }; if !prepared { self.prepare_audit_read()?; } let mut chain_spans = Vec::new(); let mut add_span = |ch: &str, rows: &Rows| { if let (Some(front), Some(back)) = (rows.front(), rows.back()) { chain_spans.push(format!(r#"{{"chain":{},"retained_from":"{}","retained_to":"{}","retained_count":"{}","head_hash":{}}}"#, quote(ch), front.seq, back.seq, rows.len(), quote(&back.hash))); } }; let text = |seq: Option<u64>| seq.map_or_else(|| "null".into(), |s| format!(r#""{s}""#)); let (mut items, mut count, mut first, mut last, mut more) = (String::new(), 0usize, None, None, false); let (mut late_count, mut missing, mut overflow) = (0usize, false, false); let (fleet_multi, retained, next) = if let Some(ref c) = f.chain { let rows = load(c).map_err(store_err)?; add_span(c, &rows); let (mut single_reread, mut replay_until) = (false, 0u64); if !descending { if let Some(AuditPagePos::Single(a, ref prev_dig)) = after { let already_replaying = prev_dig.as_ref().is_some_and(|(_, _, pl)| *pl > 0); if !already_replaying { if let Some(front) = rows.front() { if front.seq > a.saturating_add(1) { return Err(("cursor_expired", encode_k2_cursor(&sign_key, &fp, &format!("s.{c}.{}", front.seq.saturating_sub(1)))?)); } } } let prev_dig_opt = prev_dig; if let Some((old_cnt, old_h, prev_late)) = prev_dig_opt { replay_until = *prev_late; let (cur_cnt, cur_h) = single_prefix_digest(&rows, a); let evicted = cur_cnt < *old_cnt && rows.front().is_some_and(|fr| fr.seq.saturating_add(cur_cnt as u64) == a.saturating_add(1)); if !evicted && (cur_cnt != *old_cnt || cur_h != *old_h) { if cur_cnt < *old_cnt { missing = true; } single_reread = true; replay_until = replay_until.max(a); busbar_host::say!(2, "busbar: WARN: audit chain `{c}` prefix changed behind cursor; re-reading late rows"); } } } } let single_ov = replay_until > 0 && rows.iter().filter(|r| r.seq <= replay_until).count() > 32; if single_ov { overflow = true; } let retained = (rows.front().map(|r| r.seq), rows.back().map(|r| r.seq)); let mut scanned_seq = None; if descending { let mut take = |row: &Arc<Row>| { let pass = match after { None => true, Some(AuditPagePos::Single(at, _)) => row.seq < at, Some(AuditPagePos::Fleet { .. }) => false }; if !pass { return true; } else if !row.admitted(&f) { scanned_seq = Some(row.seq); return true; } else if count == limit { more = true; return false; } else if count > 0 { items.push(','); } items.push_str(&row.text); items.push('}'); first = first.or(Some(row.seq)); last = Some(row.seq); scanned_seq = Some(row.seq); count += 1; true }; rows.iter().rev().all(&mut take); } else { let at = match after { Some(AuditPagePos::Single(a, _)) => Some(a), _ => None }; for row in &rows { let is_late = (single_reread && row.seq <= replay_until) || (replay_until > 0 && row.seq <= replay_until && at.is_none_or(|a| row.seq > a)); let pass = single_reread || at.is_none_or(|a| row.seq > a); if !pass { continue; } else if !row.admitted(&f) { scanned_seq = Some(row.seq); continue; } else if count == limit { more = true; break; } else if count > 0 { items.push(','); } items.push_str(&row.text); items.push('}'); first = first.or(Some(row.seq)); last = Some(row.seq); scanned_seq = Some(row.seq); if is_late { late_count += 1; } count += 1; } } let ns = if descending { last.filter(|_| more) } else if more { last } else { last.or(scanned_seq).or(match after { Some(AuditPagePos::Single(a, _)) => Some(a), _ => None }).or(Some(0)) }; let next_s = match ns { Some(s) if !descending => { let (cnt, dig) = single_prefix_digest(&rows, s); let tail = if replay_until > s { format!("!{replay_until}") } else { String::new() }; quote(&encode_k2_cursor(&sign_key, &fp, &format!("s.{c}.{s}~{cnt}:{dig}{tail}"))?) } Some(s) => quote(&encode_k2_cursor(&sign_key, &fp, &format!("s.{c}.{s}"))?), None => "null".into() }; (false, retained, next_s) } else { let (mut per_chain, mut merged) = (BTreeMap::<String, Rows>::new(), Vec::new()); for ch in names { let rows = load(&ch).map_err(store_err)?; add_span(&ch, &rows); merged.extend(rows.iter().cloned()); per_chain.insert(ch, rows); } merged.sort_by(|a, b| a.at_ms.cmp(&b.at_ms).then_with(|| a.chain.cmp(&b.chain)).then_with(|| a.seq.cmp(&b.seq))); let retained = (merged.first().map(|r| r.seq), merged.last().map(|r| r.seq)); let multi = per_chain.values().filter(|r| !r.is_empty()).count() > 1 || live_nodes > 1; if descending { let mut last_pos = None; let mut take = |row: &Arc<Row>| { let pass = match &after { None => true, Some(AuditPagePos::Fleet { ts, chain, seq, .. }) => (row.at_ms, row.chain.as_str(), row.seq) < (*ts, chain.as_str(), *seq), Some(AuditPagePos::Single(_, _)) => false }; if !pass || !row.admitted(&f) { return true; } else if count == limit { more = true; return false; } else if count > 0 { items.push(','); } items.push_str(&row.text); items.push('}'); first = first.or(Some(row.seq)); last = Some(row.seq); last_pos = Some((row.at_ms, row.chain.clone(), row.seq)); count += 1; true }; merged.iter().rev().all(&mut take); let next = match last_pos.filter(|_| more) { Some((ts, ch, s)) => quote(&encode_k2_cursor(&sign_key, &fp, &format!("fd.{ts}.{s}.{}", hex_str(&ch)))?), None => "null".into() }; (multi, retained, next) } else { let has_cursor = matches!(after, Some(AuditPagePos::Fleet { .. })); let (cur_ts, cur_ch, cur_seq, mut wm, mut ret_pos, replaying_ret, ret_is_late, ret_start) = match after { Some(AuditPagePos::Fleet { ts, chain, seq, retired, ret_replay, mut wm }) => { for (c, prog) in &mut wm { match per_chain.get(c).and_then(|r| r.front().zip(r.back())) { Some((front, back)) => { let extras_changed = prog.extras.iter().any(|(&es, eh)| es >= front.seq && per_chain.get(c).and_then(|r| r.iter().find(|x| x.seq == es)).is_none_or(|r| !r.hash.starts_with(eh))); if front.seq < prog.low { prog.late_until = prog.late_until.max(prog.low.saturating_sub(1)); } let front_past = front.seq > prog.contig.saturating_add(1); if front_past { missing = true; prog.resync_to_front(front.seq, back.seq, extras_changed); if extras_changed { busbar_host::say!(2, "busbar: WARN: active audit chain `{c}` history changed behind watermark; re-reading late rows"); } } else if (prog.contig > 0 && !prog.head_hash.is_empty()) || !prog.extras.is_empty() { let at_c = per_chain.get(c).and_then(|r| r.iter().find(|x| x.seq == prog.contig)); let contig_changed = prog.contig > 0 && !prog.head_hash.is_empty() && match at_c { Some(r) => !r.hash.starts_with(&prog.head_hash), None => front.seq == prog.contig.saturating_add(1) && !front.text.contains(&format!(r#""prev_hash":"{}"#, prog.head_hash)), }; if contig_changed || extras_changed { prog.resync_to_front(front.seq, back.seq, true); busbar_host::say!(2, "busbar: WARN: active audit chain `{c}` history changed behind watermark; re-reading late rows"); } } } None => missing = true } } let cur_ret = retired_tuple_upto(&per_chain, &active_chains, &wm, (ts, &chain, seq)); let (ret_pos, replaying_ret, ret_is_late, ret_start) = if let Some((is_late, pos, start_sig)) = ret_replay { if retired_loss(&per_chain, &active_chains, &wm, (ts, &chain, seq), &start_sig, &cur_ret) { missing = true; } (pos, true, is_late, start_sig) } else { let prev_ret = parse_retired_summary(&retired).unwrap_or((0, 0, String::new(), [0; 4], Vec::new())); if cur_ret == prev_ret { (None, false, false, cur_ret) } else { if retired_loss(&per_chain, &active_chains, &wm, (ts, &chain, seq), &prev_ret, &cur_ret) { missing = true; busbar_host::say!(2, "busbar: WARN: retired audit chains changed or missing rows; re-reading remaining retired chains"); } (None, true, true, cur_ret) } }; for (c, rows) in &per_chain { if active_chains.contains(c) && !wm.contains_key(c) { if let Some(back) = rows.back() { wm.insert(c.clone(), ChainProg::from_front(&per_chain, c, back.seq)); } } } (ts, chain, seq, wm, ret_pos, replaying_ret, ret_is_late, ret_start) } _ => { let mut init = BTreeMap::new(); for (c, rows) in &per_chain { if active_chains.contains(c) && !rows.is_empty() { init.insert(c.clone(), ChainProg::from_front(&per_chain, c, 0)); } } (0, String::new(), 0, init, None, false, false, (0, 0, String::new(), [0; 4], Vec::new())) } }; let (mut ret_rows, mut late_rows, mut normal_rows) = (Vec::new(), Vec::new(), Vec::new()); if replaying_ret { for (c, rows) in &per_chain { if active_chains.contains(c) || wm.contains_key(c) { continue; } for row in rows { if (row.at_ms, row.chain.as_str(), row.seq) <= (cur_ts, cur_ch.as_str(), cur_seq) && ret_pos.as_ref().is_none_or(|(rc, rs)| (row.chain.as_str(), row.seq) > (rc.as_str(), *rs)) { ret_rows.push(row); } } } if ret_is_late && ret_rows.len() > 32 { overflow = true; } } for row in &merged { let is_ret = !active_chains.contains(&row.chain) && !wm.contains_key(&row.chain); if is_ret { if has_cursor && (row.at_ms, row.chain.as_str(), row.seq) <= (cur_ts, cur_ch.as_str(), cur_seq) { continue; } normal_rows.push(row); continue; } else if wm.get(&row.chain).is_some_and(|p| p.seen(row.seq)) { continue; } let chain_late = wm.get(&row.chain).is_some_and(|p| p.late_until > 0 && row.seq <= p.late_until); if has_cursor && (chain_late || (row.at_ms, row.chain.as_str(), row.seq) <= (cur_ts, cur_ch.as_str(), cur_seq)) { late_rows.push(row); } else { normal_rows.push(row); } } late_rows.sort_by(|a, b| a.chain.cmp(&b.chain).then_with(|| a.seq.cmp(&b.seq)).then_with(|| a.hash.cmp(&b.hash))); if late_rows.len() > 32 { overflow = true; } let (mut next_ts, mut next_ch, mut next_seq) = (cur_ts, cur_ch.clone(), cur_seq); let mut ret_left = false; for (kind, row) in ret_rows.into_iter().map(|r| (0u8, r)).chain(late_rows.into_iter().map(|r| (1u8, r))).chain(normal_rows.into_iter().map(|r| (2u8, r))) { let is_ret = !active_chains.contains(&row.chain) && !wm.contains_key(&row.chain); if !row.admitted(&f) { if kind == 0 { ret_pos = Some((row.chain.clone(), row.seq)); } else { if !is_ret { wm.entry(row.chain.clone()).or_insert_with(|| ChainProg::from_front(&per_chain, &row.chain, 0)).mark(row.seq, &row.hash); } let is_norm = kind == 2; if is_norm { (next_ts, next_ch, next_seq) = (row.at_ms, row.chain.clone(), row.seq); } } continue; } else if count == limit { more = true; if kind == 0 { ret_left = true; } break; } else if count > 0 { items.push(','); } items.push_str(&row.text); items.push('}'); first = first.or(Some(row.seq)); last = Some(row.seq); if kind == 0 { if ret_is_late { late_count += 1; } ret_pos = Some((row.chain.clone(), row.seq)); } else { if kind == 1 { late_count += 1; } else { (next_ts, next_ch, next_seq) = (row.at_ms, row.chain.clone(), row.seq); } let track_wm = !is_ret; if track_wm { wm.entry(row.chain.clone()).or_insert_with(|| ChainProg::from_front(&per_chain, &row.chain, 0)).mark(row.seq, &row.hash); } } count += 1; } for (c, p) in &mut wm { if p.pre.len() > 16 || p.extras.len() > 16 { return Err(("cursor_capacity", "fleet audit chain progress exceeds cursor capacity; read individual chains with chain=".to_owned())); } let clear_late = p.late_until > 0 && p.contig >= p.late_until && p.pre.is_empty() && per_chain.get(c).and_then(|r| r.front()).is_none_or(|f| p.low <= f.seq); if clear_late { p.late_until = 0; } let has_contig = p.contig > 0; if has_contig { if let Some(r) = per_chain.get(c).and_then(|rows| rows.iter().find(|r| r.seq == p.contig)) { r.hash.get(..16).unwrap_or(&r.hash).clone_into(&mut p.head_hash); } } } wm.retain(|c, p| active_chains.contains(c) || !p.extras.is_empty() || p.late_until > 0 || per_chain.get(c).and_then(|r| r.back()).is_some_and(|b| p.contig < b.seq)); let end_ret = retired_tuple_upto(&per_chain, &active_chains, &wm, (next_ts, &next_ch, next_seq)); let cur_end_ret = retired_tuple_upto(&per_chain, &active_chains, &wm, (cur_ts, &cur_ch, cur_seq)); let next_ret = if ret_left { fmt_retired_replay(ret_is_late, ret_pos.as_ref(), &ret_start) } else if replaying_ret && cur_end_ret != ret_start { more = true; fmt_retired_replay(true, None, &cur_end_ret) } else { fmt_retired_sig(&end_ret) }; (multi, retained, quote(&encode_k2_cursor(&sign_key, &fp, &format!("fa.{next_ts}.{next_seq}.{}.{next_ret}.{}", hex_str(&next_ch), encode_wm(&wm)))?)) } }; if late_count > 0 { let view = if is_fleet { "fleet" } else { "chain" }; if let Some(h) = crate::metrics::registry().handle(busbar_plugin_sdk::export::FAMILY_COUNTER, "busbar_audit_late_rows_served_total", &[("view", view)]) { h.count_add(late_count as u64); } } let page = format!(r#"{{"items":[{items}],"next_cursor":{next},"returned_from":{},"returned_to":{},"retained_from":{},"retained_to":{},"chains":[{}],"retention_limit":"{ROWS_MAX}","semantics":"keyset","complete":{},"late":{},"late_rows":"{late_count}","overflow":{overflow},"missing":{missing},"truncated":{more}}}"#, text(first), text(last), text(retained.0), text(retained.1), chain_spans.join(","), !descending && !more && !(is_fleet && fleet_multi), late_count > 0); Ok((page, count, descending)) }
    }
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod journal_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stored_row_fails_closed_on_corrupt_key_json_hash_or_link() {
        let spec = AdminRow {
            action: "key.create",
            resource: "key:1",
            outcome: "applied",
            actor: "admin",
            ..AdminRow::default()
        };
        let (r1, h1) = build_row("admin".into(), 1, GENESIS, &spec, 1_000);
        let (r2, h2) = build_row("admin".into(), 2, &h1, &spec, 2_000);
        let (k1, v1) = (1u64.to_be_bytes(), encode_stored_row(&r1).expect("enc1"));
        let (k2, v2) = (2u64.to_be_bytes(), encode_stored_row(&r2).expect("enc2"));
        let (p1, ph1) = parse_stored_row("admin", &k1, &v1, GENESIS).expect("valid row 1");
        assert_eq!((p1.seq, ph1.as_str()), (1, h1.as_str()));
        assert!(
            parse_stored_row("other", &k1, &v1, GENESIS).is_err(),
            "cross-chain namespace mismatch must fail closed"
        );
        let (p2, ph2) = parse_stored_row("admin", &k2, &v2, &ph1).expect("valid row 2");
        assert_eq!((p2.seq, ph2.as_str()), (2, h2.as_str()));

        assert!(
            parse_stored_row("admin", &[1, 2, 3], &v1, GENESIS).is_err(),
            "short key"
        );
        assert!(
            parse_stored_row("admin", &k1, b"{bad-json", GENESIS).is_err(),
            "bad json"
        );
        assert!(
            parse_stored_row(
                "admin",
                &k1,
                br#"{"chain":"admin","action":"a","resource":"r"}"#,
                GENESIS
            )
            .is_err(),
            "missing text"
        );
        assert!(
            parse_stored_row(
                "admin",
                &k1,
                br#"{"chain":"admin","action":"a","resource":"r","text":"{\"seq\":1,\"prev_hash\":\"\",\"hash\":\"abcd\""}"#,
                GENESIS
            )
            .is_err(),
            "short non-64-hex hash"
        );
        assert!(
            parse_stored_row("admin", &k2, &v2, GENESIS).is_err(),
            "broken prev_hash link"
        );
        let tampered = Row {
            text: r1.text.replace("key:1", "key:9"),
            ..r1
        };
        let tv = encode_stored_row(&tampered).expect("enc tampered");
        assert!(
            parse_stored_row("admin", &k1, &tv, GENESIS).is_err(),
            "tampered body hash mismatch"
        );
        let mv = encode_stored_row(&Row {
            action: "group.delete".into(),
            ..r2
        })
        .expect("enc meta");
        assert!(
            parse_stored_row("admin", &k2, &mv, &ph1).is_err(),
            "outer metadata mismatch must fail closed"
        );
        assert!(
            parse_stored_row("admin", &k2, &v1, GENESIS).is_err(),
            "seq mismatch"
        );
        let typed = AdminRow {
            data: r#"{"b":2,"a":1}"#,
            message: "minted",
            ..spec
        };
        let (rt, ht) = build_row("admin".into(), 3, &h2, &typed, 3_000);
        assert!(rt.text.contains(r#""scheme":4"#) && rt.text.contains(r#""data":{"a":1,"b":2}"#));
        let vt = encode_stored_row(&rt).expect("enc typed");
        assert_eq!(
            parse_stored_row("admin", &3u64.to_be_bytes(), &vt, &ph2)
                .expect("valid scheme 4")
                .1,
            ht
        );
        // Tampering data, message, typed fields, unknown keys, or duplicate keys must fail closed.
        for bad_text in [
            rt.text.replace(r#""a":1"#, r#""a":9"#),
            rt.text
                .replace(r#""message":"minted""#, r#""message":"forged""#),
            rt.text
                .replace(r#""sections_changed":[]"#, r#""sections_changed":[123]"#),
            rt.text.replace(
                r#""sections_changed":[]"#,
                r#""sections_changed":[123],"sections_changed":[]"#,
            ),
            rt.text.replace(
                r#""sections_changed":[]"#,
                r#""\u0073ections_changed":[123],"sections_changed":[]"#,
            ),
            rt.text
                .replace(r#""data":{"a":1,"b":2}"#, r#""data":{"a":9,"a":1,"b":2}"#),
            rt.text
                .replace(r#""request_id":null"#, r#""request_id":123"#),
            rt.text
                .replace(r#""unconditional":null"#, r#""unconditional":"yes""#),
            rt.text.replace(
                r#""data":{"a":1,"b":2}"#,
                r#""data":{"a":1,"b":2},"evil":1"#,
            ),
        ] {
            let bv = encode_stored_row(&Row {
                text: bad_text,
                ..rt.clone()
            })
            .expect("enc bad");
            assert!(
                parse_stored_row("admin", &3u64.to_be_bytes(), &bv, &ph2).is_err(),
                "tampered data/message/dup-key must fail closed"
            );
        }
        // try_admin_typed rejects non-object JSON data; pre-upgrade non-object data still verifies on replay.
        let ledger = Ledger::new(Vec::new(), Vec::new());
        assert!(ledger
            .try_admin_typed(&AdminRow {
                data: "[1,2]",
                ..spec
            })
            .is_err());
        let (arr_row, arr_hash) = build_row(
            "admin".into(),
            3,
            &h2,
            &AdminRow {
                data: "[1,2]",
                ..spec
            },
            3_000,
        );
        let arr_v = encode_stored_row(&arr_row).expect("enc arr");
        assert_eq!(
            parse_stored_row("admin", &3u64.to_be_bytes(), &arr_v, &ph2)
                .expect("pre-upgrade non-object data replays")
                .1,
            arr_hash
        );
        // Duplicate key in outer stored envelope must fail closed.
        let dup_outer = String::from_utf8(vt.clone()).expect("utf8").replacen(
            r#""action":"#,
            r#""action":"forged","action":"#,
            1,
        );
        assert!(
            parse_stored_row("admin", &3u64.to_be_bytes(), dup_outer.as_bytes(), &ph2).is_err()
        );
        // Depth-128 data (129 with row envelope) is rejected on write; depth-127 succeeds and replays.
        let deep = |n: usize| format!(r#"{{"a":{}{}}}"#, "[".repeat(n), "]".repeat(n));
        assert!(ledger
            .try_admin_typed(&AdminRow {
                data: &deep(127),
                ..spec
            })
            .is_err());
        let ok_data = deep(126);
        assert!(ledger
            .try_admin_typed(&AdminRow {
                data: &ok_data,
                ..spec
            })
            .is_ok());
        let (d_row, d_hash) = build_row(
            "admin".into(),
            3,
            &h2,
            &AdminRow {
                data: &ok_data,
                ..spec
            },
            3_000,
        );
        let d_v = encode_stored_row(&d_row).expect("enc deep");
        assert_eq!(
            parse_stored_row("admin", &3u64.to_be_bytes(), &d_v, &ph2)
                .expect("depth-127 data replays cleanly")
                .1,
            d_hash
        );
        // Legacy scheme-1 JSON-prefix row replays cleanly and fails closed if tampered.
        let legacy_pre = r#"{"chain":"admin","seq":1,"ts":1,"at_ms":1000,"action":"key.create","resource":"key:1","outcome":"applied","principal":"admin","prev_hash":"","scheme":1,"config_generation":null,"sections_changed":[],"request_id":null,"client_request_id":null,"idempotency_key":null,"operation_id":null,"trace_id":null,"kind":null,"instance":null,"severity":"info","message":"","unconditional":null,"data":{}"#;
        let legacy_hash = sha256_hex(legacy_pre.as_bytes());
        let legacy_row = Row {
            seq: 1,
            at_ms: 1000,
            hash: legacy_hash.clone(),
            chain: "admin".into(),
            action: "key.create".into(),
            resource: "key:1".into(),
            severity: "info".into(),
            kind: String::new(),
            instance: String::new(),
            text: format!(r#"{legacy_pre},"hash":"{legacy_hash}""#),
        };
        let lv = encode_stored_row(&legacy_row).expect("enc legacy");
        assert_eq!(
            parse_stored_row("admin", &k1, &lv, GENESIS)
                .expect("legacy r3 row")
                .1,
            legacy_hash
        );
        let bad_lv = encode_stored_row(&Row {
            text: legacy_row.text.replace(r#""data":{}"#, r#""data":{"x":1}"#),
            ..legacy_row
        })
        .expect("enc bad legacy");
        assert!(parse_stored_row("admin", &k1, &bad_lv, GENESIS).is_err());
        // Documented Scheme 1 pipe-delimited row also verifies.
        let s1_hash = sha256_hex(b"|1|1|key.create|key:1|applied|admin");
        let s1_v = encode_stored_row(&Row {
            seq: 1,
            at_ms: 1000,
            hash: s1_hash.clone(),
            chain: "admin".into(),
            action: "key.create".into(),
            resource: "key:1".into(),
            severity: "info".into(),
            kind: String::new(),
            instance: String::new(),
            text: format!(r#"{legacy_pre},"hash":"{s1_hash}""#),
        })
        .expect("enc s1");
        assert_eq!(
            parse_stored_row("admin", &k1, &s1_v, GENESIS)
                .expect("scheme 1 row")
                .1,
            s1_hash
        );
    }

    #[test]
    fn audit_and_audit_from_percent_decode_filter_values() {
        let ledger = Ledger::default();
        ledger.admin("key.create", "key:1", "applied", "admin");
        ledger.admin("key.delete", "key:2", "applied", "admin");

        let page = ledger
            .audit("resource=key%3A1")
            .expect("percent-encoded resource query");
        assert!(page.contains(r#""resource":"key:1""#), "{page}");
        assert!(!page.contains(r#""resource":"key:2""#), "{page}");

        let streamed = ledger
            .audit_from("resource=key%3A1", 0, 10)
            .expect("audit_from");
        assert_eq!(streamed.len(), 1);
        assert!(streamed[0].2.contains(r#""resource":"key:1""#));

        let by_action = ledger
            .audit("action=key%2Ecreate&chain=adm%69n")
            .expect("encoded action and chain");
        assert!(by_action.contains(r#""resource":"key:1""#), "{by_action}");
        assert!(!by_action.contains(r#""resource":"key:2""#), "{by_action}");

        let stream_action = ledger
            .audit_from("action=key%2Ecreate&chain=adm%69n", 0, 10)
            .expect("audit_from");
        assert_eq!(stream_action.len(), 1);

        let wrong_chain = ledger
            .audit("action=key%2Ecreate&chain=other%2Dchain")
            .expect("wrong chain");
        assert!(wrong_chain.contains(r#""items":[]"#), "{wrong_chain}");
        assert!(ledger
            .audit_from("action=key%2Ecreate&chain=other%2Dchain", 0, 10)
            .expect("audit_from")
            .is_empty());

        let missing = ledger.audit("resource=key%3A999").expect("empty");
        assert!(missing.contains(r#""items":[]"#), "{missing}");
        assert!(ledger
            .audit_from("resource=key%3A999", 0, 10)
            .expect("audit_from")
            .is_empty());
    }

    #[test]
    fn try_admin_typed_async_releases_rows_lock_during_io_and_recovers_cas_conflict() {
        let (store, held) = crate::journal::fixture::store("journal-async-cas");
        let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
        ledger
            .attach_journal_store(Arc::clone(&store))
            .expect("attach");
        let (arrived, go) = lock(&held).hold();
        let l2 = Arc::clone(&ledger);
        let t = std::thread::spawn(move || {
            crate::journal::fixture::run(l2.try_admin_typed_async(&AdminRow {
                action: "egress.insecure_transport_refused",
                resource: "provider:alpha",
                outcome: "rejected",
                actor: "kernel",
                ..AdminRow::default()
            }))
        });
        arrived.recv().expect("commit reached store");
        assert!(
            ledger.journal.core.rows.try_lock().is_ok(),
            "journal.rows mutex must not be held across store I/O"
        );
        assert!(
            ledger.audit_from("", 0, 10).expect("audit_from").is_empty(),
            "uncommitted row must not be exposed before CAS commit completes"
        );
        go.send(()).expect("release commit");
        t.join().expect("join").expect("row 1 committed");
        assert_eq!(ledger.audit_from("", 0, 10).expect("audit_from").len(), 1);

        // Simulate a peer node committing seq 2 directly to the shared Store so our local journal hits CAS conflict.
        let prev_hash = ledger.journal.rows().2.clone();
        let (peer_row, _) = build_row(
            "admin".into(),
            2,
            &prev_hash,
            &AdminRow {
                action: "key.create",
                resource: "key:peer",
                outcome: "applied",
                actor: "peer",
                ..AdminRow::default()
            },
            now_ms(),
        );
        let peer_bytes = encode_stored_row(&peer_row).expect("encode peer row");
        assert!(crate::journal::fixture::run(st::host_cas(
            &store,
            AUDIT_STORE_INSTANCE,
            "journal.v1.admin",
            &2u64.to_be_bytes(),
            None,
            &peer_bytes,
        ))
        .expect("peer cas"));

        crate::journal::fixture::run(ledger.try_admin_typed_async(&AdminRow {
            action: "egress.insecure_transport_refused",
            resource: "provider:beta",
            outcome: "rejected",
            actor: "kernel",
            ..AdminRow::default()
        }))
        .expect("async retry after peer conflict succeeds at seq 3");
        let rows = ledger.audit_from("", 0, 10).expect("audit_from");
        assert_eq!(rows.len(), 3);
        assert!(ledger.verify().contains(r#""ok":true"#));
    }

    #[test]
    fn audit_filters_comma_actions_severity_kind_instance_and_asc_cursor_and_200_default() {
        let ledger = Ledger::default();
        ledger.admin_typed(&AdminRow {
            action: "plane.a",
            resource: "r:1",
            outcome: "applied",
            actor: "k1",
            kind: Some("plane"),
            instance: Some("llm"),
            severity: Some("warning"),
            ..AdminRow::default()
        });
        ledger.admin_typed(&AdminRow {
            action: "group.create",
            resource: "r:2",
            outcome: "applied",
            actor: "k2",
            kind: Some("admin"),
            instance: Some("admin"),
            severity: Some("info"),
            ..AdminRow::default()
        });
        let multi = ledger
            .audit("action=plane.a,group.create")
            .expect("comma action");
        assert!(multi.contains("r:1") && multi.contains("r:2"), "{multi}");

        let filtered = ledger
            .audit("severity=warning&kind=plane&instance=llm")
            .expect("severity+kind+instance");
        assert!(
            filtered.contains("r:1") && !filtered.contains("r:2"),
            "{filtered}"
        );

        let asc = ledger.audit("order=asc&chain=admin").expect("asc");
        let cur = json::parse_value(asc.as_bytes())
            .expect("asc json")
            .get("next_cursor")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .expect("asc next_cursor");
        assert!(cur.starts_with("k2.audit."), "{cur}");
        let asc_empty = ledger
            .audit(&format!("order=asc&chain=admin&cursor={cur}"))
            .expect("asc empty");
        assert!(
            asc_empty.contains(&format!(r#""next_cursor":"{cur}""#)),
            "ascending empty page must retain next_cursor: {asc_empty}"
        );
        assert_eq!(
            ledger
                .audit(&format!("order=desc&chain=admin&cursor={cur}"))
                .unwrap_err()
                .0,
            "cursor_mismatch"
        );

        let bulk = Ledger::default();
        for i in 0..205 {
            bulk.admin("key.create", &format!("k:{i}"), "applied", "op");
        }
        let page = bulk.audit("").expect("default 200");
        assert_eq!(
            page.matches(r#""action":"key.create""#).count(),
            200,
            "default /audit limit must be 200"
        );
    }

    impl_one! {
    #[test]
    fn config_generation_seals_in_audit_row_and_retired_summary_detects_single_chain_loss() {
        // Applied config rows include decimal string config_generation covered by scheme-4 hash.
        let spec = AdminRow { action: "config.apply", resource: "/config/apply", outcome: "applied", actor: "op", config_generation: Some(42), ..AdminRow::default() }; let (row, hash) = build_row("admin".into(), 1, GENESIS, &spec, 5_000); assert!(row.text.contains(r#""config_generation":"42""#), "{}", row.text); let (got, _, _, _, _) = verify_row_body(&row.text, 1, Some(GENESIS), Some(("admin", "config.apply", "/config/apply"))) .expect("config_generation row verifies"); assert_eq!(got, hash); let tampered = row.text.replace(r#""config_generation":"42""#, r#""config_generation":"43""#);
        assert!(verify_row_body(&tampered, 1, Some(GENESIS), None).is_err(), "tampering config_generation must fail seal");
        // Bounded retired summary + disappearance walk sets missing=true and replays surviving retired chain.
        let (store, _held) = crate::journal::fixture::store("m13-retired-loss"); let ledger = Ledger::default(); ledger.set_cursor_keys(Some(&[[9u8; 32]])); ledger.attach_journal_store(Arc::clone(&store)).expect("attach"); for ch in ["ret-a", "ret-b"] { let (r, _) = build_row(ch.into(), 1, GENESIS, &spec, 1_000); let vb = encode_stored_row(&r).expect("enc"); let sch = format!("{AUDIT_STORE_SCHEMA}.{ch}"); assert!( st::host_cas_batch_sync(&store, &[ (AUDIT_STORE_INSTANCE, &sch, &1u64.to_be_bytes(), None, &vb), (AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, ch.as_bytes(), None, b"1"), ]).expect("seed retired"), "retired chain seed CAS must apply"
            ); } let p1 = ledger.audit("order=asc&limit=10").expect("walk 1"); let cur1 = json::parse_value(p1.as_bytes()).expect("p1").get("next_cursor").and_then(|v| v.as_str()).map(str::to_owned).expect("cur1"); assert!(parse_retired_summary("legacy-bad").is_none(), "malformed retired summary must fail closed");
        let sch_b = format!("{AUDIT_STORE_SCHEMA}.ret-b"); crate::journal::fixture::run(async { let sc = st::Scope::host_private(AUDIT_STORE_INSTANCE).expect("sc"); let out = store.commit(&[st::Op::Delete { scope: &sc, schema: &sch_b, key: &1u64.to_be_bytes() }]).await.expect("del"); assert_eq!(out, st::Outcome::Applied, "delete of ret-b row must apply"); }); let p2 = ledger.audit(&format!("order=asc&limit=10&cursor={cur1}")).expect("walk 2"); let d2 = json::parse_value(p2.as_bytes()).expect("d2"); assert_eq!(d2.get("missing").and_then(|v| v.as_bool()), Some(true), "losing 1 of 2 retired chains must set missing=true: {p2}");
        assert_eq!(d2.get("late").and_then(|v| v.as_bool()), Some(true), "surviving retired chain must be flagged late: {p2}"); let items2 = d2.get("items").and_then(|v| v.as_array()).expect("items2"); assert!(items2.iter().any(|r| r.get("chain").and_then(|v| v.as_str()) == Some("ret-a")), "items must replay ret-a: {p2}"); let cur2 = d2.get("next_cursor").and_then(|v| v.as_str()).expect("cur2"); let p3 = ledger.audit(&format!("order=asc&limit=10&cursor={cur2}")).expect("walk 3"); let d3 = json::parse_value(p3.as_bytes()).expect("d3");
        assert_eq!(d3.get("missing").and_then(|v| v.as_bool()), Some(false), "continuation after retired replay must settle: {p3}"); assert_eq!(d3.get("items").and_then(|v| v.as_array()).map(|a| a.len()), Some(0), "no duplicate replay after completion: {p3}"); }
    #[test]
    fn retained_prefix_removal_rescan_anchors_first_surviving_row_and_expires_old_cursor() { let (store, _held) = crate::journal::fixture::store("m28-prefix-prune"); let ledger = Ledger::default(); ledger.set_chain_name("pruned"); ledger.set_cursor_keys(Some(&[[11u8; 32]])); let spec = AdminRow { action: "key.create", resource: "key:k", outcome: "applied", actor: "admin", ..AdminRow::default() }; let (r1, h1) = build_row("pruned".into(), 1, GENESIS, &spec, 1_000); let (r2, h2) = build_row("pruned".into(), 2, &h1, &spec, 2_000); let (r3, _) = build_row("pruned".into(), 3, &h2, &spec, 3_000); let sch = format!("{AUDIT_STORE_SCHEMA}.pruned");
        for r in [&r1, &r2, &r3] { let vb = encode_stored_row(r).expect("enc"); assert!(st::host_cas_batch_sync(&store, &[(AUDIT_STORE_INSTANCE, &sch, &r.seq.to_be_bytes(), None, &vb)]).expect("seed")); } ledger.attach_journal_store(Arc::clone(&store)).expect("attach full");
        let p1 = ledger.audit_checked("chain=pruned&order=asc&limit=1").expect("page 1"); let cur_at_1 = json::parse_value(p1.as_bytes()).expect("p1 json").get("next_cursor").and_then(|v| v.as_str()).map(str::to_owned).expect("cur_at_1");
        crate::journal::fixture::run(async { let sc = st::Scope::host_private(AUDIT_STORE_INSTANCE).expect("sc"); let out = store.commit(&[ st::Op::Delete { scope: &sc, schema: &sch, key: &1u64.to_be_bytes() }, st::Op::Delete { scope: &sc, schema: &sch, key: &2u64.to_be_bytes() }, ]).await.expect("prune"); assert_eq!(out, st::Outcome::Applied); }); let ledger2 = Ledger::default(); ledger2.set_chain_name("pruned"); ledger2.set_cursor_keys(Some(&[[11u8; 32]])); ledger2.attach_journal_store(Arc::clone(&store)).expect("rescan with pruned prefix must anchor on seq 3");
        // Ordinary cursor at seq 1 must return cursor_expired with a k2.audit restart cursor.
        let (code, restart_cur) = ledger2.audit_checked(&format!("chain=pruned&order=asc&limit=10&cursor={cur_at_1}")).expect_err("must expire"); assert_eq!(code, "cursor_expired"); assert!(restart_cur.starts_with("k2.audit."), "expected k2 cursor, got {restart_cur}"); let resumed = ledger2.audit_checked(&format!("chain=pruned&order=asc&limit=10&cursor={restart_cur}")).expect("resume from oldest_available"); let rdoc = json::parse_value(resumed.as_bytes()).expect("rjson"); let ritems = rdoc.get("items").and_then(|v| v.as_array()).expect("ritems"); assert_eq!(ritems.len(), 1, "{resumed}");
        assert_eq!(ritems[0].get("seq").and_then(|v| v.as_u64()), Some(3)); }
    #[test]
    fn retired_loss_detects_deletion_even_when_bloom_filter_is_saturated() { let (store, _held) = crate::journal::fixture::store("m13-saturated-bloom"); let ledger = Ledger::default(); ledger.set_cursor_keys(Some(&[[13u8; 32]])); ledger.attach_journal_store(Arc::clone(&store)).expect("attach"); let spec = AdminRow { action: "key.create", resource: "key:r", outcome: "applied", actor: "op", ..AdminRow::default() }; for i in 0..300u32 { let ch = format!("ret-{i:03}"); let (r, _) = build_row(ch.clone(), 1, GENESIS, &spec, 1_000); let vb = encode_stored_row(&r).expect("enc"); let sch = format!("{AUDIT_STORE_SCHEMA}.{ch}");
            assert!(st::host_cas_batch_sync(&store, &[ (AUDIT_STORE_INSTANCE, &sch, &1u64.to_be_bytes(), None, &vb), (AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, ch.as_bytes(), None, b"1"), ]).expect("seed")); } let p1 = ledger.audit_checked("order=asc&limit=500").expect("walk 1"); let cur1 = json::parse_value(p1.as_bytes()).expect("p1").get("next_cursor").and_then(|v| v.as_str()).map(str::to_owned).expect("cur1");
        // Delete 1 of 300 retired chains and add 2 behind the cursor simultaneously (300 -> 301).
        let sch0 = format!("{AUDIT_STORE_SCHEMA}.ret-000"); crate::journal::fixture::run(async { let sc = st::Scope::host_private(AUDIT_STORE_INSTANCE).expect("sc"); assert_eq!(store.commit(&[st::Op::Delete { scope: &sc, schema: &sch0, key: &1u64.to_be_bytes() }]).await.expect("del"), st::Outcome::Applied); }); for extra in ["ret-add-a", "ret-add-b"] { let (r, _) = build_row(extra.to_owned(), 1, GENESIS, &spec, 900); let vb = encode_stored_row(&r).expect("enc"); let sch = format!("{AUDIT_STORE_SCHEMA}.{extra}"); assert!(st::host_cas_batch_sync(&store, &[ (AUDIT_STORE_INSTANCE, &sch, &1u64.to_be_bytes(), None, &vb),
                (AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, extra.as_bytes(), None, b"1"), ]).expect("seed extra")); } let p2 = ledger.audit_checked(&format!("order=asc&limit=10&cursor={cur1}")).expect("walk 2"); let d2 = json::parse_value(p2.as_bytes()).expect("d2"); assert_eq!(d2.get("missing").and_then(|v| v.as_bool()), Some(true), "mixed delete+add behind cursor must set missing=true: {p2}"); }
    #[test]
    fn active_fleet_cursor_delivers_replacement_row_at_watermark_as_late() { let (store, _held) = crate::journal::fixture::store("m30-active-replacement"); let ledger = Ledger::default(); ledger.set_cursor_keys(Some(&[[15u8; 32]])); ledger.attach_journal_store(Arc::clone(&store)).expect("attach"); let spec_a = AdminRow { action: "key.create", resource: "key:orig", outcome: "applied", actor: "op", ..AdminRow::default() }; let spec_b = AdminRow { action: "key.create", resource: "key:replaced", outcome: "applied", actor: "op", ..AdminRow::default() }; let (r1, h1) = build_row("act".into(), 1, GENESIS, &spec_a, 1_000);
        let (r2a, _) = build_row("act".into(), 2, &h1, &spec_a, 2_000); let (r2b, _) = build_row("act".into(), 2, &h1, &spec_b, 2_000); let sch = format!("{AUDIT_STORE_SCHEMA}.act");
        // Register active lease for chain `act` in boot roster.
        let claim = super::super::restart::Assignment { id: 1, epoch: 1, writer: [7u8; 16] }.bytes(); let mut wkey = b"writer:".to_vec(); wkey.extend_from_slice(&1u64.to_be_bytes()); wkey.extend_from_slice(&[7u8; 16]); let wval = super::super::restart::lease([7u8; 16], u64::MAX); for r in [&r1, &r2a] { let vb = encode_stored_row(r).expect("enc"); assert!(st::host_cas_batch_sync(&store, &[(AUDIT_STORE_INSTANCE, &sch, &r.seq.to_be_bytes(), None, &vb)]).expect("seed")); } assert!(st::host_cas_batch_sync(&store, &[ (AUDIT_STORE_INSTANCE, AUDIT_CHAINS_SCHEMA, b"act", None, b"1"), (BOOT_NODE_INSTANCE, BOOT_NODE_SCHEMA, b"claim:act", None, &claim),
            (BOOT_NODE_INSTANCE, BOOT_NODE_SCHEMA, &wkey, None, &wval), ]).expect("register active")); let p1 = ledger.audit_checked("order=asc&limit=10").expect("walk 1"); assert!(p1.contains("key:orig"), "{p1}"); let cur1 = json::parse_value(p1.as_bytes()).expect("p1").get("next_cursor").and_then(|v| v.as_str()).map(str::to_owned).expect("cur1");
        // Replace seq 2 in Store with an internally valid different row (same prev_hash h1).
        let vb2 = encode_stored_row(&r2b).expect("enc r2b"); crate::journal::fixture::run(async { let sc = st::Scope::host_private(AUDIT_STORE_INSTANCE).expect("sc"); assert_eq!(store.commit(&[st::Op::Put { scope: &sc, schema: &sch, key: &2u64.to_be_bytes(), value: &vb2 }]).await.expect("put"), st::Outcome::Applied); }); let p2 = ledger.audit_checked(&format!("order=asc&limit=10&cursor={cur1}")).expect("walk 2"); let d2 = json::parse_value(p2.as_bytes()).expect("d2"); assert_eq!(d2.get("late").and_then(|v| v.as_bool()), Some(true), "replacement row at watermark must be delivered as late: {p2}");
        assert!(p2.contains("key:replaced"), "replacement row content must appear: {p2}"); }
    #[test]
    fn concurrent_audit_wait_does_not_deadlock_active_plane_drain_on_local_set() { let ledger = Arc::new(Ledger::default()); let finished = Arc::new(AtomicBool::new(false)); let deadlocked = Arc::new(AtomicBool::new(false)); let l_watch = Arc::clone(&ledger); let done_watch = Arc::clone(&finished); let dl_watch = Arc::clone(&deadlocked); let watchdog = std::thread::spawn(move || { for _ in 0..200 { if done_watch.load(Ordering::Acquire) { return; } std::thread::sleep(std::time::Duration::from_millis(10)); } if !done_watch.load(Ordering::Acquire) { dl_watch.store(true, Ordering::Release); { let mut q = lock(&l_watch.plane_audit.0); q.active_drains = 0; q.in_flight_rows = 0; } l_watch.plane_audit.2.store(0, Ordering::Release); l_watch.plane_audit.1.notify_all(); } }); let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("rt"); let local = tokio::task::LocalSet::new(); local.block_on(&rt, async { let l_drain = Arc::clone(&ledger); let l_read = Arc::clone(&ledger); let (started_tx, started_rx) = tokio::sync::oneshot::channel(); let (release_tx, release_rx) = tokio::sync::oneshot::channel(); let drain_task = tokio::task::spawn_local(async move { let _guard = super::super::PlaneDrainGuard { queue: &l_drain.plane_audit, rows: vec![("applied", "plane.test".into(), "res:1".into(), "sys".into(), "req-1".into(), "llm".into(), 1)], done: 1 }; { let mut q = lock(&l_drain.plane_audit.0); q.active_drains += 1; q.in_flight_rows += 1; } l_drain.plane_audit.2.fetch_add(1, Ordering::AcqRel); let _ = started_tx.send(()); let _ = release_rx.await; }); started_rx.await.expect("drain active"); let read_task = tokio::task::spawn_local(async move { l_read.audit_wait("chain=admin&order=asc&limit=10", 0).await }); tokio::time::sleep(std::time::Duration::from_millis(30)).await; let _ = release_tx.send(()); drain_task.await.expect("drain join"); assert!(read_task.await.expect("read join").is_ok()); finished.store(true, Ordering::Release); }); let _ = watchdog.join(); assert!(!deadlocked.load(Ordering::Acquire), "audit_wait must not deadlock LocalSet while active_drains > 0"); }
    #[test]
    fn concurrent_audit_checked_async_does_not_deadlock_active_plane_drain_on_local_set() { let ledger = Arc::new(Ledger::default()); let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("rt"); let local = tokio::task::LocalSet::new(); local.block_on(&rt, async { let l_drain = Arc::clone(&ledger); let l_read = Arc::clone(&ledger); let (started_tx, started_rx) = tokio::sync::oneshot::channel(); let (release_tx, release_rx) = tokio::sync::oneshot::channel(); let drain_task = tokio::task::spawn_local(async move { let _guard = super::super::PlaneDrainGuard { queue: &l_drain.plane_audit, rows: vec![("applied", "plane.test".into(), "res:1".into(), "sys".into(), "req-1".into(), "llm".into(), 1)], done: 1 }; { let mut q = lock(&l_drain.plane_audit.0); q.active_drains += 1; q.in_flight_rows += 1; } l_drain.plane_audit.2.fetch_add(1, Ordering::AcqRel); let _ = started_tx.send(()); let _ = release_rx.await; }); started_rx.await.expect("drain active"); let read_task = tokio::task::spawn_local(async move { tokio::time::timeout(std::time::Duration::from_secs(2), l_read.audit_checked_async("limit=10")).await.expect("audit_checked_async must not deadlock LocalSet") }); tokio::time::sleep(std::time::Duration::from_millis(30)).await; let _ = release_tx.send(()); drain_task.await.expect("drain join"); assert!(read_task.await.expect("read join").is_ok()); }); }
    }

    #[test]
    fn cancelled_stable_retry_append_does_not_duplicate_durable_row() {
        let (store, held) = crate::journal::fixture::store("cancelled-stable-retry");
        let ledger = Arc::new(Ledger::new(Vec::new(), Vec::new()));
        ledger.attach_journal_store(store).expect("attach");
        let (arrived, go) = lock(&held).hold();
        let op_id = ledger.next_audit_op_id();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("rt");
        let l2 = Arc::clone(&ledger);
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
        let t = std::thread::spawn(move || {
            rt.block_on(async move {
                let row = AdminRow {
                    action: "tools/call",
                    resource: "echo",
                    outcome: "applied",
                    actor: "plane",
                    ..AdminRow::default()
                };
                tokio::select! {
                    _ = l2.append(&row, Some(op_id)) => {}
                    _ = cancel_rx => {}
                }
            });
        });
        arrived.recv().expect("commit reached store");
        cancel_tx.send(()).expect("cancel caller");
        t.join().expect("caller exited");
        go.send(()).expect("release store commit");
        let row = AdminRow {
            action: "tools/call",
            resource: "echo",
            outcome: "applied",
            actor: "plane",
            ..AdminRow::default()
        };
        crate::journal::fixture::run(ledger.append(&row, Some(op_id))).expect("retry succeeds");
        assert_eq!(
            ledger.audit_from("", 0, 10).expect("audit_from").len(),
            1,
            "cancelled stable-retry append must not duplicate durable audit row"
        );
    }

    #[test]
    fn commit_staged_in_no_store_mode_reseals_on_concurrent_append() {
        let ledger = Ledger::default();
        let staged = ledger
            .prepare_audit_with("key.create", "key:staged", "op", None)
            .expect("stage");
        ledger.admin("key.update", "key:concurrent", "applied", "op");
        staged.commit();
        let page = ledger.audit("order=asc").expect("audit");
        assert!(page.contains("key:concurrent"), "{page}");
        assert!(
            page.contains("key:staged"),
            "staged row must not be dropped in no-store mode on concurrent append: {page}"
        );
        let verified = ledger.verify();
        assert!(
            verified.contains(r#""ok":true"#),
            "resealed chain must verify cleanly: {verified}"
        );
    }

    #[test]
    fn panicked_journal_worker_closes_and_drains_queue_so_callers_never_hang() {
        let ledger = Ledger::default();
        let q = ledger.journal.queue().expect("queue");
        let done = Arc::clone(&lock(&ledger.journal.worker).as_ref().expect("worker").done);
        ledger.journal.rows().1 = u64::MAX;
        let row = AdminRow {
            action: "key.create",
            resource: "key:panic",
            outcome: "applied",
            actor: "op",
            ..AdminRow::default()
        };
        let (tx1, rx1) = std::sync::mpsc::sync_channel(1);
        q.push_sync(JournalCmd::Append(Box::new(JournalReq {
            row: OwnedAdminRow::from_ref(&row),
            logical_id: None,
            reply: JournalReply::Sync(tx1),
        })))
        .expect("push 1");
        let _ = rx1.recv_timeout(std::time::Duration::from_secs(2));
        {
            let mut g = lock(&done.0);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !*g {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                assert!(!left.is_zero(), "worker should have exited after panic");
                g = done
                    .1
                    .wait_timeout(g, left)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
            }
        }
        let (tx2, rx2) = std::sync::mpsc::sync_channel(1);
        let pushed = q.push_sync(JournalCmd::Append(Box::new(JournalReq {
            row: OwnedAdminRow::from_ref(&row),
            logical_id: None,
            reply: JournalReply::Sync(tx2),
        })));
        assert!(
            pushed.is_err(),
            "queue must be closed after worker panic so callers fail immediately instead of hanging"
        );
        assert!(
            matches!(
                rx2.recv_timeout(std::time::Duration::from_millis(200)),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
            ),
            "rejected caller channel must not stay open"
        );
    }

    #[test]
    fn pending_batch_recovery_does_not_persist_stale_predecessor_after_peer_supersedes_first_row() {
        let (store, _held) = crate::journal::fixture::store("journal-pending-batch-pred");
        let ledger = Ledger::default();
        ledger
            .journal
            .attach_store(Arc::clone(&store))
            .expect("attach");
        let chain = ledger.journal.chain_name();
        let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}");
        let r1 = AdminRow {
            action: "key.create",
            resource: "key:r1",
            outcome: "applied",
            actor: "op",
            ..AdminRow::default()
        };
        let r2 = AdminRow {
            action: "key.create",
            resource: "key:r2",
            outcome: "applied",
            actor: "op",
            ..AdminRow::default()
        };
        let peer = AdminRow {
            action: "key.create",
            resource: "key:peer",
            outcome: "applied",
            actor: "peer",
            ..AdminRow::default()
        };
        let (row1, hash1) = build_row(chain.clone(), 1, GENESIS, &r1, 1000);
        let (row2, hash2) = build_row(chain.clone(), 2, &hash1, &r2, 1000);
        let (peer_row, _) = build_row(chain.clone(), 1, GENESIS, &peer, 1000);
        let bytes1 = encode_stored_row(&row1).expect("enc1");
        let bytes2 = encode_stored_row(&row2).expect("enc2");
        let peer_bytes = encode_stored_row(&peer_row).expect("enc peer");
        // Peer occupies seq 1 while both staged batch rows remain in pending_writes.
        assert!(st::host_cas_batch_sync(
            &store,
            &[(
                AUDIT_STORE_INSTANCE,
                schema.as_str(),
                &1u64.to_be_bytes(),
                None,
                peer_bytes.as_slice(),
            )],
        )
        .expect("peer write"));
        {
            let mut pw = lock(&ledger.journal.core.pending_writes);
            pw.insert(
                10,
                PendingWrite {
                    at_ms: 1000,
                    prev_seq: 0,
                    prev_hash: GENESIS.to_owned(),
                    schema: schema.clone(),
                    key: 1u64.to_be_bytes(),
                    bytes: bytes1,
                    row: row1,
                    hash: hash1.clone(),
                    stable_retry: true,
                },
            );
            pw.insert(
                11,
                PendingWrite {
                    at_ms: 1000,
                    prev_seq: 1,
                    prev_hash: hash1,
                    schema: schema.clone(),
                    key: 2u64.to_be_bytes(),
                    bytes: bytes2,
                    row: row2,
                    hash: hash2,
                    stable_retry: true,
                },
            );
        }
        // Appending a new row (or retrying op 11) must NOT write the stale-predecessor seq 2 row!
        let r3 = AdminRow {
            action: "key.create",
            resource: "key:r3",
            outcome: "applied",
            actor: "op",
            ..AdminRow::default()
        };
        let (seq, _, _) =
            crate::journal::fixture::run(ledger.journal.core.append_serialized(&r3, Some(11)))
                .expect("append after superseded batch");
        assert_eq!(
            seq, 2,
            "resynced append must chain cleanly at seq 2 after peer"
        );
        // Verify full durable chain replays cleanly from Store without hash mismatch!
        let replayed = Ledger::default();
        replayed
            .journal
            .attach_store(Arc::clone(&store))
            .expect("durable chain must replay cleanly with valid predecessor hashes");
        assert!(replayed.verify().contains(r#""ok":true"#));
    }

    // Lists `chain` in `store` with `n` linked rows and no live lease, as a retired node leaves it.
    fn seed_retired(store: &Arc<CoreStore>, chain: &str, n: u64) {
        let spec = Ledger::admin_row("key.create", "key:k", "applied", "op");
        let schema = format!("{AUDIT_STORE_SCHEMA}.{chain}");
        let (mut prev, mut seeded) = (GENESIS.to_owned(), Vec::new());
        for seq in 1..=n {
            let (row, hash) = build_row(chain.to_owned(), seq, &prev, &spec, 1_000);
            let bytes = encode_stored_row(&row).expect("encode");
            seeded.push((seq.to_be_bytes(), bytes));
            prev = hash;
        }
        for chunk in seeded.chunks(64) {
            let mut writes: Vec<st::HostCasWrite<'_>> = Vec::new();
            for (key, row) in chunk {
                writes.push((AUDIT_STORE_INSTANCE, &schema, key, None, row));
            }
            assert!(st::host_cas_batch_sync(store, &writes).expect("seed rows"));
        }
        register_chain_sync(store, chain).expect("list chain");
    }

    fn cursor_of(page: &str) -> String {
        json::parse_value(page.as_bytes())
            .expect("page json")
            .get("next_cursor")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .expect("next_cursor")
    }

    #[test]
    fn chain_reads_share_rows_instead_of_copying_them() {
        let ledger = Ledger::default();
        ledger.admin("key.create", "key:1", "applied", "op");
        let first = ledger.journal.load_chain_rows("admin").expect("first");
        let again = ledger.journal.load_chain_rows("admin").expect("again");
        assert_eq!(
            first[0].text.as_ptr(),
            again[0].text.as_ptr(),
            "a chain read must share each row, not copy its text"
        );
    }

    #[test]
    fn async_audit_reads_reuse_the_cached_remote_chain() {
        let (store, held) = crate::journal::fixture::store("fix1-async-page-cache");
        let ledger = Ledger::default();
        ledger
            .attach_journal_store(Arc::clone(&store))
            .expect("attach");
        seed_retired(&store, "peer", 3);
        let scans = || {
            let before = lock(&held).first_page_scans;
            let read = ledger.audit_checked_async("chain=peer&order=asc");
            let page = crate::journal::fixture::run(read).expect("page");
            assert_eq!(page.matches(r#""action":"key.create""#).count(), 3);
            lock(&held).first_page_scans - before
        };
        let (cold, warm) = (scans(), scans());
        assert!(
            warm < cold,
            "a read inside the cache window must not rescan the chain: {cold} then {warm}"
        );
    }

    #[test]
    fn fleet_asc_page_over_512_retired_rows_returns_a_resumable_cursor() {
        let (store, _held) = crate::journal::fixture::store("fix1-retired-capacity");
        let ledger = Ledger::default();
        ledger.set_cursor_keys(Some(&[[17u8; 32]]));
        ledger
            .attach_journal_store(Arc::clone(&store))
            .expect("attach");
        seed_retired(&store, "retired", 600);
        let page = ledger
            .audit_checked("order=asc&limit=1000")
            .expect("600 retired rows must page");
        assert_eq!(page.matches(r#""action":"key.create""#).count(), 600);
        let cursor = cursor_of(&page);
        let resumed = ledger
            .audit_checked(&format!("order=asc&limit=1000&cursor={cursor}"))
            .expect("resume");
        assert!(resumed.contains(r#""items":[]"#), "{resumed}");
        assert!(resumed.contains(r#""late_rows":"0""#), "{resumed}");
        assert!(resumed.contains(r#""missing":false"#), "{resumed}");
    }

    #[test]
    fn front_eviction_behind_a_single_chain_cursor_is_not_a_changed_prefix() {
        let ledger = Ledger::default();
        for i in 0..5 {
            ledger.admin("key.create", &format!("key:{i}"), "applied", "op");
        }
        let page = ledger
            .audit_checked("chain=admin&order=asc")
            .expect("page 1");
        let cursor = cursor_of(&page);
        assert!(ledger.journal.rows().0.pop_front().is_some());
        ledger.admin("key.update", "key:new", "applied", "op");
        let resumed = ledger
            .audit_checked(&format!("chain=admin&order=asc&cursor={cursor}"))
            .expect("resume");
        assert!(resumed.contains(r#""missing":false"#), "{resumed}");
        assert!(resumed.contains(r#""late_rows":"0""#), "{resumed}");
        assert!(!resumed.contains("key.create"), "{resumed}");
        assert_eq!(resumed.matches(r#""action":"key.update""#).count(), 1);
    }
}
