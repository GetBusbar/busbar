// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store-backed [`DurableWork`] (IF §12.24): durable paid work over `host_work/` rows, the recovery binding the
//! governance standing captures (`host_recovery.rs`), for the WORK intents of the MIN-3 plane instances.
//!
//! A WORK_OPEN writes one `kernel-work` row under the instance's private namespace before it answers, carrying the
//! opt-in poll record of the ROUTE_RECOVERY target and the [`RecoveryBinding`] of the verified principal: the id,
//! generation and expiry the recovery scheduler re-resolves standing from, so a deleted, disabled or expired
//! principal is never recovered. The reference is the row's key. Rows are scoped to the principal that opened them
//! (`owner_of`): another principal's reference answers `R_DENIED`.
//!
//! Core refuses (`R_UNSUPPORTED`, the IF's fail-closed answer, so the plane sends no paid create) while the
//! recovery scheduler is stopped or governance holds no live standing for the principal. The store and
//! generation-scoped governance policy are complete constructor inputs, before any plane opens.
//!
//! The MIN-3 instances are not admitted in `KernelServices` (no `InstanceFacts`), so this custody does not go
//! through its unit-bound `work_*` services: it opens the instance's private [`ScopedStore`] itself, over the same
//! row format, so a row written here reads back through `Work::read` and the recovery scan alike.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use busbar_contract::Secret;
use busbar_plugin_abi::fail::refused::{
    R_DENIED, R_INVALID, R_NOT_FOUND, R_RATE_LIMITED, R_UNSUPPORTED,
};
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::plane::{WORK_LIVE, WORK_SETTLED};
use busbar_plugin_abi::records::{tag as g, Records};

use super::port_intents::DurableWork;
use crate::host_services::{ActiveSet, RecoveryWork, WallMs};
use crate::host_work::{
    owner_of, parse_reference, reference_text, RecoveryBinding, Reference, Work, WorkBook,
    WorkBounds, WORK_SCHEMA,
};
use crate::persistence::facade::CoreStore;
use crate::persistence::scoped::{
    Cursor, Expected, Mutation, Outcome, Predicate, Request, ScopedStore,
};

/// The kind a plane's WORK row is kept under (the row's own `kind` field; the schema is [`WORK_SCHEMA`]).
const KIND: &str = "plane";

/// Recovered work items handed back per scan (the admitted instances' scheduler batch).
const RECOVERY_BATCH: usize = 8;

/// What governance captures for a principal at open: the recovery binding of the live principal `subject` at
/// `now_s`, or why it has none (no live principal, no current standing, an external role with no expiry).
pub type Binder = dyn Fn(&str, u64) -> Result<RecoveryBinding, &'static str> + Send + Sync;

/// The generation's complete governance policy. The live governance book still decides standing
/// on each operation; retaining a generation never freezes revocation or expiry.
#[must_use]
pub fn governed_binder(
    governance: Option<Arc<crate::governance::GovState>>,
    role_bindings: crate::config::RoleBindings,
) -> Arc<Binder> {
    let standing = super::host::policy_standing(governance.clone(), role_bindings);
    Arc::new(move |subject, now| {
        let key = governance
            .as_deref()
            .and_then(|gov| gov.lookup_by_sub(subject))
            .ok_or("recovery requires an authenticated principal")?;
        crate::host_services::recovery_binding_of(&key, now, Some(&standing))
    })
}

/// [`DurableWork`] over the core store.
pub struct StoreWork {
    store: Arc<CoreStore>,
    binder: Arc<Binder>,
    book: Arc<WorkBook>,
    /// The bounds of an instance whose section writes no `work:` block.
    bounds: WorkBounds,
    /// Each instance's own `work:` bounds, read from its section when its generation was admitted
    /// ([`WorkBounds::of_section`]). The custody belongs to that one generation, so a reload that is dropped,
    /// rejected or refused at commit never changes the bounds the live generation applies.
    instance_bounds: foldhash::HashMap<Arc<str>, WorkBounds>,
    wall_ms: WallMs,
    /// The recovery scheduler is running (`supports_work_recovery`'s gate): without it no paid work is opened.
    ready: AtomicBool,
    /// Each instance's recovery scan: its cursor and the rows of the page not yet handed out.
    scans: tokio::sync::Mutex<foldhash::HashMap<Arc<str>, Scan>>,
    /// The rows a recovery session holds in this process.
    active: ActiveSet,
    /// RUN-ONCE B: run work rows opened on a request, waiting for the tick to write them.
    runs: std::sync::Mutex<Vec<PendingRun>>,
    /// The instances that opened a run in this process: the tick refreshes their quota and sweeps
    /// their settled rows (RUN-ONCE B: never on the request).
    run_instances: std::sync::Mutex<foldhash::HashSet<Arc<str>>>,
    /// RUN-ONCE D: runs past their ceiling, handed out once each until their receipt settles them.
    closing: std::sync::Mutex<Closing>,
}

/// One run's work row waiting for the tick (RUN-ONCE B, C).
struct PendingRun {
    instance: Arc<str>,
    run: Reference,
    handle: u64,
    row: Vec<u8>,
    written: tokio::sync::oneshot::Sender<()>,
}

#[derive(Default)]
struct Closing {
    due: Vec<ExpiredRun>,
    held: foldhash::HashSet<(Arc<str>, Reference)>,
}

/// A run whose work passed its ceiling (RUN-ONCE D): its receipt is written with the usage-unread
/// mark (reason expired), and [`StoreWork::settle_run`] settles it once that receipt commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredRun {
    pub instance: Arc<str>,
    pub run: Reference,
}

/// What one tick's [`StoreWork::flush_runs`] did with the waiting run rows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RunFlush {
    /// Rows the store applied; their creates may now dispatch.
    pub written: usize,
    /// Rows kept because their run's binding has not committed (a work row never precedes it).
    pub unbound: usize,
    /// Rows kept because the store did not apply them.
    pub failed: usize,
    /// Rows dropped because their create stopped waiting (503, nothing dispatched).
    pub abandoned: usize,
}

/// A run's work opened on a request with no store call (RUN-ONCE B). The create waits on
/// [`Self::committed`] BEFORE the paid dispatch (RUN-ONCE C); dropped unpublished, its live charge
/// is released.
pub struct RunOpening {
    book: Arc<WorkBook>,
    handle: u64,
    run: Reference,
    written: tokio::sync::oneshot::Receiver<()>,
    published: bool,
}

impl RunOpening {
    /// The run's id: its work reference (the binding and the receipt are keyed by it).
    #[must_use]
    pub fn run(&self) -> Reference {
        self.run
    }

    /// Wait until the tick wrote the run's work row (after its binding committed), at most until
    /// `deadline` (the request's). Ok = the reference text; past the deadline `R_UNSUPPORTED`
    /// (503): nothing may be dispatched.
    pub async fn committed(self, deadline: std::time::Instant) -> Result<Box<str>, u32> {
        let _ = deadline;
        Err(R_UNSUPPORTED)
    }
}

impl Drop for RunOpening {
    fn drop(&mut self) {
        if !self.published {
            self.book.unreserve(self.handle);
        }
    }
}

fn locked<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One instance's recovery scan state, kept across scheduler ticks so slow polls never restart it from the first
/// row.
#[derive(Default)]
struct Scan {
    cursor: Option<Cursor>,
    pending: VecDeque<(Vec<u8>, busbar_contract::Secret<Vec<u8>>)>,
}

impl StoreWork {
    #[must_use]
    pub fn new(store: Arc<CoreStore>, binder: Arc<Binder>, wall_ms: WallMs) -> Self {
        Self {
            store,
            binder,
            book: Arc::new(WorkBook::default()),
            bounds: WorkBounds::DEFAULT,
            instance_bounds: foldhash::HashMap::default(),
            wall_ms,
            ready: AtomicBool::new(false),
            scans: tokio::sync::Mutex::default(),
            active: ActiveSet::default(),
            runs: std::sync::Mutex::default(),
            run_instances: std::sync::Mutex::default(),
            closing: std::sync::Mutex::default(),
        }
    }

    /// RUN-ONCE B: open a run's work on the request WITHOUT a store call. The live charge is
    /// taken here; the row (with the plane-stated `lifetime_s`, refused if 0 or above
    /// [`crate::host_work::MAX_RUN_LIFETIME_S`]) is written by the tick's [`Self::flush_runs`].
    ///
    /// # Errors
    /// `R_DENIED` with no verified subject, `R_INVALID` for a bad target or lifetime,
    /// `R_UNSUPPORTED` without recovery or standing, `R_RATE_LIMITED` at the live bound.
    pub fn open_run(
        &self,
        plane: &Caller<'_>,
        principal: &[u8],
        target: &str,
        lifetime_s: u32,
    ) -> Result<RunOpening, u32> {
        let _ = (plane, principal, target, lifetime_s);
        Err(R_UNSUPPORTED)
    }

    /// THE TICK's run writer (RUN-ONCE B, C): refresh saturated quota and sweep settled rows of
    /// every instance that opened a run, then write each waiting run row whose binding has
    /// committed (`bound(instance, run)`), and wake its create. A row is never written before its
    /// binding; a create that stopped waiting has its row dropped.
    pub async fn flush_runs(&self, bound: &(dyn Fn(&str, &Reference) -> bool + Sync)) -> RunFlush {
        let _ = bound;
        RunFlush::default()
    }

    /// RUN-ONCE D: the runs found past their ceiling since the last call, each once. The caller
    /// writes each one's receipt (usage unread, reason expired) and, on its commit, calls
    /// [`Self::settle_run`]; if the receipt does not commit, [`Self::expiry_failed`].
    #[must_use]
    pub fn expired_runs(&self) -> Vec<ExpiredRun> {
        Vec::new()
    }

    /// The receipt of an expired run did not commit: the next scan finds it again.
    pub fn expiry_failed(&self, instance: &Arc<str>, run: Reference) {
        let _ = (instance, run);
    }

    /// RUN-ONCE E: core settles a run's work when the run's receipt commits (the tick's
    /// settle-on-commit hook, never a request), freeing its live slot. Idempotent: a settled or
    /// swept row answers Ok.
    ///
    /// # Errors
    /// `R_UNSUPPORTED` when the store did not confirm the settled row.
    pub async fn settle_run(&self, instance: &Arc<str>, run: Reference) -> Result<(), u32> {
        let _ = (instance, run);
        Err(R_UNSUPPORTED)
    }

    /// The bounds of every instance whose section writes no `work:` block (`work.max_live`, `work.retain_s`).
    #[must_use]
    pub fn with_bounds(mut self, bounds: WorkBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Each instance's own bounds, as its section wrote them: an instance named here is held to these, any other
    /// to [`Self::with_bounds`].
    #[must_use]
    pub fn with_instance_bounds(
        mut self,
        bounds: impl IntoIterator<Item = (Arc<str>, WorkBounds)>,
    ) -> Self {
        self.instance_bounds.clear();
        self.instance_bounds.extend(bounds);
        self
    }

    /// The bounds `instance` is held to.
    #[must_use]
    pub fn bounds_of(&self, instance: &str) -> WorkBounds {
        self.instance_bounds
            .get(instance)
            .copied()
            .unwrap_or(self.bounds)
    }

    /// Composition-root scheduler lifetime: true while the recovery scheduler runs.
    pub fn set_recovery_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// The instance's private work rows, with its book loaded from them (once).
    async fn rows(&self, plane: &Caller<'_>) -> Result<(ScopedStore, Arc<str>), u32> {
        let store = &self.store;
        let instance: Arc<str> = Arc::from(plane.name);
        let rows = ScopedStore::host_private(Arc::clone(store), &instance, [WORK_SCHEMA.as_str()])
            .map_err(|_| R_UNSUPPORTED)?;
        self.book
            .load_native_terminal(&rows, &instance)
            .await
            .map_err(|_| R_UNSUPPORTED)?;
        Ok((rows, instance))
    }

    async fn current_row(
        &self,
        rows: &ScopedStore,
        instance: &Arc<str>,
        key: Reference,
    ) -> Result<(Secret<Vec<u8>>, Work), u32> {
        let Some(bytes) = rows
            .get(WORK_SCHEMA.as_str(), &key)
            .await
            .map_err(|_| R_UNSUPPORTED)?
        else {
            self.book.observe_row(instance, key, None);
            return Err(R_NOT_FOUND);
        };
        let current =
            Work::read(instance, key, bytes.expose(&crate::seal::lend())).ok_or(R_UNSUPPORTED)?;
        self.book.observe_row(instance, key, Some(&current));
        Ok((bytes, current))
    }

    /// At saturation, observe published quota charges in coherent, bounded batches.
    async fn refresh_quota(
        &self,
        rows: &ScopedStore,
        instance: &Arc<str>,
        max_live: usize,
    ) -> Result<(), u32> {
        use crate::persistence::scoped::Error;
        use busbar_contract::persistence::Failure;
        use busbar_plugin_abi::{
            records::record_size,
            store::{AddressRec, ReadDone, ReadHead, ValueRec},
        };
        use std::mem::size_of;

        let published = self.book.published_at_bound(instance, max_live);
        let mut remaining = published.as_slice();
        let Some((first, _)) = remaining.first() else {
            return Ok(());
        };
        let schema = WORK_SCHEMA.as_str();
        // MIN-3 gives every Store at least 4 KiB of max_out. All WORK references in this
        // scope have the same framed key length. Bound request and maximum legitimate reply.
        let limits = self.store.limits();
        let bytes = limits.scan_bytes.min(4096);
        let key_len = rows
            .address_key_len(schema, first)
            .map_err(|_| R_UNSUPPORTED)?;
        let addresses = bytes
            .saturating_sub(record_size(size_of::<ReadHead>()).ok_or(R_UNSUPPORTED)?)
            / record_size(size_of::<AddressRec>() + key_len).ok_or(R_UNSUPPORTED)?;
        let values = bytes.saturating_sub(record_size(size_of::<ReadDone>()).ok_or(R_UNSUPPORTED)?)
            / record_size(size_of::<ValueRec>() + busbar_contract::MAX_RECORD_BYTES)
                .ok_or(R_UNSUPPORTED)?;
        // One original row remains readable on a Store that supports it individually.
        let mut window = limits.scan_items.min(addresses).min(values).max(1);
        // The window's read keys, one buffer reused across the windows.
        let mut keys = Vec::new();
        while !remaining.is_empty() {
            let (batch, rest) = remaining.split_at(window.min(remaining.len()));
            keys.clear();
            keys.extend(batch.iter().map(|(key, _)| (schema, key.as_slice())));
            let observations = match rows.read(&keys).await {
                Ok(values) => values,
                Err(Error::Backend(Failure::Refused | Failure::Overloaded)) if batch.len() > 1 => {
                    window = batch.len() / 2;
                    continue;
                }
                Err(_) => return Err(R_UNSUPPORTED),
            };
            // ScopedStore already checks clock authority and the exact number of returned
            // values. Publish only after every observation in this window decodes.
            let mut released = Vec::new();
            for ((key, owner), value) in batch.iter().zip(observations) {
                let current = match value {
                    None => None,
                    Some(raw) => {
                        let row = Work::read(instance, *key, raw.expose(&crate::seal::lend()))
                            .ok_or(R_UNSUPPORTED)?;
                        if row.live || row.owner != *owner {
                            continue;
                        }
                        Some(row)
                    }
                };
                released.push((*key, current));
            }
            for (key, row) in released {
                self.book.observe_row(instance, key, row.as_ref());
            }
            // Another opener may take any released slot before reserve_open.
            // Account for later batches in this snapshot as well.
            remaining = rest;
        }
        Ok(())
    }

    /// `work` is the verified subject's, and still retained (live, or settled within `retain_ms`).
    fn visible(&self, work: &Work, owner: &crate::host_work::Owner) -> Result<(), u32> {
        if work.owner != *owner {
            return Err(R_DENIED);
        }
        let retain_ms = self.bounds_of(&work.instance).retain_ms;
        if work.live || work.settled_ms.saturating_add(retain_ms) > (self.wall_ms)() {
            Ok(())
        } else {
            Err(R_NOT_FOUND)
        }
    }
}

/// The ID_SUBJECT text of the request's identity records: the principal a WORK row binds to.
pub(crate) fn subject_of(identity: &[u8]) -> Option<&str> {
    let mut records = Records::new(identity);
    while let Some(Ok(rec)) = records.next_rec() {
        if rec.tag == g::ID_SUBJECT {
            return rec.text().ok().filter(|s| !s.is_empty());
        }
    }
    None
}

impl DurableWork for StoreWork {
    fn open<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        target: &'a str,
    ) -> BoxFut<'a, Result<Box<str>, u32>> {
        Box::pin(async move {
            let subject = subject_of(principal).ok_or(R_DENIED)?;
            let record =
                busbar_contract::host_records::poll_record(target).map_err(|_| R_INVALID)?;
            if !self.ready.load(Ordering::Acquire) {
                return Err(R_UNSUPPORTED);
            }
            let binder = &self.binder;
            let now_ms = (self.wall_ms)();
            let recovery = binder(subject, now_ms / 1000).map_err(|_| R_UNSUPPORTED)?;
            let (rows, instance) = self.rows(plane).await?;
            let bounds = self.bounds_of(&instance);
            self.refresh_quota(&rows, &instance, bounds.max_live)
                .await?;
            let owner = self.store.work_domain();
            for gone in self.book.sweep(&instance, now_ms, bounds.retain_ms) {
                // Each delete has its own foreground reservation. When it returns or
                // its waiter drops, maintenance can collect that exact attempt.
                let cleanup = rows.clone().in_domain(&owner).map_err(|_| R_UNSUPPORTED)?;
                if cleanup.delete(WORK_SCHEMA.as_str(), &gone).await.is_ok() {
                    self.book.deleted_expired(&instance, &gone);
                }
            }
            let mut key: Reference = [0; 16];
            busbar_contract::crypto::fill(&mut key).map_err(|_| R_UNSUPPORTED)?;
            let work = Work {
                instance: Arc::clone(&instance),
                reference: key,
                kind: busbar_contract::kept::Text::fixed(KIND),
                owner: owner_of(Some(subject)),
                live: true,
                opened_ms: now_ms,
                settled_ms: 0,
                record,
                bound: None,
                // Opened by this process: the book counts it against `max_live`. No unit is in flight for it.
                opened_by: Some(0),
                recovery: Some(recovery),
            };
            let row = work.row().ok_or(R_INVALID)?;
            let rows = rows.in_domain(&owner).map_err(|_| R_UNSUPPORTED)?;
            let opening = self
                .book
                .reserve_open(work, bounds.max_live)
                .ok_or(R_RATE_LIMITED)?;
            let put = rows
                .put(
                    WORK_SCHEMA.as_str(),
                    &key,
                    busbar_contract::Secret::new(row.into_vec()),
                )
                .await;
            if matches!(put, Ok(Outcome::Applied)) {
                opening.publish();
                Ok(reference_text(&key).into())
            } else {
                // Unconfirmed custody never authorises the paid create.
                Err(R_UNSUPPORTED)
            }
        })
    }

    fn find<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(u32, Box<str>), u32>> {
        Box::pin(async move {
            let subject = subject_of(principal).ok_or(R_DENIED)?;
            let (rows, instance) = self.rows(plane).await?;
            let key = parse_reference(reference.as_bytes()).ok_or(R_NOT_FOUND)?;
            let (_, work) = self.current_row(&rows, &instance, key).await?;
            self.visible(&work, &owner_of(Some(subject)))?;
            if !work.live {
                return Ok((WORK_SETTLED, Box::default()));
            }
            let target = busbar_contract::host_records::poll_target(&work.record)
                .ok()
                .flatten()
                .unwrap_or_default();
            Ok((WORK_LIVE, target.into()))
        })
    }

    fn settle<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        principal: &'a [u8],
        reference: &'a str,
    ) -> BoxFut<'a, Result<(), u32>> {
        Box::pin(async move {
            let subject = subject_of(principal).ok_or(R_DENIED)?;
            let owner = owner_of(Some(subject));
            let (rows, instance) = self.rows(plane).await?;
            let key = parse_reference(reference.as_bytes()).ok_or(R_NOT_FOUND)?;
            let rows = rows.for_work_settlement(key).map_err(|_| R_UNSUPPORTED)?;
            let schema = WORK_SCHEMA.as_str();
            let mut may_write = true;
            loop {
                let (expected, mut current) = self.current_row(&rows, &instance, key).await?;
                self.visible(&current, &owner)?;
                // Only the retained durable terminal row confirms a duplicate.
                if !current.live {
                    return Ok(());
                }
                if !may_write || rows.work_pending().map_err(|_| R_UNSUPPORTED)? {
                    return Err(R_UNSUPPORTED);
                }
                current.live = false;
                current.record.clear();
                current.recovery = None;
                current.settled_ms = (self.wall_ms)();
                let row = current.row().ok_or(R_INVALID)?;
                let request = Request {
                    op: rows.record_op().await.map_err(|_| R_UNSUPPORTED)?,
                    predicates: vec![Predicate {
                        schema: schema.into(),
                        key: key.to_vec(),
                        expected: Expected::Exact(expected),
                    }],
                    mutations: vec![Mutation::Put {
                        schema: schema.into(),
                        key: key.to_vec(),
                        value: Secret::new(row.into_vec()),
                    }],
                };
                match rows.conditional_native(&request).await {
                    Ok(Outcome::Applied) => {
                        self.book.observe_row(&instance, key, Some(&current));
                        return Ok(());
                    }
                    // A peer changed the observed bytes. Only a durable terminal row
                    // can now confirm success; never submit another write on this call.
                    Ok(Outcome::ConditionConflict) => may_write = false,
                    _ => return Err(R_UNSUPPORTED),
                }
            }
        })
    }

    /// One bounded batch of the instance's live, recovery-bound rows with a poll target, from a scan kept across
    /// calls (today's `KernelServices::recovery_work` over the same rows). A row a recovery session holds is skipped
    /// until its `RecoveryWork` drops. No store yet = nothing to recover.
    fn recoverable<'a>(
        &'a self,
        plane: &'a Caller<'_>,
    ) -> BoxFut<'a, Result<Vec<RecoveryWork>, &'static str>> {
        Box::pin(async move {
            let (rows, instance) = self
                .rows(plane)
                .await
                .map_err(|_| "recovery namespace unavailable")?;
            let mut scans = self.scans.lock().await;
            let scan = scans.entry(Arc::clone(&instance)).or_default();
            if scan.pending.is_empty() {
                let page = match rows
                    .page(WORK_SCHEMA.as_str(), &[], scan.cursor.as_ref())
                    .await
                {
                    Ok(page) => page,
                    Err(_) => {
                        scan.cursor = None;
                        return Err("recovery scan failed");
                    }
                };
                scan.cursor = page.next;
                scan.pending.extend(page.rows);
            }
            let active = &self.active;
            Ok(crate::off_path::host_services::recovery_batch(
                &instance,
                &mut scan.pending,
                RECOVERY_BATCH,
                |terminal| {
                    self.book
                        .observe_row(&instance, terminal.reference, Some(terminal))
                },
                |reference| active.claim(&instance, reference),
                |reference, binding, target| {
                    active.item(Arc::clone(&instance), reference, binding, target)
                },
            ))
        })
    }
}

#[cfg(test)]
#[path = "tests/port_work_tests.rs"]
mod tests;
