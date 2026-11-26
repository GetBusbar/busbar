// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The durable push queue behind plane PUSH intents (IF §12.9).
//!
//! Layout. One host-private scope per (stamp name, configured instance name), schema `PUSHES`; one row per
//! queued push, keyed by a CoreStore operation id (unique, never the runtime instance id). A row's stored
//! value is `1 ‖ expires_at (u64 BE, UNIX s) ‖ next_at (u64 BE, UNIX ms) ‖ attempt (u32 BE) ‖ roots ‖ recs`,
//! `roots` = `0` (the public roots) or `1 ‖ sha256 (32) ‖ count (u16 BE) ‖ (len (u32 BE) ‖ DER)*` (the operator CA
//! the push was pinned to, [`trust::pinned`], resolved when it was queued), `recs` the PUSH tail as the plane wrote
//! it (nested H_METHOD, PUSH_URL, PAIR*, BODY) without its `PUSH_TRUST`, copied and owned by core. Version 1
//! (VERSIONS-ARE-155-PLUS-ONE: push rows are born in 1.6.0) is the only version read: the development builds'
//! rows never reach this build (a store such a build wrote is refused at boot by its manifest namespace).
//!
//! Delivery. [`StorePushQueue::deliver_due`] runs from the instance's delivery worker ([`worker::run`]) with the
//! live instance of that name as Caller and hands each due row to the [`ConnectorPushSink`]: the connector's
//! fetch, whose guard judges every new connection (§12.1), so a URL accepted at set time that later resolves
//! internal is refused at delivery. A failed attempt asks `RetryPolicy(PlanePush)`; its wait is kept to the
//! millisecond; Stop or a passed `ttl_s` drops the row and names it for the audit. [`StorePushQueue::forget`]
//! drops every row of an instance name no longer configured. A queued push wakes that name's worker
//! ([`StorePushQueue::waker`]); nothing polls.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use busbar_plugin_abi::fail::CallError;
use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_plugin_abi::plane::tag as plane;
use busbar_plugin_abi::plane::{PUSH_DELIVERED, PUSH_EXPIRED, PUSH_FAILED, PUSH_REFUSED};
use busbar_plugin_abi::records::Records;
use busbar_ports::binder::{ConfigBinder, TrustAnchor};
use tokio::sync::Notify;

use busbar_contract::Secret;

use crate::persistence::facade::CoreStore;
use crate::persistence::scoped::{self, Expected, Mutation, Predicate, Request, ScopedStore};
use crate::plugin_records::store::{denied, expiry, label, live, operation, InDoubt};
use crate::plugin_records::RecordsDenied;
use crate::retry::{PortError, Retry, RetryPolicy, RetrySite};

mod fetch;
pub mod held;
pub mod outcome;
pub mod trust;
pub mod worker;
pub use fetch::ConnectorPushSink;

/// The queued pushes.
pub(crate) const PUSHES: &str = "busbar.plane-push.v1";

/// The largest PUSH tail core queues.
pub const MAX_PUSH: usize = crate::plugin_records::MAX_VALUE;

/// The longest a push is kept (the record horizon, §12.5).
pub(crate) const MAX_PUSH_TTL_S: u64 = crate::plugin_records::MAX_TTL_S;

/// The most rows one [`StorePushQueue::deliver_due`] round attempts.
pub const ROUND: usize = 64;

/// The stored row version this build writes, the only one it reads (module docs).
const VERSION: u8 = 1;
/// The fixed head of a row: version, expires_at, next_at, attempt.
const HEAD: usize = 1 + 8 + 8 + 4;

/// Why a row left the queue undelivered (the caller audits `plane_push_dropped` with it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// `ttl_s` passed.
    Expired,
    /// `RetryPolicy(PlanePush)` answered Stop after a transient failure (a transport error, a 5xx or a 429): its
    /// last attempt failed.
    GaveUp,
    /// The delivery was refused (the destination guard, the callback's certificate, a 4xx or a redirect): never
    /// retried.
    Refused,
    /// No instance of that name is configured any more.
    Unconfigured,
}

/// One delivery round's facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Round {
    pub delivered: u32,
    pub retried: u32,
    pub dropped: Vec<Dropped>,
    /// One entry for every row this round removed, delivered or dropped: what the caller audits and hands back to
    /// the plane ([`outcome`]).
    pub finished: Vec<outcome::Finished>,
}

impl Round {
    /// `row` left the queue with `outcome`, under the plane's own reference for it.
    fn finish(&mut self, row: &Row, outcome: u32) {
        self.finished.push(outcome::Finished {
            reference: outcome::reference(&row.recs),
            outcome,
        });
    }
}

/// A failure the receiver might not repeat (the sink's classification): what `RetryPolicy(PlanePush)` retries.
fn is_transient(err: &PortError) -> bool {
    matches!(
        err,
        PortError::Failed { .. } | PortError::Call(CallError::Deadline)
    )
}

/// The push queue over CoreStore. One per process, shared (`Arc`) by the plane adapter and the delivery workers.
pub struct StorePushQueue {
    store: Arc<CoreStore>,
    /// UNIX milliseconds: the local retry schedule (`next_at`), a hint each node keeps for itself.
    clock: fn() -> u64,
    policy: Arc<dyn RetryPolicy>,
    in_doubt: InDoubt,
    /// Resolves the `PUSH_TRUST` handle a plane names ([`trust::pinned`]); `None` = no plane can name one, and a
    /// tail that does is refused.
    binder: Option<Arc<dyn ConfigBinder>>,
    /// Each configured name's delivery worker, by scope label: the one an enqueue wakes. Held weakly, so a
    /// worker that ends takes its entry's value with it.
    wakers: Mutex<HashMap<String, Weak<Notify>>>,
    /// The held push targets (DATA-PUSH-HELD-TARGET, [`held`]).
    held: held::Custody,
}

impl StorePushQueue {
    #[must_use]
    pub fn new(store: Arc<CoreStore>, policy: Arc<dyn RetryPolicy>) -> Self {
        Self::with_clock(store, policy, crate::store::now_ms)
    }

    /// `clock` supplies UNIX milliseconds for retry scheduling. The store supplies time for every push's TTL.
    #[must_use]
    pub fn with_clock(
        store: Arc<CoreStore>,
        policy: Arc<dyn RetryPolicy>,
        clock: fn() -> u64,
    ) -> Self {
        Self {
            in_doubt: InDoubt::new(Arc::clone(&store)),
            store,
            clock,
            policy,
            binder: None,
            wakers: Mutex::new(HashMap::new()),
            held: held::Custody::new(),
        }
    }

    /// The binder a plane's `PUSH_TRUST` handle is resolved through, for the instance that states it.
    #[must_use]
    pub fn with_binder(mut self, binder: Arc<dyn ConfigBinder>) -> Self {
        self.binder = Some(binder);
        self
    }

    /// Attempt every row of `who` that is due, at most [`ROUND`].
    pub async fn deliver_due(
        &self,
        who: &Caller<'_>,
        sink: &ConnectorPushSink,
    ) -> Result<Round, RecordsDenied> {
        self.deliver_round(who, sink).await
    }

    /// The instance name is no longer configured: every row of it is dropped. Answers how many.
    pub async fn forget(&self, who: &Caller<'_>) -> Result<u32, RecordsDenied> {
        self.forget_all(who).await
    }

    /// Rows queued for `who`.
    pub async fn queued(&self, who: &Caller<'_>) -> Result<u32, RecordsDenied> {
        Ok(u32::try_from(self.rows(who).await?.len()).unwrap_or(u32::MAX))
    }

    /// How long until `who`'s queue next needs a round: the earliest row's retry time or expiry, from one clock
    /// reading (zero = now). `None`: nothing is queued, and only an enqueue ([`Self::waker`]) brings work.
    pub async fn next_due(&self, who: &Caller<'_>) -> Result<Option<Duration>, RecordsDenied> {
        let rows = self.rows(who).await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let now = (self.clock)();
        let shared = self.ttl_now().await?;
        // An expiry is on the shared clock: as a local instant, `now` plus the time left on it.
        let earliest = rows
            .iter()
            .map(|row| match row.expires_at {
                0 => row.next_at,
                expires_at => row.next_at.min(
                    now.saturating_add(expires_at.saturating_sub(shared).saturating_mul(1000)),
                ),
            })
            .min();
        Ok(earliest.map(|at| Duration::from_millis(at.saturating_sub(now))))
    }

    /// The signal an enqueue for `who`'s configured name raises: its delivery worker waits on it. One per name
    /// while a worker holds it; a second call while it is held answers the same one.
    pub fn waker(&self, who: &Caller<'_>) -> Arc<Notify> {
        let mut wakers = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        wakers.retain(|_, held| held.strong_count() > 0);
        let key = label(who);
        if let Some(held) = wakers.get(&key).and_then(Weak::upgrade) {
            return held;
        }
        let made = Arc::new(Notify::new());
        wakers.insert(key, Arc::downgrade(&made));
        made
    }

    /// Wake `who`'s worker, if one waits: a stored permit, so a worker busy with a round runs another.
    fn wake(&self, who: &Caller<'_>) {
        let held = self
            .wakers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&label(who))
            .and_then(Weak::upgrade);
        if let Some(held) = held {
            held.notify_one();
        }
    }
}

impl StorePushQueue {
    /// Queue one plane PUSH (arch lints section 3.1: the one queue is this concrete type). Durable (CoreStore,
    /// rows keyed by (who.plugin, who.name), never the runtime id), at-least-once, delivered through the
    /// connector's fetch with the live instance of that name as Caller (the connector's guard judges every new
    /// connection, section 12.1), retried via RetryPolicy(PlanePush), dropped and audited after ttl_s or when no
    /// instance of that name is configured. The plane learns nothing back. Round 16: a plane that must refuse a
    /// bad callback when the client sets it asks first with the JUDGE intent (section 8.6, 12.1 `PlaneJudge`);
    /// the delivery-time judge still applies to every attempt (DNS can change between the two). A stored push
    /// wakes that name's delivery worker and returns: the caller never waits on a delivery.
    pub fn enqueue<'a>(
        &'a self,
        who: &'a Caller<'_>,
        ttl_s: u64,
        recs: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(self.enqueue_one(who, ttl_s, recs))
    }
}

/// One stored row, decoded.
struct Row {
    key: Vec<u8>,
    raw: Secret<Vec<u8>>,
    /// UNIX seconds; `0` = none.
    expires_at: u64,
    /// UNIX milliseconds.
    next_at: u64,
    attempt: u32,
    /// The operator CA the push is pinned to; `None` = the public roots.
    pinned: Option<TrustAnchor>,
    recs: Vec<u8>,
}

/// The stored form (module docs).
fn envelope(
    expires_at: u64,
    next_at: u64,
    attempt: u32,
    pinned: Option<&TrustAnchor>,
    recs: &[u8],
) -> Secret<Vec<u8>> {
    let roots = pinned.map_or(1, |anchor| {
        1 + 32 + 2 + anchor.der.iter().map(|der| 4 + der.len()).sum::<usize>()
    });
    let mut out = Vec::with_capacity(HEAD + roots + recs.len());
    out.push(VERSION);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.extend_from_slice(&next_at.to_be_bytes());
    out.extend_from_slice(&attempt.to_be_bytes());
    put_roots(&mut out, pinned);
    out.extend_from_slice(recs);
    Secret::new(out)
}

/// A row's roots field (module docs), appended to `out`: the stored form [`roots`] reads.
fn put_roots(out: &mut Vec<u8>, pinned: Option<&TrustAnchor>) {
    match pinned {
        None => out.push(0),
        Some(anchor) => {
            out.push(1);
            out.extend_from_slice(&anchor.sha256);
            let count = u16::try_from(anchor.der.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&count.to_be_bytes());
            for der in anchor.der.iter().take(usize::from(count)) {
                let len = u32::try_from(der.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(der);
            }
        }
    }
}

/// Split `n` bytes off the front of `bytes`.
fn take<'b>(bytes: &mut &'b [u8], n: usize) -> Option<&'b [u8]> {
    if bytes.len() < n {
        return None;
    }
    let (head, rest) = bytes.split_at(n);
    *bytes = rest;
    Some(head)
}

/// A row's roots field, consumed from the front of `rest`.
fn roots(rest: &mut &[u8]) -> Option<Option<TrustAnchor>> {
    match take(rest, 1)? {
        [0] => Some(None),
        [1] => {
            let sha256: [u8; 32] = take(rest, 32)?.try_into().ok()?;
            let count = u16::from_be_bytes(take(rest, 2)?.try_into().ok()?);
            let mut der = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                let len = u32::from_be_bytes(take(rest, 4)?.try_into().ok()?);
                der.push(take(rest, usize::try_from(len).ok()?)?.to_vec());
            }
            Some(Some(TrustAnchor { der, sha256 }))
        }
        _ => None,
    }
}

fn decode(key: Vec<u8>, raw: Secret<Vec<u8>>) -> Option<Row> {
    let (expires_at, next_at, attempt, pinned, recs) = {
        let seal = crate::seal::lend();
        let bytes = raw.expose(&seal);
        let (&version, rest) = bytes.split_first()?;
        let mut rest = rest;
        let expires_at = u64::from_be_bytes(take(&mut rest, 8)?.try_into().ok()?);
        let next_at = u64::from_be_bytes(take(&mut rest, 8)?.try_into().ok()?);
        let attempt = u32::from_be_bytes(take(&mut rest, 4)?.try_into().ok()?);
        let (next_at, pinned) = match version {
            VERSION => (next_at, roots(&mut rest)?),
            _ => return None,
        };
        (expires_at, next_at, attempt, pinned, rest.to_vec())
    };
    Some(Row {
        key,
        raw,
        expires_at,
        next_at,
        attempt,
        pinned,
        recs,
    })
}

/// Whether `recs` names a `PUSH_TRUST` handle. Malformed records are left to the sink, which refuses them at
/// delivery without dialling ([`ConnectorPushSink::deliver_pinned`]).
fn names_trust(recs: &[u8]) -> bool {
    Records::new(recs).any(|rec| rec.is_ok_and(|rec| rec.tag == plane::PUSH_TRUST))
}

impl StorePushQueue {
    /// UNIX seconds on the clock a push's ttl is stamped and judged with: the store's, which every node that may
    /// deliver the row shares, so a node running fast never drops a live push and one running slow never
    /// delivers past its ttl.
    async fn ttl_now(&self) -> Result<u64, RecordsDenied> {
        scoped::store_now(&self.store).await.map_err(denied)
    }

    fn scoped(&self, who: &Caller<'_>) -> Result<ScopedStore, RecordsDenied> {
        ScopedStore::host_private(Arc::clone(&self.store), &label(who), [PUSHES.to_string()])
            .and_then(|records| self.in_doubt.bind(records))
            .map_err(denied)
    }

    async fn enqueue_one(
        &self,
        who: &Caller<'_>,
        ttl_s: u64,
        recs: &[u8],
    ) -> Result<(), RecordsDenied> {
        if recs.is_empty() {
            return Err(RecordsDenied::Invalid);
        }
        if recs.len() > MAX_PUSH {
            return Err(RecordsDenied::TooLarge);
        }
        // The CA a push names is resolved now, against the instance that names it; with no binder a push that
        // names one is refused, never delivered against the public roots instead.
        let kept;
        let (recs, pinned) = match &self.binder {
            Some(binder) => {
                let (tail, anchor) = trust::pinned(binder.as_ref(), who, recs)?;
                kept = tail;
                (kept.as_bytes(), anchor)
            }
            None if names_trust(recs) => return Err(RecordsDenied::Invalid),
            None => (recs, None),
        };
        let records = self.scoped(who)?;
        self.in_doubt.settle_one().await;
        let now = (self.clock)();
        let ttl = if ttl_s == 0 { MAX_PUSH_TTL_S } else { ttl_s };
        let key = self
            .store
            .next_id()
            .map_err(|_| RecordsDenied::Unavailable)?
            .operation;
        let value = envelope(
            expiry(self.ttl_now().await?, ttl),
            now,
            0,
            pinned.as_deref(),
            recs,
        );
        let first = records.put(PUSHES, &key, value).await;
        if self.in_doubt.decided(&records, first).await? {
            self.wake(who);
            Ok(())
        } else {
            Err(RecordsDenied::Unavailable)
        }
    }

    /// Every row of `who`'s scope, decoded; rows this owner never wrote are left alone.
    async fn rows(&self, who: &Caller<'_>) -> Result<Vec<Row>, RecordsDenied> {
        let records = self.scoped(who)?;
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let page = records
                .page(PUSHES, &[], cursor.as_ref())
                .await
                .map_err(denied)?;
            out.extend(
                page.rows
                    .into_iter()
                    .filter_map(|(key, raw)| decode(key, raw)),
            );
            match page.next {
                Some(next) => cursor = Some(next),
                None => return Ok(out),
            }
        }
    }

    /// Delete `row` under an exact predicate: true = this call removed it.
    async fn remove(&self, records: &ScopedStore, row: &Row) -> Result<bool, RecordsDenied> {
        let request = records
            .prepare_delete_exact(PUSHES, &row.key, row.raw.clone())
            .await
            .map_err(denied)?;
        let first = records.conditional_native(&request).await;
        self.in_doubt.decided(records, first).await
    }

    async fn deliver_round(
        &self,
        who: &Caller<'_>,
        sink: &ConnectorPushSink,
    ) -> Result<Round, RecordsDenied> {
        let records = self.scoped(who)?;
        self.in_doubt.settle_one().await;
        let now = (self.clock)();
        let shared = self.ttl_now().await?;
        let mut round = Round::default();
        let mut handled = 0;
        // Held pushes the DATA path took in memory join the durable queue first, in batched writes. Only an
        // instance whose plane declares held push has a table (made at assembly); any other drains nothing.
        let table = self.held_existing(who);
        if let Some(table) = &table {
            self.drain_held(who, table).await?;
        }
        for row in self.rows(who).await? {
            // A held row is counted on its table when it leaves, never one audit row or plane outcome per delivery.
            let held = held::is_held(&row.recs);
            if handled == ROUND {
                break;
            }
            if !live(row.expires_at, shared) {
                handled += 1;
                if self.remove(&records, &row).await? {
                    if held {
                        self.held_ended(table.as_deref(), PUSH_EXPIRED);
                    } else {
                        round.dropped.push(Dropped::Expired);
                        round.finish(&row, PUSH_EXPIRED);
                    }
                }
                continue;
            }
            if row.next_at > now {
                continue;
            }
            handled += 1;
            let attempted = match (held, table.as_deref()) {
                (true, Some(table)) => self.deliver_held(who, table, sink, &row.recs).await,
                // A held row of an instance that holds no targets now: its target is gone.
                (true, None) => Err(held::gone()),
                (false, _) => {
                    sink.deliver_pinned(who, &row.recs, row.pinned.as_ref())
                        .await
                }
            };
            match attempted {
                Ok(()) => {
                    if self.remove(&records, &row).await? {
                        round.delivered += 1;
                        if held {
                            self.held_ended(table.as_deref(), PUSH_DELIVERED);
                        } else {
                            round.finish(&row, PUSH_DELIVERED);
                        }
                    }
                }
                Err(err) => {
                    let attempt = row.attempt.saturating_add(1);
                    match self.policy.next(RetrySite::PlanePush, attempt, &err) {
                        Retry::Stop => {
                            if self.remove(&records, &row).await? {
                                let (dropped, outcome) = if is_transient(&err) {
                                    (Dropped::GaveUp, PUSH_FAILED)
                                } else {
                                    (Dropped::Refused, PUSH_REFUSED)
                                };
                                if held {
                                    self.held_ended(table.as_deref(), outcome);
                                } else {
                                    round.dropped.push(dropped);
                                    round.finish(&row, outcome);
                                }
                            }
                        }
                        Retry::After(wait) => {
                            // The wait is kept to the millisecond (rounded up, never shorter), from this
                            // round's one clock reading.
                            let ms = u64::try_from(wait.as_millis())
                                .unwrap_or(u64::MAX)
                                .saturating_add(u64::from(wait.subsec_nanos() % 1_000_000 > 0));
                            let value = envelope(
                                row.expires_at,
                                now.saturating_add(ms),
                                attempt,
                                row.pinned.as_ref(),
                                &row.recs,
                            );
                            // A removal or another worker may have settled this row while the
                            // connector was in flight. Retry only the version we delivered.
                            let request = Request {
                                op: operation(&self.store).await?,
                                predicates: vec![Predicate {
                                    schema: PUSHES.into(),
                                    key: row.key.clone(),
                                    expected: Expected::Exact(row.raw.clone()),
                                }],
                                mutations: vec![Mutation::Put {
                                    schema: PUSHES.into(),
                                    key: row.key.clone(),
                                    value,
                                }],
                            };
                            let first = records.conditional_native(&request).await;
                            if self.in_doubt.decided(&records, first).await? {
                                round.retried += 1;
                            }
                        }
                    }
                }
            }
        }
        Ok(round)
    }

    async fn forget_all(&self, who: &Caller<'_>) -> Result<u32, RecordsDenied> {
        let records = self.scoped(who)?;
        let mut dropped = 0;
        for row in self.rows(who).await? {
            let first = records.delete(PUSHES, &row.key).await;
            if self.in_doubt.decided(&records, first).await? {
                dropped += 1;
            }
        }
        Ok(dropped)
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
mod tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
mod fetch_tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
mod worker_tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
mod held_tests;
