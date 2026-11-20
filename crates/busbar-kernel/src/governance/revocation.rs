// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! In-memory revocations with bounded native asynchronous refresh. Authentication
//! reads only the cached set. One Tokio task refreshes coherent canonical identity
//! state when stale; failures retain the previous confirmed cache and success stamp.
//! Attempt and success clocks remain separate, including during wall-clock rewind.
//! A stale set is noticed at a revoked check and, once a window, by the host's refresher
//! ([`crate::refresh`]), so a node that serves no request still re-reads a peer's revokes.

use crate::diagnostics::{diag_warn, REVOCATION_RESYNC_FAILED, REVOCATION_RESYNC_OUTSTANDING};
use busbar_contract::records::VirtualKey;
use foldhash::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use super::REVOCATION_SYNC_TTL_SECS;

/// The live cuts of each subject, each with its watch id.
type Watchers = HashMap<Box<str>, Vec<Watcher>>;

pub(crate) struct RevocationSync {
    /// This sync itself, for the refresher's call (it hands `&self`; a refresh needs the `Arc`).
    me: Weak<RevocationSync>,
    /// The runtime this sync was built on: the refresher's threads run outside it.
    runtime: Option<tokio::runtime::Handle>,
    native: NativeRefresh,

    set: RwLock<HashSet<String>>,

    synced_at: AtomicU64,

    /// The kernel's monotonic clock when this sync was built (`store::monotonic_ns`): a tick is
    /// the milliseconds since it.
    origin_ns: u64,
    synced_tick: AtomicU64,

    attempted: Mutex<Attempt>,

    inflight: AtomicBool,

    /// The live connections that carry a request admitted on a subject, by subject: what a
    /// revocation of that subject ends ([`RevocationSync::watch`]), and what a publication of
    /// that subject's key row ends when the row no longer stands for the row the request was
    /// admitted on ([`RevocationSync::cut_lapsed`]). An entry lives as long as the
    /// [`RevocationWatch`] that made it.
    watchers: Mutex<Watchers>,
    next_watch: AtomicU64,
}

/// One live request on a subject's list: its watch id, its connection's cut, and the stored key
/// row it was admitted on (`None` for a subject that is no stored row: only its revocation cuts).
type Watcher = (u64, Weak<RevocationCut>, Option<Arc<VirtualKey>>);

/// Why a connection was cut: the key a live request was admitted on was revoked, or its row, as
/// published, no longer stands for the row the request was admitted on, or its admitted standing
/// reached its expiry. Every cut ends the connection as revoked (`CR_REVOKED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutReason {
    /// The subject entered the revocation list.
    Revoked,
    /// The key row was published disabled.
    Disabled,
    /// The key row was published with another token generation (the key was rotated).
    Rotated,
    /// The key row was deleted.
    Deleted,
    /// The admitted key's expiry (its row's `expires_at`, or the expiry of the core-signed token
    /// that admitted it) passed.
    Expired,
}

impl CutReason {
    /// The reason as the engine's log line names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Disabled => "disabled",
            Self::Rotated => "rotated",
            Self::Deleted => "deleted",
            Self::Expired => "expired",
        }
    }
}

/// One connection's revocation cut: fired once, with the subject and the reason that ended it,
/// when a credential or grant any of its live requests was admitted on is revoked, disabled,
/// rotated, deleted or expires. The connection's supervisor waits on it and ends the connection
/// with `CR_REVOKED`.
#[derive(Default)]
pub struct RevocationCut {
    revoked: OnceLock<(Box<str>, CutReason)>,
    fired: tokio::sync::Notify,
    /// The admitted expiries of the live watches that carry one: (watch id, deadline, subject).
    /// Empty (no allocation) until a request admitted on an expiring key is watched; an entry
    /// goes with its watch.
    expiries: Mutex<Expiries>,
}

/// The admitted expiries of one connection's live watches, ordered by deadline with a lookup by
/// watch id, so the earliest is read, and one removed, without a scan.
#[derive(Default)]
struct Expiries {
    /// (deadline, watch id) to subject: the first entry is the earliest deadline.
    by_deadline: std::collections::BTreeMap<(Instant, u64), Arc<str>>,
    /// Watch id to its deadline.
    by_id: std::collections::BTreeMap<u64, Instant>,
}

impl RevocationCut {
    fn fire(&self, subject: &str, why: CutReason) {
        if self.revoked.set((subject.into(), why)).is_ok() {
            // A permit is stored when nobody waits yet: the supervisor's next wait returns.
            self.fired.notify_one();
        }
    }

    /// Carry watch `id`'s admitted expiry `until` (Unix seconds) as a deadline on the monotonic
    /// clock, from ONE reading taken here at admission: no timer per request polls the key. An
    /// expiry already passed cuts at once.
    fn expire_at(&self, id: u64, subject: &str, until: u64) {
        let stamp = crate::store::Stamp::now();
        let Some(left) = until
            .checked_mul(1_000_000_000)
            .and_then(|until_ns| until_ns.checked_sub(stamp.wall_ns))
            .filter(|left| *left > 0)
        else {
            self.fire(subject, CutReason::Expired);
            return;
        };
        let Some(at) = busbar_contract::mono_instant::instant_at(stamp.mono_ns)
            .checked_add(Duration::from_nanos(left))
        else {
            // Beyond the clock's range: it never passes while this process runs.
            return;
        };
        let earlier = {
            let mut expiries = self.expiries.lock().unwrap_or_else(|e| e.into_inner());
            let earlier = match expiries.by_deadline.first_key_value() {
                Some(((held, _), _)) => at < *held,
                None => true,
            };
            expiries.by_deadline.insert((at, id), subject.into());
            expiries.by_id.insert(id, at);
            earlier
        };
        if earlier {
            // The supervisor's wait is re-armed for the earlier deadline.
            self.fired.notify_one();
        }
    }

    fn forget_expiry(&self, id: u64) {
        let mut expiries = self.expiries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = expiries.by_id.remove(&id) {
            expiries.by_deadline.remove(&(at, id));
        }
    }

    /// The subject whose revocation cut this connection, once one did.
    pub fn revoked_subject(&self) -> Option<&str> {
        self.revoked.get().map(|(subject, _)| &**subject)
    }

    /// Resolves once a cut ended this connection, with the subject and the reason. The earliest
    /// admitted expiry of a live request is waited on here, with the cut: when it passes the
    /// connection is cut as expired.
    pub async fn revoked(&self) -> (&str, CutReason) {
        loop {
            if let Some((subject, why)) = self.revoked.get() {
                return (&**subject, *why);
            }
            let next = self
                .expiries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .by_deadline
                .first_key_value()
                .map(|((at, _), subject)| (*at, Arc::clone(subject)));
            match next {
                None => self.fired.notified().await,
                Some((at, subject)) => {
                    tokio::select! {
                        () = self.fired.notified() => {}
                        () = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {
                            self.fire(&subject, CutReason::Expired);
                        }
                    }
                }
            }
        }
    }
}

/// A request's watch on the revocation of the subject it was admitted on. Dropping it (the
/// request ended, or was cancelled) takes the request off the subject's list and its expiry off
/// its connection's cut.
pub struct RevocationWatch {
    sync: Weak<RevocationSync>,
    cut: Weak<RevocationCut>,
    subject: Box<str>,
    id: u64,
}

impl Drop for RevocationWatch {
    fn drop(&mut self) {
        if let Some(cut) = self.cut.upgrade() {
            cut.forget_expiry(self.id);
        }
        let Some(sync) = self.sync.upgrade() else {
            return;
        };
        let mut watchers = sync.watchers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(listed) = watchers.get_mut(&self.subject) {
            listed.retain(|(id, _, _)| *id != self.id);
            if listed.is_empty() {
                watchers.remove(&self.subject);
            }
        }
    }
}

/// Whether the key row `published` (the cache's row for the subject now; `None` once deleted)
/// still stands for the row `admitted` a live request was admitted on: present, enabled, and of
/// the same token generation. A request a new admission would refuse does not go on.
fn lapse(published: Option<&VirtualKey>, admitted: &VirtualKey) -> Option<CutReason> {
    match published {
        None => Some(CutReason::Deleted),
        Some(row) if row.deleted_at.is_some() => Some(CutReason::Deleted),
        Some(row) if !row.enabled => Some(CutReason::Disabled),
        Some(row) if row.generation_hash != admitted.generation_hash => Some(CutReason::Rotated),
        Some(_) => None,
    }
}

struct NativeRefresh {
    core: Arc<crate::persistence::facade::CoreStore>,
    caches: Arc<RwLock<super::GovCaches>>,
    order: Arc<super::CacheOrder>,
}

struct Attempt {
    wall: u64,
    tick: u64,
}

struct RefreshFlight(Arc<RevocationSync>);

impl Drop for RefreshFlight {
    fn drop(&mut self) {
        self.0.inflight.store(false, Ordering::Release);
    }
}

impl RevocationSync {
    /// `now` and `origin_ns` are the builder's one reading: the wall clock in seconds and the
    /// kernel's monotonic clock in nanoseconds at the same instant.
    pub(super) fn native(
        core: Arc<crate::persistence::facade::CoreStore>,
        initial: HashSet<String>,
        now: u64,
        origin_ns: u64,
        caches: Arc<RwLock<super::GovCaches>>,
        order: Arc<super::CacheOrder>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            runtime: tokio::runtime::Handle::try_current().ok(),
            native: NativeRefresh {
                core,
                caches,
                order,
            },
            set: RwLock::new(initial),
            synced_at: AtomicU64::new(now),
            origin_ns,
            synced_tick: AtomicU64::new(0),
            attempted: Mutex::new(Attempt { wall: now, tick: 0 }),
            inflight: AtomicBool::new(false),
            watchers: Mutex::new(HashMap::default()),
            next_watch: AtomicU64::new(0),
        })
    }

    pub(crate) fn contains(&self, sub: &str) -> bool {
        self.set
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(sub)
    }

    /// Every revocation this node learns enters here: its own revoke or delete, and a peer's,
    /// read by the re-sync. The set is written first and released; then every live connection
    /// watching `sub` is cut. The work is the subject's own watchers, nothing else.
    pub(crate) fn insert(&self, sub: &str) {
        {
            let mut set = self.set.write().unwrap_or_else(|e| e.into_inner());
            crate::off_path::governance::state::revocation_insert(&mut set, sub);
        }
        let watching = self
            .watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sub);
        for (_, cut, _) in watching.into_iter().flatten() {
            if let Some(cut) = cut.upgrade() {
                cut.fire(sub, CutReason::Revoked);
            }
        }
    }

    /// The cache's row for `sub` as it stands now, and whether `sub` is a stored key row at all
    /// (a row, or the tombstone of one, holds a revision): a subject a role binding resolved is
    /// no stored row, and only its revocation cuts it. Read with no other lock held.
    fn published_row(&self, sub: &str) -> (bool, Option<Arc<VirtualKey>>) {
        let caches = self.native.caches.read().unwrap_or_else(|e| e.into_inner());
        (
            caches.key_revisions.contains_key(sub),
            caches.by_id.get(sub).cloned(),
        )
    }

    /// Every key-row publication enters here once the cache holds the published row (the
    /// operator's disable, rotate or delete on this node, and a peer's, read by the re-sync): each
    /// live connection whose request was admitted on `sub` is cut when the row as published no
    /// longer stands for the row that request was admitted on. The row is read before the list,
    /// never with it held; [`Self::watch`] lists a request before it reads the row, so a change
    /// between a request's admission and its watch is never missed.
    pub(crate) fn cut_lapsed(&self, sub: &str) {
        let (stored, published) = self.published_row(sub);
        if !stored {
            return;
        }
        let mut watchers = self.watchers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(listed) = watchers.get_mut(sub) else {
            return;
        };
        listed.retain(|(_, cut, admitted)| {
            let Some(why) = admitted
                .as_deref()
                .and_then(|admitted| lapse(published.as_deref(), admitted))
            else {
                return true;
            };
            if let Some(cut) = cut.upgrade() {
                cut.fire(sub, why);
            }
            false
        });
        if listed.is_empty() {
            watchers.remove(sub);
        }
    }

    /// [`Self::cut_lapsed`] for every subject a live request watches: after the re-sync swapped
    /// in the store's rows, any of which a peer may have disabled, rotated or deleted.
    pub(crate) fn cut_all_lapsed(&self) {
        let watched: Vec<Box<str>> = self
            .watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        for sub in &watched {
            self.cut_lapsed(sub);
        }
    }

    /// Watch `sub` for `cut`: a request admitted on the stored key row `admitted` (when it is
    /// one), whose admitted standing ends at `until` (Unix seconds; `None` = no expiry). The watch
    /// is listed before the set and the row are read, and [`Self::insert`] and
    /// [`Self::cut_lapsed`] write theirs before they read the list, so a revocation or a lapse is
    /// never missed between a request's admission and its watch: one already made cuts at once.
    pub(crate) fn watch(
        &self,
        sub: &str,
        admitted: Option<&Arc<VirtualKey>>,
        until: Option<u64>,
        cut: &Arc<RevocationCut>,
    ) -> RevocationWatch {
        let id = self.next_watch.fetch_add(1, Ordering::Relaxed);
        {
            let mut watchers = self.watchers.lock().unwrap_or_else(|e| e.into_inner());
            watchers.entry(sub.into()).or_default().push((
                id,
                Arc::downgrade(cut),
                admitted.cloned(),
            ));
            if self.contains(sub) {
                cut.fire(sub, CutReason::Revoked);
            }
        }
        if let Some(admitted) = admitted {
            let (stored, published) = self.published_row(sub);
            if let Some(why) = stored
                .then(|| lapse(published.as_deref(), admitted))
                .flatten()
            {
                cut.fire(sub, why);
            }
        }
        if let Some(until) = until {
            cut.expire_at(id, sub, until);
        }
        RevocationWatch {
            sync: self.me.clone(),
            cut: Arc::downgrade(cut),
            subject: sub.into(),
            id,
        }
    }

    #[cfg(test)]
    pub(crate) fn synced_at(&self) -> u64 {
        self.synced_at.load(Ordering::Relaxed)
    }

    pub(crate) fn refresh_if_stale(self: &Arc<Self>, now: u64) {
        // Milliseconds on the monotonic clock since this sync was built, read at the check.
        let tick = crate::store::monotonic_ns().saturating_sub(self.origin_ns) / 1_000_000;
        self.refresh_if_stale_at(now, tick);
    }

    fn refresh_if_stale_at(self: &Arc<Self>, now: u64, tick: u64) {
        let ttl_ms = REVOCATION_SYNC_TTL_SECS * 1_000;
        let synced = self.synced_at.load(Ordering::Relaxed);
        let synced_tick = self.synced_tick.load(Ordering::Relaxed);
        if now
            .checked_sub(synced)
            .is_some_and(|age| age < REVOCATION_SYNC_TTL_SECS)
            && tick.saturating_sub(synced_tick) < ttl_ms
        {
            return;
        }
        {
            let mut attempted = self.attempted.lock().unwrap_or_else(|p| p.into_inner());
            let wall_due = now
                .checked_sub(attempted.wall)
                .is_some_and(|age| age >= REVOCATION_SYNC_TTL_SECS);
            if !wall_due && tick.saturating_sub(attempted.tick) < ttl_ms {
                return;
            }

            *attempted = Attempt { wall: now, tick };
        }

        if self
            .inflight
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            diag_warn!(
                REVOCATION_RESYNC_OUTSTANDING,
                synced_age_secs = now.saturating_sub(self.synced_at.load(Ordering::Relaxed)),
                "revocation denylist re-sync is still outstanding from an earlier window; the \
                 store has not answered. Serving the last-known revocations - a peer's revoke may \
                 not be visible on this node until the store recovers."
            );
            return;
        }

        let flight = RefreshFlight(self.clone());
        if let Some(handle) = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime.clone())
        {
            handle.spawn(async move {
                let source = &flight.0.native;
                let result = super::state::identity_runtime::reload_native(
                    &source.core,
                    &source.caches,
                    &source.order,
                    &flight.0,
                )
                .await;
                match result {
                    Ok(()) => {
                        flight.0.synced_at.store(now, Ordering::Relaxed);
                        flight.0.synced_tick.store(tick, Ordering::Relaxed);
                    }
                    Err(error) => {
                        diag_warn!(REVOCATION_RESYNC_FAILED, error = %error,
                            "native identity re-sync failed; retaining confirmed caches");
                    }
                }
            });
        }
    }
}

/// THE IDLE NODE'S REFRESH: once a window the refresher makes the same stale check a revoked
/// check makes, at its own reading. Without it a node that serves no request never re-reads the
/// store, and its first request after a quiet spell is judged against the set it held before it.
impl crate::refresh::Refreshable for RevocationSync {
    fn refresh(&self, now: Instant) -> Instant {
        if let Some(sync) = self.me.upgrade() {
            sync.refresh_if_stale(crate::store::now());
        }
        now + Duration::from_secs(REVOCATION_SYNC_TTL_SECS)
    }
}

#[cfg(test)]
#[path = "tests/revocation_tests.rs"]
mod tests;
