// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! In-memory revocations with bounded native asynchronous refresh. Authentication
//! reads only the cached set. One Tokio task refreshes coherent canonical identity
//! state when stale; failures retain the previous confirmed cache and success stamp.
//! Attempt and success clocks remain separate, including during wall-clock rewind.
//! A stale set is noticed at a revoked check and, once a window, by the host's refresher
//! ([`crate::refresh`]), so a node that serves no request still re-reads a peer's revokes.

use crate::diagnostics::{diag_warn, REVOCATION_RESYNC_FAILED, REVOCATION_RESYNC_OUTSTANDING};
use crate::plane_driver::request_admission::AdmittedScope;
use busbar_contract::records::VirtualKey;
use foldhash::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use super::REVOCATION_SYNC_TTL_SECS;

/// The live cuts of each subject, by watch id: a watch is listed in id order and dropped by its id.
type Watchers = HashMap<Box<str>, std::collections::BTreeMap<u64, Watcher>>;

pub(crate) struct RevocationSync {
    /// This sync itself, for the refresher's call (it hands `&self`; a refresh needs the `Arc`).
    me: Weak<RevocationSync>,
    /// The runtime this sync was built on: the refresher's threads run outside it.
    runtime: Option<tokio::runtime::Handle>,
    native: NativeRefresh,

    pub(crate) set: RwLock<HashSet<String>>,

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
    pub(crate) watchers: Mutex<Watchers>,
    next_watch: AtomicU64,

    /// The revoked delegated-token ids (`dt_...`) not yet past their expiry: the revoked-token
    /// hook the delegate verify path consults ([`Self::delegate_revoked`]). Filled by this node's
    /// own revoke and by the identity snapshot refresh (`RevocationSync::insert_token`); an id
    /// leaves it once the expiry it states has passed (`RevocationSync::forget_expired_tokens`).
    pub(crate) revoked_tokens: RwLock<HashSet<String>>,
}

/// Whether the snapshot refresh fills [`RevocationSync`]'s revoked-token set. While it is `false` no
/// route that mints a delegated token may be mounted: a test fails if one is.
pub const REVOKED_TOKENS_SOURCED: bool = true;

/// How long past the expiry a revoked-token id states its store entry is kept before the sweep
/// deletes it: one revocation refresh window. The delegate verifier allows no clock skew
/// (`DelegateKeyset::verify` refuses `exp <= now`), so a node whose clock runs behind the sweeping
/// node's by up to one window still reads the entry while it would admit the token.
pub(crate) const REVOKED_TOKEN_SWEEP_GRACE_SECS: u64 = REVOCATION_SYNC_TTL_SECS;

/// One live request on a subject's list (keyed by its watch id): its connection's cut, the stored
/// key row it was admitted on (`None` for a subject that is no stored row: only its revocation
/// cuts), and the scope it was admitted on once its plane resolved it
/// ([`RevocationWatch::hold_scope`]; `None` before that, and for a request routed on no walk).
type Watcher = (
    Weak<RevocationCut>,
    Option<Arc<VirtualKey>>,
    Option<AdmittedScope>,
);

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
    /// The key row was published bound to another group (or to none): the request was admitted,
    /// and charges, on a group chain the key no longer stands on.
    Regrouped,
    /// The key row was published without the grant of the scope (the walk) the request was
    /// admitted on: a new admission of the same request would refuse it.
    Narrowed,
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
            Self::Regrouped => "regrouped",
            Self::Narrowed => "narrowed",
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
    /// The admitted expiries of the live watches that carry one. Empty (no allocation) until a
    /// request admitted on an expiring key is watched; an entry goes with its watch.
    expiries: Mutex<Expiries>,
}

/// The admitted expiries of one connection's live watches: by deadline (the earliest is the first
/// entry, with the subject) and by watch id (a watch drops its own entry by id), each a lookup.
#[derive(Default)]
struct Expiries {
    by_deadline: std::collections::BTreeMap<(Instant, u64), Arc<str>>,
    by_id: HashMap<u64, Instant>,
}

impl RevocationCut {
    pub(crate) fn fire(&self, subject: &str, why: CutReason) {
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
            let earlier = expiries
                .by_deadline
                .first_key_value()
                .is_none_or(|(&(held, _), _)| at < held);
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
        if expiries.by_id.is_empty() {
            // Release the tables with the last expiring request (allocate, use, release).
            *expiries = Expiries::default();
        }
    }

    /// The subject whose revocation cut this connection, once one did.
    pub fn revoked_subject(&self) -> Option<&str> {
        self.revoked.get().map(|(subject, _)| &**subject)
    }

    /// Resolves once a cut ended this connection, with the subject and the reason. The earliest
    /// admitted expiry of a live request is waited on here, with the cut: when it passes the
    /// connection is cut as expired.
    ///
    /// The connection's supervisor holds ONE such wait across its loop passes (one timer, not one
    /// per pass), so a request may end while the wait is armed for its expiry: an expiry is cut
    /// for only while it is still listed (its watch not dropped); one that is gone cuts nothing,
    /// and the wait goes on to the next.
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
                .map(|(&(at, id), subject)| (id, at, Arc::clone(subject)));
            match next {
                None => self.fired.notified().await,
                Some((id, at, subject)) => {
                    tokio::select! {
                        () = self.fired.notified() => {}
                        () = tokio::time::sleep_until(tokio::time::Instant::from_std(at)) => {
                            let listed = self
                                .expiries
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .by_id
                                .contains_key(&id);
                            if listed {
                                self.fire(&subject, CutReason::Expired);
                            }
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
    /// A delegated request's watches on its own token id and each ancestor id: subjects that are
    /// no stored row, cut only by their revocation. Empty (no allocation) for any other request.
    chained: Vec<RevocationWatch>,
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
            listed.remove(&self.id);
            if listed.is_empty() {
                watchers.remove(&self.subject);
            }
        }
    }
}

impl RevocationWatch {
    /// Hold the scope this request was admitted on, once its plane resolved it (after the watch
    /// was made at admission): from here a publication of the key row that no longer grants that
    /// scope cuts the connection as narrowed. The scope is listed before the row is read, as
    /// [`RevocationSync::watch`] lists a watch, so a narrowing published between the watch and
    /// this call is never missed: one already made cuts at once. A watch already off its list (a
    /// lapse cut it) holds nothing more.
    pub(crate) fn hold_scope(&self, scope: AdmittedScope) {
        let Some(sync) = self.sync.upgrade() else {
            return;
        };
        let admitted = {
            let mut watchers = sync.watchers.lock().unwrap_or_else(|e| e.into_inner());
            let Some(watcher) = watchers
                .get_mut(&self.subject)
                .and_then(|listed| listed.get_mut(&self.id))
            else {
                return;
            };
            let Some(admitted) = watcher.1.clone() else {
                // No stored row admitted it: no publication of a row can narrow it.
                return;
            };
            watcher.2 = Some(scope);
            admitted
        };
        let (stored, published) = sync.published_row(&self.subject);
        if !stored {
            return;
        }
        let why = {
            let watchers = sync.watchers.lock().unwrap_or_else(|e| e.into_inner());
            let scope = watchers
                .get(&self.subject)
                .and_then(|listed| listed.get(&self.id))
                .and_then(|watcher| watcher.2.as_ref());
            lapse(published.as_deref(), &admitted, scope)
        };
        if let (Some(why), Some(cut)) = (why, self.cut.upgrade()) {
            cut.fire(&self.subject, why);
        }
    }
}

/// Whether the key row `published` (the cache's row for the subject now; `None` once deleted)
/// still stands for the row `admitted` a live request was admitted on: present, enabled, of the
/// same token generation, bound to the same group and, once the request's `scope` is known,
/// still granting it. A request a new admission would refuse, or one charging a group chain the
/// key no longer stands on, does not go on.
fn lapse(
    published: Option<&VirtualKey>,
    admitted: &VirtualKey,
    scope: Option<&AdmittedScope>,
) -> Option<CutReason> {
    match published {
        None => Some(CutReason::Deleted),
        Some(row) if row.deleted_at.is_some() => Some(CutReason::Deleted),
        Some(row) if !row.enabled => Some(CutReason::Disabled),
        Some(row) if row.generation_hash != admitted.generation_hash => Some(CutReason::Rotated),
        Some(row) if row.group != admitted.group => Some(CutReason::Regrouped),
        Some(row) if scope.is_some_and(|scope| !scope.holds(row)) => Some(CutReason::Narrowed),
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
            revoked_tokens: RwLock::new(HashSet::default()),
        })
    }

    pub(crate) fn contains(&self, sub: &str) -> bool {
        self.set
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(sub)
    }

    /// Whether `id` is in the revoked-token set.
    fn token_listed(&self, id: &str) -> bool {
        self.revoked_tokens
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(id)
    }

    /// Add to `watch` (a delegated request's watch on its root key) one watch on the request's own
    /// token id and one on each ancestor id in its chain, as subjects that are no stored row:
    /// revoking any of those ids (`RevocationSync::insert_token`) cuts the connection, here at once
    /// and on a peer at its next refresh.
    pub(crate) fn watch_delegate(
        &self,
        mut watch: RevocationWatch,
        claims: &super::delegate_token::DelegateClaims,
        cut: &Arc<RevocationCut>,
    ) -> RevocationWatch {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "at most 1 + MAX_DELEGATE_CHAIN guards (refused above it at verify), made once when a delegated connection opens its watch"
            )
        )]
        let chained = std::iter::once(claims.j.as_str())
            .chain(claims.ch.iter().map(|link| link.j.as_str()))
            .map(|id| self.watch(id, None, None, cut))
            .collect();
        watch.chained = chained;
        watch
    }

    /// Whether a delegated token is revoked: its own id or any ancestor id in its chain is in the
    /// revoked-token set (at most 1 + [`super::delegate_token::MAX_DELEGATE_CHAIN`] lookups).
    pub(crate) fn delegate_revoked(&self, claims: &super::delegate_token::DelegateClaims) -> bool {
        let revoked = self
            .revoked_tokens
            .read()
            .unwrap_or_else(|e| e.into_inner());
        revoked.contains(&claims.j) || claims.ch.iter().any(|link| revoked.contains(&link.j))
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
        // A lapsed watch stays listed until its request ends and drops it (its connection is cut,
        // and a cut fires once): the list is read, never swept. When every watch lapsed the
        // subject's list goes whole, by its key.
        let mut standing = false;
        for (cut, admitted, scope) in listed.values() {
            let Some(why) = admitted
                .as_deref()
                .and_then(|admitted| lapse(published.as_deref(), admitted, scope.as_ref()))
            else {
                standing = true;
                continue;
            };
            if let Some(cut) = cut.upgrade() {
                cut.fire(sub, why);
            }
        }
        if !standing {
            watchers.remove(sub);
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
            watchers
                .entry(sub.into())
                .or_default()
                .insert(id, (Arc::downgrade(cut), admitted.cloned(), None));
            if self.contains(sub) || self.token_listed(sub) {
                cut.fire(sub, CutReason::Revoked);
            }
        }
        if let Some(admitted) = admitted {
            let (stored, published) = self.published_row(sub);
            if let Some(why) = stored
                .then(|| lapse(published.as_deref(), admitted, None))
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
            chained: Vec::new(),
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
            // The re-sync is the node's upkeep: no request waits for it (`work_count::upkeep`).
            handle.spawn(busbar_contract::work_count::upkeep(async move {
                let source = &flight.0.native;
                let result = crate::off_path::governance::state::reload_native(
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
            }));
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
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/revocation_tests.rs"]
mod tests;
