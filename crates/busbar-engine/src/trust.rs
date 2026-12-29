// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-plane counterparty trust book (`SIGHT`, `TRUST_SERVES`, `TRUST_STATE`, `TRUST_VERIFY`) and durable
//! operator rulings/quarantines (`busbar.trust.v1`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use busbar_config::Approval;

use crate::store::{CoreStore, Op, Outcome, Scope};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::host_side::codec::plane::out::PlaneOut;
use busbar_plugin_sdk::host_side::codec::plane::{encode_trust_answers, TrustAnswer, TrustItem};
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::plane::{
    DISTRUST_CHANGED, DISTRUST_NONE, DISTRUST_NOT_APPROVED, DISTRUST_QUARANTINED, DISTRUST_UNKNOWN,
    DISTRUST_UNKNOWN_ITEM, DISTRUST_UNSIGHTED, SIGNED_ALGORITHM, SIGNED_CRITICAL,
    SIGNED_MALFORMED_HEADER, SIGNED_MALFORMED_ROOT, SIGNED_MALFORMED_SIGNATURE, SIGNED_NONE,
    SIGNED_NOT_BY_ROOT, SIGNED_TOO_MANY, SIGNED_VERIFIED, TRUST_STATE,
};
use busbar_plugin_sdk::records::Reply;

const MAX_ITEMS: usize = 4096;
const MAX_NAMED: usize = 128;
const MAX_SIGNATURES: usize = 8;
const ALGORITHM: &str = "EdDSA";

#[derive(Clone, Debug, Default)]
struct Party {
    // Bumped on every decision/demotion/quarantine so older store reads never replay over newer local state.
    epoch: u64,
    declared: Approval,
    pinned: Option<String>,
    pending: bool,
    last_seen: Option<String>,
    quarantined: bool,
    revoked: bool,
    confirmed: bool,
    granted: BTreeMap<String, Option<String>>,
    items: BTreeMap<String, String>,
    demoted: BTreeSet<String>,
    last_checked_ms: Option<u64>,
    last_drift_ms: Option<u64>,
    drift_observations: u64,
    configured_verify_ttl_ms: Option<u64>,
    recovery_backoff_ms: u64,
    last_probe_mono_ns: Option<u64>,
    last_probe_failed_ms: Option<u64>,
    stale: bool,
    sighting_seq: u64,
}

fn configured<'a>(declared: &'a Approval, item: &str) -> Option<&'a str> {
    let mut items = declared.items.iter();
    items.find(|(n, _)| n == item).map(|(_, d)| d.as_str())
}

impl Party {
    impl_one! {
        fn approval(&self, item: &str) -> Option<&str> { match self.granted.get(item) { Some(decided) => decided.as_deref(), None => configured(&self.declared, item) } }
        fn pinned_as(&self, approval: &Approval) -> bool { declared_json(&self.declared) == declared_json(approval) }
        fn due(&self, now_ms: u64) -> bool { self.due_with_mono(now_ms, None) }
        fn unapproved(&self) -> bool { self.pinned.is_none() || self.revoked || self.pending }
        fn effective_verify_ttl_ms(&self) -> Option<u64> { self.configured_verify_ttl_ms.or_else(|| (self.pinned.is_some() || !self.declared.items.is_empty()).then_some(busbar_config::DEFAULT_VERIFY_TTL_MS)) }
        fn due_with_mono(&self, now_ms: u64, now_mono_ns: Option<u64>) -> bool { if self.recovery_backoff_ms > 0 { if let Some(failed_at) = self.last_probe_failed_ms { if now_ms >= failed_at && now_ms.saturating_sub(failed_at) < self.recovery_backoff_ms { return false; } } }
            if self.stale { return true; } let Some(at) = self.last_checked_ms else { return true; }; if now_ms < at { return true; } let wall = now_ms.saturating_sub(at); let elapsed = match (self.last_probe_mono_ns, now_mono_ns) { (Some(p), Some(c)) if c < p => return true, (Some(p), Some(c)) => wall.max((c - p) / 1_000_000), _ => wall }; match self.effective_verify_ttl_ms() { Some(0) => true, Some(ttl) => elapsed >= ttl, None => false } }
    }

    fn state(&self) -> &'static str {
        if self.quarantined {
            let drifted = self.last_seen.is_some() && self.last_seen != self.pinned;
            return if drifted { "drifted" } else { "quarantined" };
        }
        if self.unapproved() {
            "new"
        } else if self.confirmed {
            "same"
        } else {
            "approved"
        }
    }

    fn item_state(&self, item: &str) -> &'static str {
        let approved = self.approval(item);
        let seen = self.items.get(item).map(String::as_str);
        if self.quarantined {
            return "quarantined";
        }
        if self.demoted.contains(item) {
            return if approved.is_some() && approved == seen {
                "quarantined"
            } else {
                "drifted"
            };
        }
        match (approved, seen) {
            _ if self.revoked || self.pending => "new",
            (None, _) => "new",
            (Some(_), None) => "approved",
            (Some(at), Some(seen)) if at == seen => "same",
            (Some(_), Some(_)) => "drifted",
        }
    }

    fn row(&self, party: &str, item: Option<&str>) -> KeyRow {
        let (state, approved, seen) = match item {
            None => (self.state(), self.pinned.clone(), self.last_seen.clone()),
            Some(item) => (
                self.item_state(item),
                self.approval(item).map(str::to_owned),
                self.items.get(item).cloned(),
            ),
        };
        KeyRow {
            counterparty: party.to_owned(),
            item: item.map(str::to_owned),
            state,
            approved,
            seen,
        }
    }

    impl_one! { fn names(&self) -> BTreeSet<&str> { let mut n: BTreeSet<&str> = self.items.keys().map(String::as_str).collect(); n.extend(self.granted.keys().map(String::as_str)); n.extend(self.declared.items.iter().map(|(k, _)| k.as_str())); n } }
}

impl_one! {
    fn audit(action: &str, party: &str, detail: &str) { busbar_host::say!(3, " INFO busbar::audit: {action} party={party} detail={detail}"); }
    fn text(digest: &[u8; 32]) -> String { format!("sha256:{}", codec::hex_lower(digest)) }
    fn digest(text: &str) -> Option<[u8; 32]> { codec::hex_decode(text.strip_prefix("sha256:")?.as_bytes())?.as_slice().try_into().ok() }
}

/// One item of a TRUST_STATE answer: its name, verdict, approved and sighted digests.
pub type ItemState = (String, u32, Option<[u8; 32]>, Option<[u8; 32]>);

/// One trust key row returned by `GET /trust`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRow {
    pub counterparty: String,
    pub item: Option<String>,
    pub state: &'static str,
    pub approved: Option<String>,
    pub seen: Option<String>,
}

/// Counterparty trust facts for the `core/trust` view.
#[derive(Clone, Debug)]
pub struct Subject {
    pub row: KeyRow,
    pub declared: Approval,
    pub pending: bool,
    pub quarantined: bool,
    pub revoked: bool,
    pub confirmed: bool,
    pub demoted: BTreeSet<String>,
    pub last_checked_ms: Option<u64>,
    pub last_drift_ms: Option<u64>,
    pub drift_observations: u64,
}

/// What the operator decides about a trust key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ruling {
    Approve,
    Revoke,
}

/// What the operator reviewed before deciding: the key's `seen` digest, or that it was never sighted (`None`).
pub type Reviewed<'a> = Option<&'a str>;

/// Reasons an operator trust ruling cannot be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undecided {
    Unknown,
    Ambiguous,
    NothingSighted,
    Stale,
    Unavailable,
    Unkept,
}

/// Per-plane trust book holding counterparty sightings, approvals, and quarantines.
#[derive(Default)]
pub struct TrustBook {
    label: String,
    parties: Mutex<BTreeMap<String, Party>>,
    // Fast-path guard avoiding `parties` lock when no counterparties are tracked.
    has_parties: AtomicBool,
    store: OnceLock<Arc<CoreStore>>,
    // The newest unwritten row per key (`None` deletes it); always locked after `parties`.
    owed: Mutex<BTreeMap<Vec<u8>, Option<String>>>,
    // Fast-path guard avoiding `owed` lock in `flush()` when nothing is queued.
    has_owed: AtomicBool,
    // Orders store writes: a decision and a flush never overlap, so an older row never lands over a newer one.
    writer: tokio::sync::Mutex<()>,
    unverified: Mutex<Unverified>,
    // Per-party single-flight verification coalescing map: `(Notify, state)` where 0=in-flight, 1=ok, 2=failed/dropped.
    inflight: InflightMap,
}

type InflightEntry = (Arc<tokio::sync::Notify>, Arc<AtomicU8>);
type InflightMap = Mutex<BTreeMap<String, InflightEntry>>;

impl_one! {
    /// Result of entering per-party single-flight verification coalescing.
    pub enum VerifyFlight<'a> { Leader(VerifyFlightGuard<'a>), Wait(VerifyFlightWaiter) }
    /// Waiter handle for a coalesced verification flight; resolves to `true` iff the leader completed cleanly.
    pub struct VerifyFlightWaiter { notified: std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>, state: Arc<AtomicU8> }
    impl std::future::Future for VerifyFlightWaiter { type Output = bool; fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<bool> { self.notified.as_mut().poll(cx).map(|()| self.state.load(Ordering::Acquire) == 1) } }
    /// RAII guard for the single-flight verification leader; notifies all waiters on drop (marking failed if not completed).
    pub struct VerifyFlightGuard<'a> { inflight: &'a InflightMap, party: String, notify: Arc<tokio::sync::Notify>, state: Arc<AtomicU8> }
    impl VerifyFlightGuard<'_> { pub fn complete(self) { self.state.store(1, Ordering::Release); } }
    impl Drop for VerifyFlightGuard<'_> { fn drop(&mut self) { let _ = self.state.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire); { let mut map = crate::lock_of(self.inflight); if map.get(&self.party).is_some_and(|cur| Arc::ptr_eq(&cur.0, &self.notify)) { map.remove(&self.party); } } self.notify.notify_waiters(); } }
}

impl TrustBook {
    /// The book of plane instance `label` whose counterparties are `parties`, each with its configured approval.
    pub fn labelled(label: &str, parties: &[(String, Approval)]) -> Self {
        let book = Self {
            label: label.to_owned(),
            ..Self::default()
        };
        let mut held = book.lock();
        Self::readmit_into(&mut held, parties);
        book.has_parties.store(!held.is_empty(), Ordering::Release);
        drop(held);
        book
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Party>> {
        crate::lock_of(&self.parties)
    }

    /// Re-admits a new generation's counterparties and replays kept store rows atomically under one lock.
    ///
    /// Unchanged pins retain all rulings/sightings; changed pins reset everything except operator revocations (of the
    /// counterparty and of its items).
    pub fn readmit_kept(
        &self,
        parties: &[(String, Approval)],
        rows: &[(Vec<u8>, Vec<u8>)],
        read_at: &BTreeMap<String, u64>,
    ) {
        let mut held = self.lock();
        Self::readmit_into(&mut held, parties);
        Self::replay_into(&self.label, &mut held, rows, read_at);
        self.has_parties.store(!held.is_empty(), Ordering::Release);
    }

    fn readmit_into(held: &mut BTreeMap<String, Party>, parties: &[(String, Approval)]) {
        let mut next = BTreeMap::new();
        for (name, approval) in parties {
            let fresh = Party {
                declared: approval.clone(),
                pending: approval.fingerprint.is_some(),
                pinned: approval.fingerprint.clone(),
                ..Party::default()
            };
            let party = match held.remove(name) {
                Some(mut old) if old.pinned_as(approval) => {
                    // Config approving a demoted item at a new digest counts as an operator decision.
                    let (was, granted) = (&old.declared, &old.granted);
                    old.demoted.retain(|item| {
                        granted.contains_key(item)
                            || configured(was, item) == configured(approval, item)
                    });
                    old.declared.clone_from(approval);
                    old
                }
                Some(old) => Party {
                    revoked: old.revoked,
                    epoch: old.epoch,
                    granted: (old.granted.into_iter())
                        .filter(|(_, at)| at.is_none())
                        .collect(),
                    ..fresh
                },
                None => fresh,
            };
            next.insert(name.clone(), party);
        }
        *held = next;
    }

    impl_one! {
        #[must_use]
        pub fn has_entries(&self) -> bool { self.has_parties.load(Ordering::Acquire) }
        pub fn holds(&self, party: &str) -> bool { self.has_parties.load(Ordering::Acquire) && self.lock().contains_key(party) }
        /// Whether `party` is still held under the declaration `approval` (true for a party this book does not hold).
        pub(crate) fn declares(&self, party: &str, approval: &Approval) -> bool { self.lock().get(party).is_none_or(|s| s.declared == *approval) }
        pub fn sight(&self, party: &str, catalog: Option<[u8; 32]>, items: &[(&str, [u8; 32])]) -> bool { self.sight_at(party, catalog, items, now_ms()) }
        pub fn due_with_mono(&self, party: &str, now_ms: u64, now_mono_ns: Option<u64>) -> bool { self.lock().get(party).is_some_and(|s| s.due_with_mono(now_ms, now_mono_ns)) }
        pub fn is_stale(&self, party: &str) -> bool { self.lock().get(party).is_some_and(|s| s.stale) }
        pub fn sighting_seq(&self, party: &str) -> u64 { self.lock().get(party).map_or(0, |s| s.sighting_seq) }
        pub fn drift_observations(&self, party: &str) -> u64 { self.lock().get(party).map_or(0, |s| s.drift_observations) }
        pub fn is_quarantined(&self, party: &str) -> bool { self.lock().get(party).is_some_and(|s| s.quarantined) }
        pub fn set_verify_policies(&self, policies: &[(String, Option<u64>, Option<u64>)]) { let mut held = self.lock(); for (name, ttl_ms, backoff_ms) in policies { if let Some(p) = held.get_mut(name) { p.configured_verify_ttl_ms = *ttl_ms; p.recovery_backoff_ms = backoff_ms.unwrap_or(busbar_config::DEFAULT_RECOVERY_BACKOFF_MS); } } }
        pub fn begin_verify_flight(&self, party: &str) -> VerifyFlight<'_> { let mut map = crate::lock_of(&self.inflight); if let Some((notify, state)) = map.get(party) { let notified = Box::pin(Arc::clone(notify).notified_owned()); return VerifyFlight::Wait(VerifyFlightWaiter { notified, state: Arc::clone(state) }); } let (notify, state) = (Arc::new(tokio::sync::Notify::new()), Arc::new(AtomicU8::new(0))); map.insert(party.to_owned(), (Arc::clone(&notify), Arc::clone(&state))); VerifyFlight::Leader(VerifyFlightGuard { inflight: &self.inflight, party: party.to_owned(), notify, state }) }
        pub fn mark_stale(&self, party: &str, now_ms: u64) -> bool { let mut parties = self.lock(); let Some(s) = parties.get_mut(party) else { return false; }; s.stale = true; s.last_probe_failed_ms = Some(now_ms); true }
        pub fn record_probe_failure(&self, party: &str, now_ms: u64) { if let Some(s) = self.lock().get_mut(party) { s.stale = true; s.last_probe_failed_ms = Some(now_ms); } }
    }

    impl_one! {
        fn sight_at(&self, party: &str, catalog: Option<[u8; 32]>, items: &[(&str, [u8; 32])], now_ms: u64) -> bool { self.sight_at_started(party, catalog, items, now_ms, now_ms) }
        fn sight_at_started(&self, party: &str, catalog: Option<[u8; 32]>, items: &[(&str, [u8; 32])], now_ms: u64, started_ms: u64) -> bool { let mut parties = self.lock(); let Some(s) = parties.get_mut(party) else { return false; }; let mut owed = crate::lock_of(&self.owed); let mut whole = true; if let Some(catalog) = catalog { let hash = text(&catalog); s.last_checked_ms = Some(now_ms); let mono = busbar_plugin_sdk::host_side::cached_mono_ns(); s.last_probe_mono_ns = (mono != 0).then_some(mono); s.stale = false; s.last_probe_failed_ms = None; s.sighting_seq = s.sighting_seq.saturating_add(1); let at_pin = s.pinned.as_deref() == Some(hash.as_str()); s.last_seen = Some(hash); if s.pinned.is_some() { if s.pending && !s.quarantined { s.confirmed = at_pin; } else if !at_pin { s.drift_observations += 1; s.last_drift_ms = Some(now_ms); if !s.quarantined { audit("trust_drift", party, ""); let row = quarantine_json(&self.label, party, now_ms / 1_000); owed.insert(quarantine_key(&self.label, party), Some(row)); s.epoch += 1; } s.quarantined = true; } else if !s.quarantined || s.last_drift_ms.is_none_or(|at| at <= started_ms && at <= now_ms) { if s.quarantined { owed.insert(quarantine_key(&self.label, party), None); s.epoch += 1; } s.quarantined = false; s.confirmed = true; } } } else if !items.is_empty() && s.pinned.is_none() && (!s.declared.items.is_empty() || s.granted.values().any(Option::is_some)) { s.last_checked_ms = Some(now_ms); let mono = busbar_plugin_sdk::host_side::cached_mono_ns(); s.last_probe_mono_ns = (mono != 0).then_some(mono); s.stale = false; s.last_probe_failed_ms = None; s.sighting_seq = s.sighting_seq.saturating_add(1); } let fresh = items.iter().filter(|(n, _)| !s.items.contains_key(*n)).count(); if s.items.len() + fresh > MAX_ITEMS { let listed: BTreeSet<&str> = items.iter().map(|(n, _)| *n).collect(); let Party { items: held, granted, demoted, declared, .. } = &mut *s; held.retain(|n, _| listed.contains(n.as_str()) || granted.contains_key(n) || demoted.contains(n) || configured(declared, n).is_some()); } for (item, seen) in items { let known = s.items.contains_key(*item); if item.len() > MAX_NAMED || (!known && s.items.len() >= MAX_ITEMS) { whole = false; continue; } let seen = text(seen); let moved = s.approval(item).filter(|at| *at != seen && !s.demoted.contains(*item)).map(str::to_owned); if let Some(at) = moved { audit("trust_drift", party, item); s.drift_observations += 1; s.last_drift_ms = Some(now_ms); let fact = Fact { party: party.to_owned(), item: Some((*item).to_owned()), approved: Some(at), demoted: true, declared: s.declared.clone() }; let mut row = ruling_json(&self.label, &fact, Decider::Kernel, now_ms / 1_000, None); if s.granted.contains_key(*item) { row.insert_str(row.len() - 1, r#","granted":true"#); } owed.insert(ruling_key(&self.label, party, Some(item)), Some(row)); s.demoted.insert((*item).to_owned()); s.epoch += 1; } s.items.insert((*item).to_owned(), seen); } self.has_owed.store(!owed.is_empty(), Ordering::Release); whole }
    }

    impl_one! {
        pub fn due(&self, party: &str, now_ms: u64) -> bool { self.lock().get(party).is_some_and(|s| s.due(now_ms)) }
    }

    /// Returns all counterparties' trust facts in name order.
    pub fn subjects(&self) -> Vec<Subject> {
        let parties = self.lock();
        let subject = |(name, s): (&String, &Party)| Subject {
            row: s.row(name, None),
            declared: s.declared.clone(),
            pending: s.pending,
            quarantined: s.quarantined,
            revoked: s.revoked,
            confirmed: s.confirmed,
            demoted: s.demoted.clone(),
            last_checked_ms: s.last_checked_ms,
            last_drift_ms: s.last_drift_ms,
            drift_observations: s.drift_observations,
        };
        parties.iter().map(subject).collect()
    }

    impl_one! {
        pub fn serves(&self, party: &str, item: Option<(&str, Option<[u8; 32]>)>) -> u32 { let parties = self.lock(); let Some(s) = parties.get(party) else { return DISTRUST_UNKNOWN; }; let offered = item.and_then(|(_, at)| at).map(|at| text(&at)); Self::judge(s, item.map(|(n, _)| n), offered.as_deref()) }
    }

    fn judge(s: &Party, item: Option<&str>, offered: Option<&str>) -> u32 {
        if s.quarantined {
            return DISTRUST_QUARANTINED;
        }
        if s.revoked || s.pending {
            return DISTRUST_NOT_APPROVED;
        }
        if s.stale {
            return DISTRUST_UNSIGHTED;
        }
        let Some(item) = item else {
            return match (&s.pinned, &s.last_seen) {
                (Some(_), _) => DISTRUST_NONE,
                (None, None) => DISTRUST_UNSIGHTED,
                (None, Some(_)) => DISTRUST_NOT_APPROVED,
            };
        };
        if s.demoted.contains(item) {
            return DISTRUST_CHANGED;
        }
        let seen = offered.or_else(|| s.items.get(item).map(String::as_str));
        match s.approval(item) {
            None if offered.is_none()
                && !s.items.contains_key(item)
                && !s.granted.contains_key(item)
                && configured(&s.declared, item).is_none() =>
            {
                DISTRUST_UNKNOWN_ITEM
            }
            None => DISTRUST_NOT_APPROVED,
            Some(_) if seen.is_none() => DISTRUST_UNSIGHTED,
            Some(at) if Some(at) == seen => DISTRUST_NONE,
            Some(_) => DISTRUST_CHANGED,
        }
    }

    impl_one! {
        /// Verifies routing to `party`: `DISTRUST_NONE` when its catalogue or any non-demoted item is approved and not stale.
        pub fn destination(&self, party: &str) -> u32 { if !self.has_parties.load(Ordering::Acquire) { return DISTRUST_UNKNOWN; } let parties = self.lock(); let Some(s) = parties.get(party) else { return DISTRUST_UNKNOWN; }; if s.stale { return DISTRUST_UNSIGHTED; } let item_approved = s.granted.iter().any(|(item, at)| at.is_some() && !s.demoted.contains(item)) || s.declared.items.iter().any(|(item, _)| !matches!(s.granted.get(item), Some(None)) && !s.demoted.contains(item)); match Self::judge(s, None, None) { DISTRUST_UNSIGHTED | DISTRUST_NOT_APPROVED if item_approved && !s.revoked && !s.pending => DISTRUST_NONE, DISTRUST_UNSIGHTED | DISTRUST_NOT_APPROVED if !s.demoted.is_empty() && !s.revoked && !s.pending => DISTRUST_CHANGED, verdict => verdict } }
    }

    /// TRUST_STATE: the counterparty's verdict, its last catalogue hash and each item it holds a sighting, a ruling
    /// or an approval of, in name order.
    pub fn state(&self, party: &str) -> (u32, Option<[u8; 32]>, Vec<ItemState>) {
        let parties = self.lock();
        let Some(s) = parties.get(party) else {
            return (DISTRUST_UNKNOWN, None, Vec::new());
        };
        let items = s
            .names()
            .into_iter()
            .map(|name| {
                let approved = s.approval(name).and_then(digest);
                let sighted = s.items.get(name).and_then(|seen| digest(seen));
                let verdict = Self::judge(s, Some(name), None);
                (name.to_owned(), verdict, approved, sighted)
            })
            .collect();
        let catalog = s.last_seen.as_deref().and_then(digest);
        (Self::judge(s, None, None), catalog, items)
    }

    /// Returns all trust key rows (counterparty rows followed by item rows) in name order.
    pub fn rows(&self) -> Vec<KeyRow> {
        let parties = self.lock();
        let mut out = Vec::new();
        for (name, s) in parties.iter() {
            out.push(s.row(name, None));
            out.extend(s.names().into_iter().map(|item| s.row(name, Some(item))));
        }
        out
    }

    /// The key `rest` (a trust key less its instance label) names: `(counterparty, item)`. A counterparty name holding
    /// `/` can make two rows match: that is ambiguous.
    pub fn key(&self, rest: &str) -> Result<(String, Option<String>), Undecided> {
        let parties = self.lock();
        let mut found: Vec<(String, Option<String>)> = Vec::new();
        if parties.contains_key(rest) {
            found.push((rest.to_owned(), None));
        }
        for (at, _) in rest.match_indices('/') {
            let (Some(party), Some(item)) = (rest.get(..at), rest.get(at + 1..)) else {
                continue;
            };
            if parties.get(party).is_some_and(|s| s.names().contains(item)) {
                found.push((party.to_owned(), Some(item.to_owned())));
            }
        }
        match found.len() {
            0 => Err(Undecided::Unknown),
            1 => found.pop().ok_or(Undecided::Unknown),
            _ => Err(Undecided::Ambiguous),
        }
    }

    /// Validates an operator ruling against `reviewed` without applying it.
    pub fn plan(
        &self,
        party: &str,
        item: Option<&str>,
        ruling: Ruling,
        reviewed: Reviewed<'_>,
    ) -> Result<Fact, Undecided> {
        let parties = self.lock();
        let s = parties.get(party).ok_or(Undecided::Unknown)?;
        let (seen, approved) = match item {
            None => (s.last_seen.as_deref(), s.pinned.as_deref()),
            Some(item) => (s.items.get(item).map(String::as_str), s.approval(item)),
        };
        let current = match ruling {
            Ruling::Approve => reviewed == seen,
            Ruling::Revoke => reviewed == seen || reviewed == approved,
        };
        if !current {
            return Err(Undecided::Stale);
        }
        if item.is_some_and(|item| !s.names().contains(item)) {
            return Err(Undecided::Unknown);
        }
        let approved = match (item, ruling) {
            (_, Ruling::Revoke) => None,
            (None, Ruling::Approve) => Some(
                s.last_seen
                    .clone()
                    .or_else(|| s.declared.fingerprint.clone())
                    .or_else(|| s.pinned.clone())
                    .ok_or(Undecided::NothingSighted)?,
            ),
            (Some(item), Ruling::Approve) => Some(
                s.items
                    .get(item)
                    .cloned()
                    .or_else(|| s.approval(item).map(str::to_owned))
                    .ok_or(Undecided::NothingSighted)?,
            ),
        };
        Ok(Fact {
            party: party.to_owned(),
            item: item.map(str::to_owned),
            approved,
            demoted: false,
            declared: s.declared.clone(),
        })
    }

    /// Applies a validated [`Fact`] unless the counterparty's declaration changed since planning. It supersedes the
    /// key's queued row; a catalogue sighted at another digest since planning quarantines the counterparty.
    pub fn apply(&self, fact: &Fact) -> Result<KeyRow, Undecided> {
        let (party, item) = (&fact.party, fact.item.as_deref());
        let mut parties = self.lock();
        let s = parties.get_mut(party).ok_or(Undecided::Unknown)?;
        if !s.pinned_as(&fact.declared) {
            return Err(Undecided::Stale);
        }
        s.epoch += 1;
        let mut owed = crate::lock_of(&self.owed);
        owed.remove(&ruling_key(&self.label, party, item));
        match (&fact.item, &fact.approved) {
            (None, Some(at)) => {
                s.confirmed = s.pinned.as_ref() == Some(at) && s.confirmed;
                s.pinned = Some(at.clone());
                s.pending = false;
                s.quarantined = s.last_seen.as_ref().is_some_and(|seen| seen != at);
                s.revoked = false;
                let key = quarantine_key(&self.label, party);
                if s.quarantined {
                    let row = quarantine_json(&self.label, party, now_ms() / 1_000);
                    owed.insert(key, Some(row));
                } else {
                    s.last_drift_ms = None;
                    owed.remove(&key);
                }
            }
            (None, None) => {
                s.revoked = true;
                s.confirmed = false;
            }
            (Some(item), at) => {
                s.granted.insert(item.clone(), at.clone());
                s.demoted.remove(item);
            }
        }
        self.has_owed.store(!owed.is_empty(), Ordering::Release);
        Ok(s.row(party, item))
    }

    /// Persists an operator trust ruling to the store (clearing any quarantine on approval), then applies it locally.
    pub async fn decide(
        &self,
        (party, item): (&str, Option<&str>),
        ruling: Ruling,
        reviewed: Reviewed<'_>,
        (actor, operation): (&str, Option<&str>),
    ) -> Result<KeyRow, Undecided> {
        let store = self.store.get().ok_or(Undecided::Unavailable)?;
        let _writing = self.writer.lock().await;
        let fact = self.plan(party, item, ruling, reviewed)?;
        let row = ruling_json(
            &self.label,
            &fact,
            Decider::Principal(actor),
            crate::authn::now_s(),
            operation,
        );
        let scope = Scope::host_private(SCOPE).map_err(|_| Undecided::Unkept)?;
        let (key, cleared) = (
            ruling_key(&self.label, party, item),
            quarantine_key(&self.label, party),
        );
        let mut ops = vec![Op::Put {
            scope: &scope,
            schema: SCHEMA,
            key: &key,
            value: row.as_bytes(),
        }];
        if item.is_none() && ruling == Ruling::Approve {
            ops.push(Op::Delete {
                scope: &scope,
                schema: SCHEMA,
                key: &cleared,
            });
        }
        match store.commit(&ops).await {
            Ok(Outcome::Applied) => self.apply(&fact),
            Ok(Outcome::Conflict) | Err(_) => Err(Undecided::Unkept),
        }
    }

    /// Returns the sole sighted item at `party`: `Undecided::Unknown` when none was sighted or nobody holds `party`,
    /// `Undecided::Ambiguous` when several were.
    pub fn sighted_item(&self, party: &str) -> Result<String, Undecided> {
        let parties = self.lock();
        let s = parties.get(party).ok_or(Undecided::Unknown)?;
        let mut sighted = s.items.keys();
        let item = sighted.next().ok_or(Undecided::Unknown)?;
        if sighted.next().is_some() {
            return Err(Undecided::Ambiguous);
        }
        Ok(item.clone())
    }

    /// Verifies `signatures` (JWS array) over `payload` under `party`'s Ed25519 root key (`TRUST_VERIFY`).
    pub fn verify(&self, party: &str, payload: &[u8], signatures: &[u8]) -> (u32, String) {
        let root = self.lock().get(party).and_then(|s| s.declared.root.clone());
        let Some(key) = root.as_deref().and_then(root_key) else {
            audit("trust_root_missing", party, "");
            audit("trust_verify", party, &SIGNED_MALFORMED_ROOT.to_string());
            return (SIGNED_MALFORMED_ROOT, String::new());
        };
        let verdict = verified(&key, payload, signatures);
        let number = verdict
            .as_ref()
            .map_or_else(|(verdict, _)| *verdict, |()| SIGNED_VERIFIED);
        audit("trust_verify", party, &number.to_string());
        match verdict {
            Ok(()) => (SIGNED_VERIFIED, String::new()),
            Err((verdict, mut named)) => {
                let mut end = named.len().min(MAX_NAMED);
                while !named.is_char_boundary(end) {
                    end -= 1;
                }
                named.truncate(end);
                (verdict, named)
            }
        }
    }
}

// Decodes a base64 Ed25519 SPKI (RFC 8410 header + 32-byte point).
fn root_key(spki: &str) -> Option<busbar_crypto::ed25519::VerifyingKey> {
    let der = codec::base64_decode(spki.trim().as_bytes())?;
    let tail = der.as_slice().strip_prefix(&ED25519_SPKI_HEAD[..])?;
    let raw: [u8; 32] = tail.try_into().ok()?;
    busbar_crypto::ed25519::validate_public_key(&raw).ok()?;
    busbar_crypto::ed25519::VerifyingKey::from_bytes(&raw).ok()
}

/// The Ed25519 SubjectPublicKeyInfo DER head (RFC 8410) a root key starts with.
const ED25519_SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

// Sighting fetches are operator-only and must target a single pinned upstream; caller requests fail closed.
pub(crate) fn sighting(
    operator: bool,
    sight: bool,
    pinned: Option<usize>,
) -> Result<Option<usize>, ()> {
    match (sight, operator, pinned) {
        (false, ..) => Ok(None),
        (true, true, Some(at)) => Ok(Some(at)),
        (true, ..) => Err(()),
    }
}

fn member<'v>(value: &'v json::Value, name: &str) -> Option<&'v str> {
    value.get(name).and_then(|v| v.as_str())
}

// Verifies JWS `{protected, signature}` array over `payload` under `root` (`alg: EdDSA`, no `crit`).
fn verified(
    root: &busbar_crypto::ed25519::VerifyingKey,
    payload: &[u8],
    signatures: &[u8],
) -> Result<(), (u32, String)> {
    let refused = |verdict: u32| (verdict, String::new());
    if signatures.is_empty() {
        return Err(refused(SIGNED_NONE));
    }
    let doc = json::parse_value(signatures).map_err(|_| refused(SIGNED_MALFORMED_SIGNATURE))?;
    let nonempty = doc.as_array().filter(|list| !list.is_empty());
    let list = nonempty.ok_or_else(|| refused(SIGNED_NONE))?;
    if list.len() > MAX_SIGNATURES {
        return Err(refused(SIGNED_TOO_MANY));
    }
    let payload = codec::base64url_encode(payload);
    let mut verified = false;
    for sig in list.iter() {
        let protected = member(sig, "protected").ok_or_else(|| refused(SIGNED_MALFORMED_HEADER))?;
        let header = codec::base64url_decode(protected.as_bytes())
            .and_then(|raw| json::parse_value(raw.as_slice()).ok())
            .filter(|header| header.is_object())
            .ok_or_else(|| refused(SIGNED_MALFORMED_HEADER))?;
        match member(&header, "alg") {
            Some(ALGORITHM) => {}
            other => return Err((SIGNED_ALGORITHM, other.unwrap_or_default().to_owned())),
        }
        if let Some(crit) = header.get("crit") {
            let one = crit.as_array().and_then(|c| c.iter().next());
            let first = one.and_then(|v| v.as_str());
            return Err(match first {
                Some(name) => (SIGNED_CRITICAL, name.to_owned()),
                None => refused(SIGNED_MALFORMED_HEADER),
            });
        }
        let raw: [u8; 64] = member(sig, "signature")
            .and_then(|s| codec::base64url_decode(s.as_bytes()))
            .and_then(|b| b.as_slice().try_into().ok())
            .ok_or_else(|| refused(SIGNED_MALFORMED_SIGNATURE))?;
        let input = format!("{protected}.{payload}");
        verified |= root.verify_strict(input.as_bytes(), &raw).is_ok();
    }
    verified
        .then_some(())
        .ok_or_else(|| refused(SIGNED_NOT_BY_ROOT))
}

/// One TRUST intent a plane answer stated, owned until core answers it.
enum Ask {
    /// TRUST_SERVES or TRUST_STATE (`op`): the counterparty, and the item with the digest it is offered at.
    Judge {
        check: u32,
        op: u32,
        party: String,
        item: Option<(String, Option<[u8; 32]>)>,
    },
    /// TRUST_VERIFY: the counterparty, the signed payload and the signatures document.
    Verify {
        check: u32,
        party: String,
        payload: Vec<u8>,
        signatures: Vec<u8>,
    },
}

impl_one! {
    /// Canonicalizes `raw_json` according to RFC 8785 (JCS) with strict duplicate-key rejection and ES6 binary64 numbers.
    pub fn jcs_canonical(raw_json: &[u8]) -> Result<String, &'static str> { if !json::is_document(raw_json) { return Err("manifest is not a strict JSON document"); } let val = json::parse_value(raw_json).map_err(|_| "manifest is not valid JSON")?; let mut out = String::with_capacity(raw_json.len()); jcs_write_value(&val, &mut out)?; Ok(out) }
    pub fn jcs_sha256(raw_json: &[u8]) -> Result<[u8; 32], &'static str> { Ok(busbar_crypto::sha256(jcs_canonical(raw_json)?.as_bytes())) }
    fn jcs_write_str(s: &str, out: &mut String) { use std::fmt::Write as _; out.push('"'); for ch in s.chars() { match ch { '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"), '\u{08}' => out.push_str("\\b"), '\u{0c}' => out.push_str("\\f"), '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"), c if (c as u32) < 0x20 => { let _ = write!(out, "\\u{:04x}", c as u32); } c => out.push(c) } } out.push('"'); }
    fn jcs_write_f64(f: f64, out: &mut String) -> Result<(), &'static str> { use std::fmt::Write as _; if !f.is_finite() { return Err("non-finite JSON number"); }
        if f == 0.0 { out.push('0'); return Ok(()); }
        if f < 0.0 { out.push('-'); } let exp_s = format!("{:e}", f.abs()); let (mant, exp_str) = exp_s.split_once('e').ok_or("number format")?; let exp: i32 = exp_str.parse().map_err(|_| "number exp")?; let digits: String = mant.bytes().filter(|&b| b != b'.').map(char::from).collect(); let s = digits.trim_end_matches('0'); let k = s.len() as i32; let n = exp + 1; if k <= n && n <= 21 { out.push_str(s); for _ in 0..(n - k) { out.push('0'); } } else if 0 < n && n <= 21 { let (hi, lo) = s.split_at(n as usize); out.push_str(hi); out.push('.'); out.push_str(lo); } else if -6 < n && n <= 0 { out.push_str("0."); for _ in 0..(-n) { out.push('0'); } out.push_str(s); } else { let sign = if n > 0 { '+' } else { '-' }; if k == 1 { let _ = write!(out, "{s}e{sign}{}", (n - 1).abs()); } else { let (h, t) = s.split_at(1); let _ = write!(out, "{h}.{t}e{sign}{}", (n - 1).abs()); } } Ok(()) }
    fn jcs_write_value(val: &json::Value, out: &mut String) -> Result<(), &'static str> { if val.is_null() { out.push_str("null"); } else if let Some(b) = val.as_bool() { out.push_str(if b { "true" } else { "false" }); } else if let Some(s) = val.as_str() { jcs_write_str(s, out); } else if let Some(arr) = val.as_array() { out.push('['); for (i, e) in arr.iter().enumerate() { if i > 0 { out.push(','); } jcs_write_value(e, out)?; } out.push(']'); } else if let Some(obj) = val.as_object() { let mut es: Vec<(&str, &json::Value)> = obj.iter().map(|(k, v)| (k.as_str(), v)).collect(); es.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16())); out.push('{'); for (i, (k, v)) in es.into_iter().enumerate() { if i > 0 { out.push(','); } jcs_write_str(k, out); out.push(':'); jcs_write_value(v, out)?; } out.push('}'); } else if let Some(f) = val.as_f64() { jcs_write_f64(f, out)?; } else if let Some(n) = val.as_i64() { jcs_write_f64(n as f64, out)?; } else if let Some(n) = val.as_u64() { jcs_write_f64(n as f64, out)?; } else { return Err("unsupported JSON value"); } Ok(()) }
    struct Sight { party: String, flags: u32, catalog: Option<[u8; 32]>, manifest_doc: Option<Vec<u8>>, items: Vec<(String, [u8; 32])>, manifest_items: Vec<(String, Vec<u8>)> }
}

/// The trust intents of plane answers (SIGHT, TRUST), held until core applies the sightings and answers the asks.
#[derive(Default)]
pub(crate) struct Asked {
    sights: Vec<Sight>,
    asks: Vec<Ask>,
}

impl_one! {
    fn apply_sight(book: &TrustBook, sight: Sight, member: Option<(&str, &str)>, started_ms: Option<u64>) { let Sight { party, flags, mut catalog, manifest_doc, mut items, manifest_items } = sight; let Some((_, canonical)) = member.filter(|(w, c)| *w == party || *c == party) else { crate::pipeline::warn(&format!("a sighting named another party than the member sighted; not recorded party={party}")); return; }; let now = now_ms(); if flags & p::SIGHT_STALE != 0 { if !book.mark_stale(canonical, now) { crate::pipeline::warn(&format!("a stale sighting was not recorded party={canonical}")); } return; }
        if let Some(raw_doc) = manifest_doc { match jcs_sha256(&raw_doc) { Ok(d) => catalog = Some(d), Err(why) => { crate::pipeline::warn(&format!("manifest document JCS failed; marking stale party={canonical} why={why}")); book.mark_stale(canonical, now); return; } } } for (name, raw) in manifest_items { match jcs_sha256(&raw) { Ok(d) => items.push((name, d)), Err(why) => { crate::pipeline::warn(&format!("manifest item JCS failed; marking stale party={canonical} item={name} why={why}")); book.mark_stale(canonical, now); return; } } } let refs: Vec<(&str, [u8; 32])> = items.iter().map(|(n, d)| (n.as_str(), *d)).collect(); if !book.sight_at_started(canonical, catalog, &refs, now, started_ms.unwrap_or(now)) { crate::pipeline::warn(&format!("a plane sighting was not recorded party={canonical}")); } }
}

impl Asked {
    impl_one! {
        /// Whether anything is held.
        pub(crate) fn pending(&self) -> bool { !self.sights.is_empty() || !self.asks.is_empty() }
        #[cfg(test)]
        pub(crate) fn ended(self, book: &TrustBook, upstream: &str, read: bool) -> Result<(), String> { self.ended_for(book, (upstream, upstream), read, None) }
        pub(crate) fn ended_for(mut self, book: &TrustBook, member: (&str, &str), read: bool, started_ms: Option<u64>) -> Result<(), String> { if !read { self.sights.retain(|s| s.flags & p::SIGHT_STALE != 0); }
            if !self.sights.is_empty() || !self.asks.is_empty() { self.answer_for(book, Some(member), started_ms)?; } Ok(()) }
        pub(crate) fn answer(&mut self, book: &TrustBook, member: Option<&str>) -> Result<Option<Vec<u8>>, String> { self.answer_for(book, member.map(|m| (m, m)), None) }
        /// Takes `item` when it is a trust intent; hands it back otherwise.
        pub(crate) fn take<'o>(&mut self, item: PlaneOut<'o>) -> Option<PlaneOut<'o>> { match item { PlaneOut::Sight { party, flags, catalog, manifest_doc, items } => { let (mut hashed, mut raw_items) = (Vec::new(), Vec::new()); for rec in items.flatten() { if rec.tag == p::tag::TR_ITEM { if let Ok((n, at)) = rec.pair() { if let Ok(d) = at.try_into() { hashed.push((n.to_owned(), d)); } } } else if rec.tag == p::tag::TR_MANIFEST_ITEM { if let Ok((n, body)) = rec.pair() { raw_items.push((n.to_owned(), body.to_vec())); } } } self.sights.push(Sight { party: party.to_owned(), flags, catalog, manifest_doc: manifest_doc.map(|b| b.to_vec()), items: hashed, manifest_items: raw_items }); } PlaneOut::Trust { check, op, party, item } => self.asks.push(Ask::Judge { check, op, party: party.to_owned(), item: item.map(|(n, at)| (n.to_owned(), at)) }), PlaneOut::TrustVerify { check, party, payload, signatures } => self.asks.push(Ask::Verify { check, party: party.to_owned(), payload: payload.to_vec(), signatures: signatures.to_vec() }), other => return Some(other) } None }
        pub(crate) fn answer_for(&mut self, book: &TrustBook, member: Option<(&str, &str)>, started_ms: Option<u64>) -> Result<Option<Vec<u8>>, String> { for sight in self.sights.drain(..) { apply_sight(book, sight, member, started_ms); } if self.asks.is_empty() { return Ok(None); } let mut out = Reply::new(); for ask in self.asks.drain(..) { let (check, verdict, catalog, states, named) = match ask { Ask::Judge { check, op: TRUST_STATE, party, .. } => { let p = match member { Some((w, c)) if w == party => c, _ => party.as_str() }; let (v, c, st) = book.state(p); (check, v, c, st, String::new()) } Ask::Judge { check, party, item, .. } => { let p = match member { Some((w, c)) if w == party => c, _ => party.as_str() }; let it = item.as_ref().map(|(n, at)| (n.as_str(), *at)); (check, book.serves(p, it), None, Vec::new(), String::new()) } Ask::Verify { check, party, payload, signatures } => { let p = match member { Some((w, c)) if w == party => c, _ => party.as_str() }; let (v, nm) = book.verify(p, &payload, &signatures); (check, v, None, Vec::new(), nm) } }; let items: Vec<TrustItem<'_>> = states.iter().map(|(name, verdict, approved, sighted)| TrustItem { name, verdict: *verdict, approved: *approved, sighted: *sighted }).collect(); let answer = TrustAnswer { check, verdict, catalog, items: &items, named: &named }; encode_trust_answers(&mut out, &[answer]).map_err(|_| "the trust answers do not fit".to_owned())?; } Ok(Some(out.as_bytes().to_vec())) }
    }
}

const SCOPE: &str = "trust";
const SCHEMA: &str = "busbar.trust.v1";
const SEP: char = '\u{1f}';
const UNVERIFIED_SECS: u64 = 60;
const LATCHES_MAX: usize = 4096;

/// Planned or persisted trust ruling for a counterparty or item (`approved == None` means revoked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fact {
    pub party: String,
    pub item: Option<String>,
    pub approved: Option<String>,
    pub demoted: bool,
    pub declared: Approval,
}

/// Origin of a trust ruling (operator or kernel drift demotion).
#[derive(Clone, Copy, Debug)]
pub enum Decider<'a> {
    Principal(&'a str),
    Kernel,
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Worker-cached wall clock in milliseconds anchored to the tick-cached monotonic clock
/// (re-synced every 100 ms or after 64 consecutive identical monotonic observations).
pub(crate) fn cached_wall_ms() -> u64 {
    const RESYNC_NS: u64 = 100_000_000;
    const SAME_MONO_MAX: u16 = 64;
    thread_local! {
        static ANCHOR: std::cell::Cell<(u64, u64, u64, u16)> =
            const { std::cell::Cell::new((0, 0, 0, 0)) };
    }
    let mono = busbar_plugin_sdk::host_side::cached_mono_ns();
    ANCHOR.with(|c| {
        let (bm, bw, last_m, same) = c.get();
        let next_same = if mono == last_m {
            same.saturating_add(1)
        } else {
            0
        };
        let d = mono.saturating_sub(bm);
        if bw != 0 && mono != 0 && mono >= bm && d < RESYNC_NS && next_same < SAME_MONO_MAX {
            c.set((bm, bw, mono, next_same));
            bw.saturating_add(d / 1_000_000)
        } else {
            let w = now_ms();
            c.set((mono, w, mono, 0));
            w
        }
    })
}

impl_one! {
    fn string(text: &str) -> String { json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned()) }
    fn opt(text: Option<&str>) -> String { text.map_or_else(|| "null".to_owned(), string) }
}

// `R` ‖ framed(instance, counterparty[, item]).
pub(crate) fn ruling_key(instance: &str, party: &str, item: Option<&str>) -> Vec<u8> {
    let words = [Some(instance), Some(party), item].into_iter().flatten();
    let parts: Vec<&[u8]> = words.map(str::as_bytes).collect();
    crate::store::framed(b'R', &parts).unwrap_or_default()
}

// `D` ‖ instance ‖ US ‖ counterparty.
pub(crate) fn quarantine_key(instance: &str, party: &str) -> Vec<u8> {
    format!("D{instance}{SEP}{party}").into_bytes()
}

fn declared_json(approval: &Approval) -> String {
    match (&approval.root, &approval.fingerprint) {
        (Some(key), fingerprint) => format!(
            r#"{{"mechanism":{},"root":true,"peer_key":false,"key":{},"fingerprint":{}}}"#,
            opt(approval.mechanism.as_deref()),
            string(key),
            opt(fingerprint.as_deref())
        ),
        (None, Some(fingerprint)) => format!(
            r#"{{"mechanism":"fingerprint","root":false,"peer_key":false,"key":null,"fingerprint":{}}}"#,
            string(fingerprint)
        ),
        (None, None) => "null".to_owned(),
    }
}

pub(crate) fn ruling_json(
    instance: &str,
    fact: &Fact,
    decider: Decider<'_>,
    at: u64,
    operation: Option<&str>,
) -> String {
    let decided_by = match decider {
        Decider::Principal(id) => format!(r#"{{"kind":"principal","id":{}}}"#, string(id)),
        Decider::Kernel => r#"{"kind":"kernel"}"#.to_owned(),
    };
    let mut row = format!(
        r#"{{"instance":{},"counterparty":{},"item":{},"approved":{},"declared":{},"demoted":{},"decided_by":{decided_by},"decided_at":{at}"#,
        string(instance),
        string(&fact.party),
        opt(fact.item.as_deref()),
        opt(fact.approved.as_deref()),
        declared_json(&fact.declared),
        fact.demoted,
    );
    if let Some(operation) = operation {
        row.push_str(&format!(r#","operation":{}"#, string(operation)));
    }
    row.push('}');
    row
}

pub(crate) fn quarantine_json(instance: &str, party: &str, at: u64) -> String {
    format!(
        r#"{{"server":{},"reason":"quarantined","recorded_at":{at}}}"#,
        string(&format!("{instance}{SEP}{party}"))
    )
}

// Coalesces repeated Verify refusals per `(plane, destination, why)`, and refused self-serve mints per principal and
// reason, within `UNVERIFIED_SECS` (`;suppressed=<n>`).
#[derive(Debug, Default)]
pub(crate) struct Unverified {
    latches: BTreeMap<String, (u64, u64)>,
}

impl Unverified {
    /// The rows owed for repeats held back: each latch whose window has passed (every latch, at the drain) with a count,
    /// written as its resource and `;suppressed=<n>`; the count starts again.
    pub(crate) fn owed(&mut self, now: u64, drain: bool) -> Vec<String> {
        let mut out = Vec::new();
        for (key, (start, held)) in &mut self.latches {
            if *held > 0 && (drain || now.saturating_sub(*start) >= UNVERIFIED_SECS) {
                out.push(format!("{key};suppressed={held}"));
                *held = 0;
                *start = now;
            }
        }
        out
    }

    /// The row resource to write for this refusal at `now`, or `None` while its window holds it back.
    pub(crate) fn admit(&mut self, now: u64, plane: &str, dest: &str, why: &str) -> Option<String> {
        self.latch(now, format!("plane={plane} destination={dest} why={why}"))
    }

    /// The row to write for `key` at `now`, or `None` while its window holds it back.
    pub(crate) fn latch(&mut self, now: u64, key: String) -> Option<String> {
        if let Some((start, held)) = self.latches.get_mut(&key) {
            if now.saturating_sub(*start) < UNVERIFIED_SECS {
                *held += 1;
                return None;
            }
            let carried = std::mem::take(held);
            *start = now;
            return Some(if carried == 0 {
                key
            } else {
                format!("{key};suppressed={carried}")
            });
        }
        self.latches
            .retain(|_, (start, held)| *held > 0 || now.saturating_sub(*start) < UNVERIFIED_SECS);
        if self.latches.len() >= LATCHES_MAX {
            return None;
        }
        self.latches.insert(key.clone(), (now, 0));
        Some(key)
    }
}

impl TrustBook {
    /// The node's store keeps this book's rulings and quarantines (set once; the book is shared by every generation).
    pub fn attach(&self, store: &Arc<CoreStore>) {
        let _ = self.store.set(Arc::clone(store));
    }

    /// Each counterparty's decision epoch now: what a kept row read after this is judged against.
    pub fn epochs(&self) -> BTreeMap<String, u64> {
        self.lock()
            .iter()
            .map(|(name, s)| (name.clone(), s.epoch))
            .collect()
    }

    /// Replays store rows read at `read_at` without overwriting counterparties decided since that epoch.
    pub fn replay(&self, rows: &[(Vec<u8>, Vec<u8>)], read_at: &BTreeMap<String, u64>) {
        Self::replay_into(&self.label, &mut self.lock(), rows, read_at);
    }

    fn replay_into(
        label: &str,
        parties: &mut BTreeMap<String, Party>,
        rows: &[(Vec<u8>, Vec<u8>)],
        read_at: &BTreeMap<String, u64>,
    ) {
        let quarantined = format!("D{label}{SEP}");
        // A counterparty decided since the read keeps that decision; one the read did not know starts at epoch 0.
        let stale =
            |name: &str, s: &Party| read_at.get(name).map_or(s.epoch != 0, |at| *at != s.epoch);
        for (key, value) in rows {
            if let Some(party) = key.strip_prefix(quarantined.as_bytes()) {
                let party = String::from_utf8_lossy(party);
                let held = parties.get_mut(party.as_ref());
                if let Some(s) = held.filter(|s| !stale(&party, s)) {
                    let row = json::parse_value(value).ok();
                    let at = row.and_then(|row| row.get("recorded_at")?.as_u64());
                    s.quarantined = true;
                    s.last_drift_ms = s.last_drift_ms.max(at.map(|at| at.saturating_mul(1_000)));
                }
                continue;
            }
            let Ok(row) = json::parse_value(value) else {
                crate::pipeline::warn("trust persistence: a kept row is not JSON; not replayed");
                continue;
            };
            let text = |name: &str| row.get(name).and_then(|v| v.as_str()).map(str::to_owned);
            let (Some(instance), Some(party)) = (text("instance"), text("counterparty")) else {
                continue;
            };
            let item = text("item");
            if key.first() != Some(&b'R')
                || instance != label
                || *key != ruling_key(&instance, &party, item.as_deref())
            {
                continue;
            }
            let Some(s) = parties.get_mut(&party) else {
                continue;
            };
            let declared = row.get("declared").and_then(|v| json::to_string(v).ok());
            let expected = json::parse_value(declared_json(&s.declared).as_bytes())
                .ok()
                .and_then(|v| json::to_string(&v).ok());
            let approved = text("approved");
            let demoted = row.get("demoted").and_then(|v| v.as_bool()) == Some(true);
            // An operator's revocation outlives a changed declaration, as `readmit_into` keeps it.
            let null = row.get("approved").is_some_and(|v| v.is_null());
            let decider = row.get("decided_by").and_then(|by| member(by, "kind"));
            let revocation = null && !demoted && decider == Some("principal");
            if stale(&party, s) || (declared != expected && !revocation) {
                continue;
            }
            match (item, approved) {
                (Some(item), at) if demoted => {
                    if row.get("granted").and_then(|v| v.as_bool()) == Some(true) {
                        s.granted.insert(item.clone(), at.clone());
                    }
                    if s.approval(&item) == at.as_deref() {
                        s.demoted.insert(item);
                    }
                }
                (Some(item), at) => {
                    s.demoted.remove(&item);
                    s.granted.insert(item, at);
                }
                (None, Some(at)) => {
                    s.pinned = Some(at);
                    s.pending = false;
                    s.revoked = false;
                }
                (None, None) => s.revoked = true,
            }
        }
    }

    pub(crate) fn sweep(&self, drain: bool) -> Vec<String> {
        crate::lock_of(&self.unverified).owed(crate::authn::now_s(), drain)
    }
}

fn identified(key: &[u8], value: &[u8]) -> bool {
    let Ok(row) = json::parse_value(value) else {
        return false;
    };
    let named = match key.first() {
        Some(b'D') => member(&row, "server").map(|server| format!("D{server}").into_bytes()),
        Some(b'R') => member(&row, "instance")
            .zip(member(&row, "counterparty"))
            .map(|(instance, party)| ruling_key(instance, party, member(&row, "item"))),
        _ => None,
    };
    named.as_deref() == Some(key)
}

/// Reads all stored trust rows; fails closed if any row does not match its key.
pub async fn kept_rows(store: &CoreStore) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let scope = Scope::host_private(SCOPE).map_err(|e| format!("{e:?}"))?;
    let mut rows = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = store
            .scan(&scope, SCHEMA, b"", after.as_deref())
            .await
            .map_err(|e| format!("{e:?}"))?;
        for (key, value) in page.rows {
            if !identified(&key, value.as_slice()) {
                return Err("trust persistence: a kept row is not the one its key names".to_owned());
            }
            rows.push((key, value.as_slice().to_vec()));
        }
        after = page.next;
        if after.is_none() {
            break;
        }
    }
    Ok(rows)
}

impl TrustBook {
    impl_one! {
        /// Whether any sighting quarantine or demotion is queued for store persistence.
        pub(crate) fn has_owed(&self) -> bool { self.has_owed.load(Ordering::Acquire) }
        /// The keys whose newest row is not in the store yet.
        pub(crate) fn owed_keys(&self) -> Vec<Vec<u8>> { crate::lock_of(&self.owed).keys().cloned().collect() }
    }

    /// Flushes queued sighting quarantines and demotions to the store; a row stays queued until it is written.
    pub async fn flush(&self) {
        if !self.has_owed.load(Ordering::Acquire) {
            return;
        }
        let _writing = self.writer.lock().await;
        let queued: Vec<(Vec<u8>, Option<String>)> = {
            let owed = crate::lock_of(&self.owed);
            owed.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let (Some(store), Ok(scope)) = (self.store.get(), Scope::host_private(SCOPE)) else {
            crate::pipeline::warn(
                "trust persistence: no store keeps a sighting's quarantine or demotion",
            );
            let mut owed = crate::lock_of(&self.owed);
            owed.clear();
            self.has_owed.store(false, Ordering::Release);
            return;
        };
        let mut unkept = false;
        for chunk in queued.chunks(128) {
            let ops: Vec<Op<'_>> = chunk
                .iter()
                .map(|(key, row)| match row {
                    Some(row) => Op::Put {
                        scope: &scope,
                        schema: SCHEMA,
                        key,
                        value: row.as_bytes(),
                    },
                    None => Op::Delete {
                        scope: &scope,
                        schema: SCHEMA,
                        key,
                    },
                })
                .collect();
            if !matches!(store.commit(&ops).await, Ok(Outcome::Applied)) {
                unkept = true;
                continue;
            }
            let mut owed = crate::lock_of(&self.owed);
            for (key, row) in chunk {
                if owed.get(key) == Some(row) {
                    owed.remove(key);
                }
            }
            self.has_owed.store(!owed.is_empty(), Ordering::Release);
        }
        if unkept {
            crate::pipeline::warn(
                "trust persistence: a sighting's quarantine or demotion was not kept; still owed",
            );
        }
    }

    /// The destination_unverified row resource for a Verify refusal of `dest` (`why`), when its latch writes one.
    pub(crate) fn unverified(&self, plane: &str, dest: &str, why: &str) -> Option<String> {
        crate::lock_of(&self.unverified).admit(crate::authn::now_s(), plane, dest, why)
    }
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
