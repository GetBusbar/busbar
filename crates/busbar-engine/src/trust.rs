// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust book (rc1's `trust::book` and `plane_book`, IF §12.14): what one plane instance's counterparties (the
//! registrations of a plane the provider catalog does not serve) were seen at and what the operator approved. A
//! plane states what it saw (SIGHT) and asks whether something may serve (TRUST_SERVES), how a counterparty stands
//! (TRUST_STATE) or whether a document is signed by the counterparty's root (TRUST_VERIFY); the operator approves
//! a sighted item (`POST /{term}/{name}/approve`). Core reads every word as opaque text beyond equality. The
//! operator's approvals live in this process (a reload starts from the configured approvals).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use busbar_config::Approval;

use crate::store::{CoreStore, Op, Outcome, Scope};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::host_side::codec::plane::out::PlaneOut;
use busbar_plugin_sdk::host_side::codec::plane::{encode_trust_answers, TrustAnswer, TrustItem};
use busbar_plugin_sdk::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::plane::{
    DISTRUST_CHANGED, DISTRUST_NONE, DISTRUST_NOT_APPROVED, DISTRUST_QUARANTINED, DISTRUST_UNKNOWN,
    DISTRUST_UNKNOWN_ITEM, DISTRUST_UNSIGHTED, SIGNED_ALGORITHM, SIGNED_CRITICAL,
    SIGNED_MALFORMED_HEADER, SIGNED_MALFORMED_ROOT, SIGNED_MALFORMED_SIGNATURE, SIGNED_NONE,
    SIGNED_NOT_BY_ROOT, SIGNED_TOO_MANY, SIGNED_VERIFIED, TRUST_STATE,
};
use busbar_plugin_sdk::records::Reply;

/// The most distinct items one counterparty holds sightings for (rc1's `MAX_SUBJECT_ITEMS`).
const MAX_ITEMS: usize = 4096;
/// The longest item name, and the longest `named` text of a TRUST_VERIFY answer (rc1's `MAX_NAMED`).
const MAX_NAMED: usize = 128;
/// The most signatures one TRUST_VERIFY weighs.
const MAX_SIGNATURES: usize = 8;
/// The one JWS algorithm a root verifies.
const ALGORITHM: &str = "EdDSA";

/// One counterparty's state (rc1's `Subject`).
#[derive(Clone, Debug, Default)]
struct Party {
    /// Bumped by every decision and kept demotion or quarantine: a kept row read before it changed is not replayed
    /// over it (rc1's `decision_epoch`).
    epoch: u64,
    /// The declaration it was admitted under (its `trust:` approval): a ruling outlives a generation only over the
    /// same one.
    declared: Approval,
    /// The catalogue hash sightings are judged against: the declared fingerprint, or the one the operator approved.
    pinned: Option<String>,
    /// The pin is a declared fingerprint the operator has not approved yet.
    pending: bool,
    /// The catalogue hash the last sighting reported.
    last_seen: Option<String>,
    quarantined: bool,
    /// The operator revoked the counterparty: nothing at it is trusted until it is approved again.
    revoked: bool,
    /// A sighting has matched the pin since it was set.
    confirmed: bool,
    /// The operator's item rulings: `Some(digest)` approved at it, `None` revoked.
    granted: BTreeMap<String, Option<String>>,
    /// Each item's last sighting.
    items: BTreeMap<String, String>,
    /// The items demoted by drift: refused until the operator decides them again.
    demoted: BTreeSet<String>,
    /// rc1's re-verify `Ledger`: when its catalogue was last sighted and last drifted, and how many drifts were seen.
    last_checked_ms: Option<u64>,
    last_drift_ms: Option<u64>,
    drift_observations: u64,
}

/// What `declared` approves `item` at.
fn configured<'a>(declared: &'a Approval, item: &str) -> Option<&'a str> {
    let mut items = declared.items.iter();
    items.find(|(n, _)| n == item).map(|(_, d)| d.as_str())
}

impl Party {
    fn approval(&self, item: &str) -> Option<&str> {
        match self.granted.get(item) {
            Some(decided) => decided.as_deref(),
            None => configured(&self.declared, item),
        }
    }

    /// Whether it is declared under the pin of `approval` (rc1's `DeclaredPin`: all but the item approvals).
    fn pinned_as(&self, approval: &Approval) -> bool {
        declared_json(&self.declared) == declared_json(approval)
    }

    /// rc1's `is_due` under the zero cadence every approval has: never sighted, or the clock went backwards since.
    fn due(&self, now_ms: u64) -> bool {
        self.last_checked_ms.is_none_or(|at| now_ms < at)
    }

    fn unapproved(&self) -> bool {
        self.pinned.is_none() || self.revoked || self.pending
    }

    /// The counterparty's state word (rc1's `KeyState`, as `GET /trust` names it).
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

    /// One item's state word.
    fn item_state(&self, item: &str) -> &'static str {
        let (approved, seen) = (
            self.approval(item),
            self.items.get(item).map(String::as_str),
        );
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

    /// The key row of the counterparty (`item`: `None`) or of one item there, as `GET /trust` lists it.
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

    /// Every item it holds a sighting, a ruling or a configured approval of, in name order.
    fn names(&self) -> BTreeSet<&str> {
        let mut names: BTreeSet<&str> = self.items.keys().map(String::as_str).collect();
        names.extend(self.granted.keys().map(String::as_str));
        names.extend(self.declared.items.iter().map(|(n, _)| n.as_str()));
        names
    }
}

/// One trust action of the book (rc1's `TrustAudit`, the `busbar::audit` target): names and verdict numbers only,
/// never a payload.
fn audit(action: &str, party: &str, detail: &str) {
    eprintln!(" INFO busbar::audit: {action} party={party} detail={detail}");
}

/// `sha256:<hex>` of a digest.
fn text(digest: &[u8; 32]) -> String {
    format!("sha256:{}", codec::hex_lower(digest))
}

/// The digest of a `sha256:<hex>` text.
fn digest(text: &str) -> Option<[u8; 32]> {
    let hex = text.strip_prefix("sha256:")?;
    codec::hex_decode(hex.as_bytes())?
        .as_slice()
        .try_into()
        .ok()
}

/// One item of a TRUST_STATE answer: its name, verdict, approved and sighted digests.
pub type ItemState = (String, u32, Option<[u8; 32]>, Option<[u8; 32]>);

/// One trust key as `GET /trust` lists it (rc1's `TrustKeyRow`): the counterparty, the item (`None` for the
/// counterparty's own row), its state word, what it is approved at and what it was last sighted at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRow {
    pub counterparty: String,
    pub item: Option<String>,
    pub state: &'static str,
    pub approved: Option<String>,
    pub seen: Option<String>,
}

/// One counterparty's trust facts (rc1's `CounterpartyFacts`, the `core/trust` `subjects` view).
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

/// Why an operator's decision was not made (rc1's `TrustRefused`: its reason word, then its message).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undecided {
    /// No such key.
    Unknown,
    /// The key names more than one row, or the member more than one sighted item.
    Ambiguous,
    /// Nothing was ever sighted for the key to be approved at.
    NothingSighted,
    /// What the operator reviewed is not what the key is at now.
    Stale,
    /// No store keeps the book's rulings on this node.
    Unavailable,
    /// The store did not apply the write: nothing was decided.
    Unkept,
}

/// One plane instance's trust book.
#[derive(Debug, Default)]
pub struct TrustBook {
    /// The plane instance label its kept rows are written under (rc1's instance name: `a2a`, `mcp`).
    label: String,
    parties: Mutex<BTreeMap<String, Party>>,
    /// Fast-path guard: avoids locking `parties` when the book tracks no counterparties.
    has_parties: AtomicBool,
    /// The node's store, which keeps the rulings and quarantines (none: nothing is decided).
    store: OnceLock<Arc<CoreStore>>,
    /// What the book's own sightings owe the store (a quarantine kept or cleared, an item's demotion): each key and
    /// its row (`None`: delete).
    owed: Mutex<Vec<(Vec<u8>, Option<String>)>>,
    /// Fast-path guard: avoids locking `owed` in `flush()` when no sightings owe writes.
    has_owed: AtomicBool,
    /// The latch of the Verify refusals written to the audit chain.
    unverified: Mutex<Unverified>,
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
        self.parties.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Re-admits the counterparties a new generation declares, under the book's one lock (rc1's A2T-RELOAD: one book
    /// for every generation, so a decision made while a generation is built, or by a request still on the one before,
    /// is never lost). A counterparty declared under the same pin (its root key and fingerprint) keeps everything: its
    /// rulings, demotions, quarantine and sightings. One whose pin changed starts afresh but for a revocation, which
    /// only the operator lifts. One no longer declared is gone.
    /// The generation's kept rows are replayed under the same lock ([`TrustBook::replay`], rc1's admission before
    /// publication): no request ever reads the re-admitted book without the rows read for it.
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
                    // rc1: a configuration approving a demoted item at another digest is the operator deciding it.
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
                    ..fresh
                },
                None => fresh,
            };
            next.insert(name.clone(), party);
        }
        *held = next;
    }

    /// Whether `party` is one of this book's counterparties.
    pub fn holds(&self, party: &str) -> bool {
        if !self.has_parties.load(Ordering::Acquire) {
            return false;
        }
        self.lock().contains_key(party)
    }

    /// SIGHT (rc1's `sight` and `sight_item`): the catalogue hash and each item's digest the plane saw at `party`.
    /// A catalogue off its approved pin quarantines the counterparty, one back at it clears the quarantine (the
    /// recovery backoff of an approval is zero); an item off its approval is demoted until the operator decides it.
    /// False when it was not recorded whole: no such counterparty, or an item it may not hold (which ends it).
    pub fn sight(
        &self,
        party: &str,
        catalog: Option<[u8; 32]>,
        items: &[(&str, [u8; 32])],
    ) -> bool {
        self.sight_at(party, catalog, items, now_ms())
    }

    fn sight_at(
        &self,
        party: &str,
        catalog: Option<[u8; 32]>,
        items: &[(&str, [u8; 32])],
        now_ms: u64,
    ) -> bool {
        let mut owed = Vec::new();
        let mut parties = self.lock();
        let Some(s) = parties.get_mut(party) else {
            return false;
        };
        let mut whole = true;
        if let Some(catalog) = catalog {
            let hash = text(&catalog);
            s.last_checked_ms = Some(now_ms);
            let at_pin = s.pinned.as_deref() == Some(hash.as_str());
            s.last_seen = Some(hash);
            if s.pinned.is_some() {
                if s.pending && !s.quarantined {
                    s.confirmed = at_pin;
                } else if !at_pin {
                    s.drift_observations += 1;
                    s.last_drift_ms = Some(now_ms);
                    if !s.quarantined {
                        audit("trust_drift", party, "");
                        let row = quarantine_json(&self.label, party, now_ms / 1_000);
                        owed.push((quarantine_key(&self.label, party), Some(row)));
                        s.epoch += 1;
                    }
                    s.quarantined = true;
                } else if !s.quarantined || s.last_drift_ms.is_none_or(|at| at <= now_ms) {
                    if s.quarantined {
                        owed.push((quarantine_key(&self.label, party), None));
                        s.epoch += 1;
                    }
                    s.quarantined = false;
                    s.confirmed = true;
                }
            }
        }
        for (item, seen) in items {
            let known = s.items.contains_key(*item);
            if item.len() > MAX_NAMED || (!known && s.items.len() >= MAX_ITEMS) {
                whole = false;
                break;
            }
            let seen = text(seen);
            let moved = s
                .approval(item)
                .filter(|at| *at != seen && !s.demoted.contains(*item))
                .map(str::to_owned);
            if let Some(at) = moved {
                // rc1's kernel demotion: kept as a ruling row the item's next decision replaces.
                audit("trust_drift", party, item);
                let fact = Fact {
                    party: party.to_owned(),
                    item: Some((*item).to_owned()),
                    approved: Some(at),
                    demoted: true,
                    declared: s.declared.clone(),
                };
                let row = ruling_json(&self.label, &fact, Decider::Kernel, now_ms / 1_000, None);
                owed.push((ruling_key(&self.label, party, Some(item)), Some(row)));
                s.demoted.insert((*item).to_owned());
                s.epoch += 1;
            }
            s.items.insert((*item).to_owned(), seen);
        }
        drop(parties);
        if !owed.is_empty() {
            let mut slot = self.owed.lock().unwrap_or_else(PoisonError::into_inner);
            slot.extend(owed);
            self.has_owed.store(true, Ordering::Release);
        }
        whole
    }

    /// Whether `party` is due a sighting at `now_ms` (rc1's `due_one`, which the probers ask on each tick).
    pub fn due(&self, party: &str, now_ms: u64) -> bool {
        self.lock().get(party).is_some_and(|s| s.due(now_ms))
    }

    /// Every counterparty's trust facts, in name order (rc1's `counterparties`).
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

    /// TRUST_SERVES (rc1's `judge`): DISTRUST_NONE or the verdict that refuses `item` (with the digest it is offered
    /// at now, else its last sighting), or the counterparty as a whole.
    pub fn serves(&self, party: &str, item: Option<(&str, Option<[u8; 32]>)>) -> u32 {
        let parties = self.lock();
        let Some(s) = parties.get(party) else {
            return DISTRUST_UNKNOWN;
        };
        let offered = item.and_then(|(_, at)| at).map(|at| text(&at));
        Self::judge(s, item.map(|(name, _)| name), offered.as_deref())
    }

    fn judge(s: &Party, item: Option<&str>, offered: Option<&str>) -> u32 {
        if s.quarantined {
            return DISTRUST_QUARANTINED;
        }
        if s.revoked || s.pending {
            return DISTRUST_NOT_APPROVED;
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

    /// Core's Verify of a routed destination (rc1's `verify_destination`): DISTRUST_NONE when the operator approved
    /// routing to `party` at all (its catalogue, or an item there).
    pub fn destination(&self, party: &str) -> u32 {
        if !self.has_parties.load(Ordering::Acquire) {
            return DISTRUST_UNKNOWN;
        }
        let parties = self.lock();
        let Some(s) = parties.get(party) else {
            return DISTRUST_UNKNOWN;
        };
        // The counterparty as a whole, as a TRUST_SERVES judges it; an item approval routes to it too.
        let item_approved = s.granted.values().any(Option::is_some)
            || s.declared
                .items
                .iter()
                .any(|(item, _)| !matches!(s.granted.get(item), Some(None)));
        match Self::judge(s, None, None) {
            DISTRUST_UNSIGHTED | DISTRUST_NOT_APPROVED
                if item_approved && !s.revoked && !s.pending =>
            {
                DISTRUST_NONE
            }
            verdict => verdict,
        }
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
                (
                    name.to_owned(),
                    Self::judge(s, Some(name), None),
                    approved,
                    sighted,
                )
            })
            .collect();
        let catalog = s.last_seen.as_deref().and_then(digest);
        (Self::judge(s, None, None), catalog, items)
    }

    /// Every trust key (rc1's `rows`): each counterparty's own row, then its items', in name order.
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

    /// The operator's decision about one key (rc1's `rule` then `apply`): approve it at what it was last sighted at,
    /// or revoke it. `reviewed` must be its current sighting (an approval) or its sighting or approval (a
    /// revocation), so a key that moved since it was reviewed is never decided unseen. The key's row after.
    /// rc1's `rule`: the decision about one key, judged against what the operator reviewed, not yet applied.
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

    /// rc1's `apply`: a decided fact into the book, unless its counterparty's declaration changed since; the key's row
    /// after.
    pub fn apply(&self, fact: &Fact) -> Result<KeyRow, Undecided> {
        let mut parties = self.lock();
        let s = parties.get_mut(&fact.party).ok_or(Undecided::Unknown)?;
        if !s.pinned_as(&fact.declared) {
            return Err(Undecided::Stale);
        }
        s.epoch += 1;
        match (&fact.item, &fact.approved) {
            (None, Some(at)) => {
                s.confirmed = s.pinned.as_ref() == Some(at) && s.confirmed;
                s.pinned = Some(at.clone());
                s.pending = false;
                s.quarantined = false;
                s.revoked = false;
                s.last_drift_ms = None;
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
        Ok(s.row(&fact.party, fact.item.as_deref()))
    }

    /// The operator's decision kept durably, then applied (rc1's `CoreTrustBook::decide`): ruled against what was
    /// reviewed, written to the store as rc1's `RulingRow` (an approval of the counterparty clearing its kept
    /// quarantine in the same commit), applied only once the store applied it. No store, or a write the store did not
    /// apply, decides nothing.
    pub async fn decide(
        &self,
        (party, item): (&str, Option<&str>),
        ruling: Ruling,
        reviewed: Reviewed<'_>,
        (actor, operation): (&str, Option<&str>),
    ) -> Result<KeyRow, Undecided> {
        let store = self.store.get().ok_or(Undecided::Unavailable)?;
        let fact = self.plan(party, item, ruling, reviewed)?;
        let row = ruling_json(
            &self.label,
            &fact,
            Decider::Principal(actor),
            now_secs(),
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

    /// The one item sighted at `party` (rc1's `member_approve` key lookup): its name.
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

    /// TRUST_VERIFY (rc1's `signed::verify`): `signatures` (a JSON array of `{protected, signature}`; empty = none)
    /// over `payload`, under `party`'s root. The SIGNED_* verdict and the name a refusal names.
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

/// An Ed25519 SubjectPublicKeyInfo in standard base64, as a key; `None` for anything else.
fn root_key(spki: &str) -> Option<busbar_crypto::ed25519::VerifyingKey> {
    // rc1's `signed::root_key`: the RFC 8410 head, then 32 key bytes that are a point on the curve.
    let der = codec::base64_decode(spki.trim().as_bytes())?;
    let raw: [u8; 32] = der
        .as_slice()
        .strip_prefix(&ED25519_SPKI_HEAD[..])?
        .try_into()
        .ok()?;
    busbar_crypto::ed25519::validate_public_key(&raw).ok()?;
    busbar_crypto::ed25519::VerifyingKey::from_bytes(&raw).ok()
}

/// The Ed25519 SubjectPublicKeyInfo DER head (RFC 8410) a root key starts with.
const ED25519_SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// rc1's rule for a sighting fetch (W_SIGHT, `port_egress`): it is the operator's own act, so a caller's request stating
/// it reaches no member (`Err`: refused not trusted); an operator's reaches only the one member its W_UPSTREAM pins
/// (`pinned`), else it is refused. `Ok(Some)`: the member a sighting walks; `Ok(None)`: no sighting.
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

/// The text of `value`'s member `name`.
fn member<'v>(value: &'v json::Value, name: &str) -> Option<&'v str> {
    value.get(name).and_then(|v| v.as_str())
}

/// rc1's `signed::verify`: the signatures document (a JSON array of `{protected, signature}`) over `payload` under
/// `root`, each header JSON naming `EdDSA` and no `crit`.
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
    let list = doc
        .as_array()
        .filter(|list| !list.is_empty())
        .ok_or_else(|| refused(SIGNED_NONE))?;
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
            let first = crit
                .as_array()
                .and_then(|c| c.iter().next())
                .and_then(|v| v.as_str());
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

/// One SIGHT: the party, its catalogue fingerprint, and its items' digests.
type Sight = (String, Option<[u8; 32]>, Vec<(String, [u8; 32])>);

/// The trust intents of plane answers (SIGHT, TRUST), held until core applies the sightings and answers the asks.
#[derive(Default)]
pub(crate) struct Asked {
    sights: Vec<Sight>,
    asks: Vec<Ask>,
}

impl Asked {
    /// Takes `item` when it is a trust intent; hands it back otherwise.
    pub(crate) fn take<'o>(&mut self, item: PlaneOut<'o>) -> Option<PlaneOut<'o>> {
        match item {
            PlaneOut::Sight {
                party,
                catalog,
                items,
            } => {
                let items = items
                    .flatten()
                    .filter(|rec| rec.tag == p::tag::TR_ITEM)
                    .filter_map(|rec| {
                        let (name, at) = rec.pair().ok()?;
                        Some((name.to_owned(), at.try_into().ok()?))
                    })
                    .collect();
                self.sights.push((party.to_owned(), catalog, items));
            }
            PlaneOut::Trust {
                check,
                op,
                party,
                item,
            } => self.asks.push(Ask::Judge {
                check,
                op,
                party: party.to_owned(),
                item: item.map(|(name, at)| (name.to_owned(), at)),
            }),
            PlaneOut::TrustVerify {
                check,
                party,
                payload,
                signatures,
            } => self.asks.push(Ask::Verify {
                check,
                party: party.to_owned(),
                payload: payload.to_vec(),
                signatures: signatures.to_vec(),
            }),
            other => return Some(other),
        }
        None
    }

    /// Whether anything is held.
    pub(crate) fn pending(&self) -> bool {
        !self.sights.is_empty() || !self.asks.is_empty()
    }

    /// What a sighting's `end` stated of `upstream`, the member sighted: its sightings recorded when its reply was read
    /// whole (`read`); nothing is left to answer.
    pub(crate) fn ended(
        mut self,
        book: &TrustBook,
        upstream: &str,
        read: bool,
    ) -> Result<(), String> {
        if read {
            self.answer(book, Some(upstream))?;
        }
        Ok(())
    }

    /// Applies the held sightings to `book`, then answers the held asks: the P_TRUST piece (TRUST_ANS* in intent
    /// order), when any was asked.
    /// A sighting is recorded only for `member`, the configured upstream the answer was read from (rc1's
    /// `port_upstream`): one naming another party, or stated with no member in hand, is not recorded.
    pub(crate) fn answer(
        &mut self,
        book: &TrustBook,
        member: Option<&str>,
    ) -> Result<Option<Vec<u8>>, String> {
        for (party, catalog, items) in self.sights.drain(..) {
            if member != Some(party.as_str()) {
                crate::pipeline::warn(&format!(
                    "a sighting named another party than the member sighted; not recorded party={party}"
                ));
                continue;
            }
            let items: Vec<(&str, [u8; 32])> =
                items.iter().map(|(n, d)| (n.as_str(), *d)).collect();
            if !book.sight(&party, catalog, &items) {
                crate::pipeline::warn(&format!("a plane sighting was not recorded party={party}"));
            }
        }
        if self.asks.is_empty() {
            return Ok(None);
        }
        let mut out = Reply::new();
        for ask in self.asks.drain(..) {
            let (check, verdict, catalog, states, named) = match ask {
                Ask::Judge {
                    check,
                    op: TRUST_STATE,
                    party,
                    ..
                } => {
                    let (verdict, catalog, states) = book.state(&party);
                    (check, verdict, catalog, states, String::new())
                }
                Ask::Judge {
                    check, party, item, ..
                } => {
                    let item = item.as_ref().map(|(name, at)| (name.as_str(), *at));
                    let verdict = book.serves(&party, item);
                    (check, verdict, None, Vec::new(), String::new())
                }
                Ask::Verify {
                    check,
                    party,
                    payload,
                    signatures,
                } => {
                    let (verdict, named) = book.verify(&party, &payload, &signatures);
                    (check, verdict, None, Vec::new(), named)
                }
            };
            let items: Vec<TrustItem<'_>> = states
                .iter()
                .map(|(name, verdict, approved, sighted)| TrustItem {
                    name,
                    verdict: *verdict,
                    approved: *approved,
                    sighted: *sighted,
                })
                .collect();
            // One TRUST_ANS per TRUST, in intent order: encoded one by one, as the encoder writes a list.
            let answer = TrustAnswer {
                check,
                verdict,
                catalog,
                items: &items,
                named: &named,
            };
            encode_trust_answers(&mut out, &[answer])
                .map_err(|_| "the trust answers do not fit".to_owned())?;
        }
        Ok(Some(out.as_bytes().to_vec()))
    }
}

/// The host-private scope and schema the book's rulings and quarantines are kept under (rc1's `DemotionRecord`).
const SCOPE: &str = "trust";
const SCHEMA: &str = "busbar.trust.v1";
/// rc1's `DEMOTION_SEP`: between a quarantine row's instance and counterparty.
const SEP: char = '\u{1f}';
/// How long one Verify refusal latch holds back its repeats (rc1's `UNVERIFIED_WINDOW_SECS`).
const UNVERIFIED_SECS: u64 = 60;
/// The most latches held; past it a refusal is not written (counted nowhere, as rc1's full gate).
const LATCHES_MAX: usize = 4096;

/// One decision about a key, ruled and not yet applied (rc1's `RulingRow`'s facts): the counterparty, the item, what
/// it is approved at (`None`: revoked), whether it is the kernel's demotion of that approval, and the declaration it
/// was ruled under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fact {
    pub party: String,
    pub item: Option<String>,
    pub approved: Option<String>,
    pub demoted: bool,
    pub declared: Approval,
}

/// Who decided (rc1's `DecidedBy`).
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

fn now_secs() -> u64 {
    now_ms() / 1_000
}

/// `text` as a JSON string.
fn string(text: &str) -> String {
    json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned())
}

fn opt(text: Option<&str>) -> String {
    text.map_or_else(|| "null".to_owned(), string)
}

/// rc1's kept ruling key: `R` ‖ framed(instance, counterparty[, item]).
pub(crate) fn ruling_key(instance: &str, party: &str, item: Option<&str>) -> Vec<u8> {
    let parts: Vec<&[u8]> = [Some(instance), Some(party), item]
        .into_iter()
        .flatten()
        .map(str::as_bytes)
        .collect();
    crate::store::framed(b'R', &parts).unwrap_or_default()
}

/// rc1's kept quarantine key: `D` ‖ instance US counterparty.
pub(crate) fn quarantine_key(instance: &str, party: &str) -> Vec<u8> {
    format!("D{instance}{SEP}{party}").into_bytes()
}

/// The declaration a ruling is made under (rc1's `DeclaredPin`, from `approval_entry`), as JSON: the root, or a
/// catalogue fingerprint alone, or `null`.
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

/// rc1's `RulingRow` JSON of `fact`, decided by `decider` at `at` (UNIX seconds).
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

/// rc1's `DemotionRow` JSON of a kept quarantine (its historical `server` member: instance US counterparty).
pub(crate) fn quarantine_json(instance: &str, party: &str, at: u64) -> String {
    format!(
        r#"{{"server":{},"reason":"quarantined","recorded_at":{at}}}"#,
        string(&format!("{instance}{SEP}{party}"))
    )
}

/// The latch of the Verify refusals written to the audit chain (rc1's `unverified_into`): the first refusal of a
/// (plane, destination, why) in its window is one row; the others are held back and counted, carried by the next row
/// (`;suppressed=<n>`).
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
        let key = format!("plane={plane} destination={dest} why={why}");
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

    /// Replays the kept rows `rows` (each its key and JSON) read since `read_at` (rc1's `admit_read_since` and
    /// `replay_decision`): this instance's quarantines, and its rulings made under the declaration the counterparty is
    /// admitted with, never over a decision made after the rows were read.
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
        for (key, value) in rows {
            if let Some(party) = key.strip_prefix(quarantined.as_bytes()) {
                let party = String::from_utf8_lossy(party);
                if let Some(s) = parties.get_mut(party.as_ref()) {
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
            // A counterparty decided since the read keeps that decision; one the read did not know starts at epoch 0.
            if read_at
                .get(&party)
                .map_or(s.epoch != 0, |at| *at != s.epoch)
                || declared != expected
            {
                continue;
            }
            let approved = text("approved");
            let demoted = row.get("demoted").and_then(|v| v.as_bool()) == Some(true);
            match (item, approved) {
                (Some(item), at) if demoted => {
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

    /// The latched Verify refusals whose window has passed (every one, at the drain) with repeats held back: one row
    /// resource each, carrying its count (rc1's once-a-minute sweep and its last pass).
    pub(crate) fn sweep(&self, drain: bool) -> Vec<String> {
        self.unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .owed(now_secs(), drain)
    }
}

/// Whether the kept row `value` is the one its `key` names (rc1's snapshot: a ruling or a quarantine, its key made of
/// its own names).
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

/// Every row the store keeps for the trust books (rc1's `DemotionRecord::snapshot`): each key and its JSON. A row that
/// is not its key's refuses the read: nothing is served on trust it cannot read.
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
    /// Writes what the book's own sightings owe the store (rc1 keeps a sighting's quarantine and demotion before
    /// answering it); a write the store did not apply is owed again, and said.
    pub async fn flush(&self) {
        if !self.has_owed.load(Ordering::Acquire) {
            return;
        }
        let owed = {
            let mut slot = self.owed.lock().unwrap_or_else(PoisonError::into_inner);
            self.has_owed.store(false, Ordering::Release);
            std::mem::take(&mut *slot)
        };
        if owed.is_empty() {
            return;
        }
        let (Some(store), Ok(scope)) = (self.store.get(), Scope::host_private(SCOPE)) else {
            crate::pipeline::warn(
                "trust persistence: no store keeps a sighting's quarantine or demotion",
            );
            return;
        };
        let mut unkept = Vec::new();
        for (key, row) in owed {
            let op = match &row {
                Some(row) => Op::Put {
                    scope: &scope,
                    schema: SCHEMA,
                    key: &key,
                    value: row.as_bytes(),
                },
                None => Op::Delete {
                    scope: &scope,
                    schema: SCHEMA,
                    key: &key,
                },
            };
            if !matches!(store.commit(&[op]).await, Ok(Outcome::Applied)) {
                unkept.push((key, row));
            }
        }
        if !unkept.is_empty() {
            crate::pipeline::warn(
                "trust persistence: a sighting's quarantine or demotion was not kept; owed again",
            );
            let mut owed = self.owed.lock().unwrap_or_else(PoisonError::into_inner);
            unkept.extend(owed.drain(..));
            unkept.truncate(LATCHES_MAX);
            *owed = unkept;
            self.has_owed.store(true, Ordering::Release);
        }
    }

    /// The destination_unverified row resource for a Verify refusal of `dest` (`why`), when its latch writes one.
    pub(crate) fn unverified(&self, plane: &str, dest: &str, why: &str) -> Option<String> {
        self.unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(now_secs(), plane, dest, why)
    }
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
