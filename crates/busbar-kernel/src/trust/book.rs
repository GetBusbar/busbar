// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use super::reverify::Ledger;
use super::section::{DeclaredPin, TrustEntry};

/// What a sighting answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sight {
    /// Not approved: never approved, approved at nothing yet, revoked, or a declared fingerprint
    /// the operator has not approved. A sighting pins nothing.
    New,
    /// The pinned catalogue.
    Same,
    /// The catalogue moved from its pin; the counterparty is demoted from now on.
    Drifted,
    /// The counterparty is demoted.
    Quarantined,
}

/// What a sighting asks the caller to write through the durable demotion record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Nothing.
    None,
    /// Record the demotion.
    Demote,
    /// Clear the demotion.
    Clear,
}

/// The most distinct items one counterparty holds sightings for. Item names come from the
/// counterparty's own catalogue (the names of what the far end serves), so the set is bounded here rather
/// than by whatever the far end offers: 4096 is past any real catalogue, and a sighting of a new item
/// past it is refused, never held.
pub(crate) const MAX_SUBJECT_ITEMS: usize = 4096;

/// Why a sighting was not judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unjudged {
    /// The instance was never admitted.
    UnknownInstance,
    /// The instance declares no such counterparty.
    UnknownCounterparty,
    /// The item was not taken: its name is longer than `MAX_NAMED` bytes, or
    /// the counterparty already holds `MAX_SUBJECT_ITEMS` distinct items and this is a new one.
    ItemRefused,
}

/// One counterparty's state.
#[derive(Debug, Clone, Default)]
struct Subject {
    /// Identity of the local mutation boundary. Snapshots keep the old allocation alive, so a
    /// completed mutation cannot wrap a counter or reuse an identity underneath a fleet read.
    decision_epoch: Arc<()>,
    /// The catalogue hash sightings are judged against: the declared fingerprint, or the one the
    /// operator approved.
    pinned: Option<String>,
    /// The pin is a declared fingerprint the operator has not approved: intent, not an approval.
    /// Every sighting answers [`Sight::New`] and drifts nothing, and the Approve step refuses the
    /// counterparty and every item there, until [`TrustBook::decide`] approves it.
    pending: bool,
    /// The catalogue hash the last sighting reported.
    last_seen: Option<String>,
    quarantined: bool,
    /// The operator revoked the counterparty: nothing at it is trusted until it is approved again.
    revoked: bool,
    /// A sighting has matched the pin since it was set.
    confirmed: bool,
    ledger: Ledger,
    /// The operator's item rulings (core-admin): `Some(digest)` approved at it, `None` revoked.
    /// Each wins over the item's configured approval.
    granted: BTreeMap<String, Option<String>>,
    /// Each item's last SIGHTING: the digest the plane's live re-fetch reported it offered at.
    items: BTreeMap<String, String>,
    /// THE ITEMS DEMOTED BY DRIFT: sighted at another digest than the one they were approved at.
    /// Refused ([`Distrust::Changed`]) whatever they are offered at after, a revert included,
    /// until the operator decides the item again; kept durably ([`RulingRow::demoted`]).
    demoted: std::collections::BTreeSet<String>,
}

/// THE TRUST FACTS a plane states for one unit, as the kernel's Approve reads them: neutral words
/// only, opaque to the kernel beyond equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustFacts<'a> {
    /// The counterparty the unit rests on: a name among the instance's declared trust entries.
    pub counterparty: &'a str,
    /// The item the unit uses there; `None` = the counterparty as a whole.
    pub item: Option<&'a str>,
    /// The digest the item is offered at now; `None` = none observed.
    pub digest: Option<&'a str>,
}

/// Why the kernel's Approve does not trust a unit's stated facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distrust {
    /// The instance declares no such counterparty (or was never admitted).
    Unknown,
    /// The counterparty was never sighted: nothing is pinned to judge by.
    Unsighted,
    /// The counterparty is quarantined: its last sighting drifted from its pin.
    Quarantined,
    /// The item was never approved at this counterparty.
    NotApproved,
    /// The item is offered at another digest than the one approved (or at none).
    Changed,
    /// The item was never sighted at this counterparty: an unknown item.
    UnknownItem,
}

impl Subject {
    fn declared(entry: &TrustEntry) -> Self {
        let pinned = declared_pin(entry);
        Self {
            pending: pinned.is_some(),
            pinned,
            ..Self::default()
        }
    }

    /// The counterparty under a changed declaration: afresh, but for what the operator revoked. An
    /// approval never rides a changed declaration; a revocation stands until the key is approved again.
    fn redeclared(&self, entry: &TrustEntry) -> Self {
        let mut granted = self.granted.clone();
        granted.retain(|_, at| at.is_none());
        Self {
            revoked: self.revoked,
            granted,
            ..Self::declared(entry)
        }
    }

    fn unroot(&mut self) {
        self.pinned = None;
        self.pending = false;
        self.confirmed = false;
        self.granted.retain(|_, at| at.is_none());
    }

    fn approval<'a>(&'a self, entry: &'a TrustEntry, item: &str) -> Option<&'a str> {
        match self.granted.get(item) {
            Some(decided) => decided.as_deref(),
            None => entry.approved.get(item).map(String::as_str),
        }
    }

    fn unapproved(&self) -> bool {
        self.pinned.is_none() || self.revoked || self.pending
    }

    fn verdict(&self) -> Sight {
        if self.quarantined {
            Sight::Quarantined
        } else if self.unapproved() {
            Sight::New
        } else {
            Sight::Same
        }
    }

    fn state(&self) -> KeyState {
        if self.quarantined {
            if self.last_seen.is_some() && self.last_seen != self.pinned {
                KeyState::Drifted
            } else {
                KeyState::Quarantined
            }
        } else if self.unapproved() {
            KeyState::New
        } else if self.confirmed {
            KeyState::Same
        } else {
            KeyState::Approved
        }
    }

    fn item_state(&self, entry: &TrustEntry, item: &str) -> KeyState {
        if self.quarantined {
            return KeyState::Quarantined;
        }
        if self.demoted.contains(item) {
            return match (self.approval(entry, item), self.items.get(item)) {
                (Some(at), Some(seen)) if at == seen => KeyState::Quarantined,
                _ => KeyState::Drifted,
            };
        }
        match (self.approval(entry, item), self.items.get(item)) {
            _ if self.revoked || self.pending => KeyState::New,
            (None, _) => KeyState::New,
            (Some(_), None) => KeyState::Approved,
            (Some(at), Some(seen)) if at == seen => KeyState::Same,
            (Some(_), Some(_)) => KeyState::Drifted,
        }
    }
}

/// THE ADMINISTRATIVE STATE of one trust key, as `GET /api/v1/admin/trust` lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// Sighted (or declared) and never approved, or revoked: refused.
    New,
    /// Approved, and its last sighting is what was approved.
    Same,
    /// Approved, and its last sighting moved from what was approved: refused until re-approved.
    Drifted,
    /// The counterparty is quarantined: refused until re-approved (or its pin is seen again).
    Quarantined,
    /// Approved, and not sighted since.
    Approved,
}

impl KeyState {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            KeyState::New => "new",
            KeyState::Same => "same",
            KeyState::Drifted => "drifted",
            KeyState::Quarantined => "quarantined",
            KeyState::Approved => "approved",
        }
    }
}

/// One trust key and its state: a counterparty of an instance, or one item there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRow {
    /// The instance label.
    pub instance: String,
    /// The counterparty.
    pub counterparty: String,
    /// The item, for an item key.
    pub item: Option<String>,
    /// Its state.
    pub state: KeyState,
    /// What it is approved at: the pinned catalogue hash, or the item's approved digest.
    pub approved: Option<String>,
    /// What it was last sighted at.
    pub seen: Option<String>,
}

impl KeyRow {
    #[must_use]
    pub fn key(&self) -> String {
        match &self.item {
            Some(item) => format!("{}/{}/{item}", self.instance, self.counterparty),
            None => format!("{}/{}", self.instance, self.counterparty),
        }
    }
}

/// What the operator decides about one trust key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ruling {
    /// Approve it at what it was last sighted at (a counterparty: its last catalogue hash, which
    /// clears its quarantine; an item: its last digest).
    Approve,
    /// Revoke it: refused until approved again.
    Revoke,
}

pub const UNVERIFIED_SIGHTING: &str = "unverified";

/// WHAT THE OPERATOR REVIEWED before deciding: the key's `seen` digest, or the fact that it had
/// never been sighted (`seen: null`). Approve requires it to be the current sighting; revoke
/// accepts the current sighting or the current approval, so a churning counterparty can never
/// starve a protective revoke (TRUST-ADMIN-PRODUCER-DESIGN r3 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reviewed<'a> {
    /// The reviewed `seen` digest.
    Seen(&'a str),
    /// Reviewed while `seen` was null.
    Unsighted,
}

impl Reviewed<'_> {
    fn matches(self, value: Option<&str>) -> bool {
        match self {
            Reviewed::Seen(digest) => value == Some(digest),
            Reviewed::Unsighted => value.is_none(),
        }
    }
}

/// WHO DECIDED a kept decision (r3 §4.3). Internally tagged, so a principal can never read as an
/// instance: `{"kind":"principal","id":…}`, `{"kind":"instance","instance":…,"principal":…}`,
/// `{"kind":"kernel"}`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecidedBy {
    /// An authenticated admin principal through `POST /trust/approve|revoke`.
    Principal { id: String },
    /// A plane instance relaying a decision under the authority of an admin principal.
    Instance { instance: String, principal: String },
    /// The kernel itself: a drift demotion or a quarantine.
    Kernel,
}

impl DecidedBy {
    /// The principal id the audit ring records for this actor.
    #[must_use]
    pub fn principal(&self) -> &str {
        match self {
            DecidedBy::Principal { id } => id,
            DecidedBy::Instance { principal, .. } => principal,
            DecidedBy::Kernel => "kernel",
        }
    }
}

/// Why a decision was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undecided {
    /// No such key: no admitted instance declares the counterparty, or the item was never sighted
    /// or approved there.
    NoSuchKey,
    /// The key exists but nothing was ever sighted for it to be approved at.
    NothingSighted,
    /// The counterparty declares no authenticity root: nothing at it can be approved.
    Rootless,
    /// The digest the caller reviewed is not what the key is at now (r3 §4.1).
    Stale,
    /// Another local decision or sighting currently owns this key's durable decision: retry the
    /// same review shortly (r3 §4.5, `decision_in_progress`).
    InProgress,
    /// The key's current sighting is a document that failed its verification
    /// ([`UNVERIFIED_SIGHTING`]): there is nothing verified to approve.
    Unverified,
}

/// THE DURABLE FACT a decision leaves: what the operator decided about one key. Replayed at admit
/// ([`TrustBook::admit_decided`]), so an approval or revocation outlives the process.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RulingRow {
    /// The instance label.
    pub instance: String,
    /// The counterparty.
    pub counterparty: String,
    /// The item, for an item key.
    pub item: Option<String>,
    /// `Some(at)` approved at it; `None` revoked.
    pub approved: Option<String>,
    /// THE DECLARATION THE DECISION WAS MADE UNDER: the registration's whole declared pin
    /// (mechanism, root, key and fingerprint), `None` for one that declares no pin. A kept approval
    /// replays only over the same declaration, so an approval never rides a declaration that
    /// changed while the process was down, exactly as an in-process re-admit starts the
    /// counterparty afresh (THE DESIGN §11.12 l.1617-1619, the trust lifecycle is kernel state). An
    /// approval kept before this field existed reads `None` and so replays only over a pinless
    /// registration. A revocation replays over any declaration.
    #[serde(default)]
    pub declared: Option<DeclaredPin>,
    /// THE KERNEL DEMOTED THE ITEM: a sighting moved from its approval (`approved` = the approval
    /// it moved from). Replays as the item's demotion; only the operator's next decision about the
    /// item replaces it. `false` for every operator decision, and for a row kept before the field.
    #[serde(default)]
    pub demoted: bool,
    /// WHO DECIDED (r3 §4.3). `None` only for a row kept before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<DecidedBy>,
    /// WHEN, in Unix seconds on core's clock. `None` only for a row kept before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
    /// The request's `Idempotency-Key` (the client's operation id), echoed so the client can join
    /// the decision to its own record. `None` without one, and for plane and kernel rulings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
}

/// One admitted counterparty's trust facts, copied under the book's lock for the admin API
/// (r3 §3.4 `subjects`). A copy, never a live borrow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterpartyFacts {
    /// Its key row (`item` is `None`).
    pub row: KeyRow,
    /// The registration's declared pin.
    pub pin: Option<DeclaredPin>,
    /// Its re-verify cadence.
    pub policy: super::reverify::Policy,
    /// Its re-verify ledger.
    pub ledger: Ledger,
    pub pending: bool,
    pub quarantined: bool,
    pub revoked: bool,
    pub confirmed: bool,
    /// The items demoted by drift, in name order.
    pub demoted: Vec<String>,
}

fn declared_pin(entry: &TrustEntry) -> Option<String> {
    entry.pin.as_ref().and_then(|p| p.fingerprint.clone())
}

#[derive(Debug, Default)]
struct Book {
    entries: BTreeMap<String, TrustEntry>,
    subjects: BTreeMap<String, Subject>,
    /// Only live owners occupy this set; a removed declaration leaves no permanent tombstone.
    deciding: std::collections::BTreeSet<(String, Option<String>)>,
}

pub(crate) struct DecisionPermit {
    trust: TrustBook,
    instance: String,
    key: (String, Option<String>),
    invalidate_on_drop: bool,
}

impl DecisionPermit {
    pub(crate) fn demoted(&mut self) {
        self.invalidate_on_drop = true;
    }

    pub(crate) fn apply(&self, fact: &RulingRow) -> Result<KeyRow, Undecided> {
        if fact.instance != self.instance
            || fact.counterparty != self.key.0
            || fact.item != self.key.1
        {
            return Err(Undecided::Stale);
        }
        self.trust.apply_owned(fact)
    }
}

impl Drop for DecisionPermit {
    fn drop(&mut self) {
        let mut map = self.trust.lock();
        if let Some(book) = map.get_mut(self.instance.as_str()) {
            book.deciding.remove(&self.key);
            if self.invalidate_on_drop {
                if let Some(s) = book.subjects.get_mut(&self.key.0) {
                    s.decision_epoch = Arc::new(());
                }
            }
        }
    }
}

pub(crate) struct RulingSnapshot(HashMap<Arc<str>, BTreeMap<String, Arc<()>>>);

impl Book {
    fn subject(&self, name: &str) -> Option<(&TrustEntry, Cow<'_, Subject>)> {
        let entry = self.entries.get(name)?;
        let s = self
            .subjects
            .get(name)
            .map_or_else(|| Cow::Owned(Subject::declared(entry)), Cow::Borrowed);
        Some((entry, s))
    }

    fn subject_mut(&mut self, name: &str) -> Option<(&TrustEntry, &mut Subject)> {
        let entry = self.entries.get(name)?;
        let s = self
            .subjects
            .entry(name.to_string())
            .or_insert_with(|| Subject::declared(entry));
        Some((entry, s))
    }
}

fn replay_decision(book: &mut Book, row: &RulingRow) {
    if book
        .deciding
        .contains(&(row.counterparty.clone(), row.item.clone()))
    {
        return;
    }
    let Some((entry, s)) = book.subject_mut(&row.counterparty) else {
        return;
    };
    // A revocation replays over any declaration; everything else only over its own.
    let revocation = row.approved.is_none() && !row.demoted;
    if !revocation && (row.declared != entry.pin || entry.rootless()) {
        return;
    }

    if row.approved.as_deref() == Some(UNVERIFIED_SIGHTING) {
        return;
    }
    match (&row.item, &row.approved) {
        (Some(item), at) if row.demoted => {
            // The demotion of an approval the item no longer stands at (the configuration now
            // approves it at another digest, or a later ruling did) is the operator's decision
            // superseding it: it is not replayed.
            if s.approval(entry, item) == at.as_deref() {
                s.demoted.insert(item.clone());
            }
        }
        (Some(item), at) => {
            s.granted.insert(item.clone(), at.clone());
            s.demoted.remove(item);
        }
        (None, Some(at)) => {
            s.pinned = Some(at.clone());
            s.pending = false;
            s.revoked = false;
        }
        (None, None) => s.revoked = true,
    }
}

/// THE TRUST STATE of every admitted instance.
#[derive(Debug, Default)]
pub struct TrustBook {
    inner: Arc<Mutex<HashMap<Arc<str>, Book>>>,
}

impl TrustBook {
    fn lock(&self) -> MutexGuard<'_, HashMap<Arc<str>, Book>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn begin_decision(
        &self,
        instance: &str,
        counterparty: &str,
        item: Option<&str>,
    ) -> Result<DecisionPermit, Undecided> {
        self.begin_mutation(instance, counterparty, item, true)
    }

    pub(crate) fn begin_sighting(
        &self,
        instance: &str,
        counterparty: &str,
        item: Option<&str>,
    ) -> Result<DecisionPermit, Undecided> {
        self.begin_mutation(instance, counterparty, item, false)
    }

    fn begin_mutation(
        &self,
        instance: &str,
        counterparty: &str,
        item: Option<&str>,
        invalidate_on_drop: bool,
    ) -> Result<DecisionPermit, Undecided> {
        let mut map = self.lock();
        let book = map.get_mut(instance).ok_or(Undecided::NoSuchKey)?;
        if !book.entries.contains_key(counterparty) {
            return Err(Undecided::NoSuchKey);
        }
        let key = (counterparty.to_string(), item.map(str::to_string));
        if !book.deciding.insert(key.clone()) {
            return Err(Undecided::InProgress);
        }
        if invalidate_on_drop {
            if let Some((_, s)) = book.subject_mut(counterparty) {
                s.decision_epoch = Arc::new(());
            }
        }
        Ok(DecisionPermit {
            trust: TrustBook {
                inner: Arc::clone(&self.inner),
            },
            instance: instance.to_string(),
            key,
            invalidate_on_drop,
        })
    }

    pub(crate) fn ruling_snapshot(&self) -> RulingSnapshot {
        RulingSnapshot(
            self.lock()
                .iter()
                .map(|(instance, book)| {
                    (
                        Arc::clone(instance),
                        book.subjects
                            .iter()
                            .map(|(name, s)| (name.clone(), Arc::clone(&s.decision_epoch)))
                            .collect(),
                    )
                })
                .collect(),
        )
    }

    pub(crate) fn resync_decided(&self, snapshot: &RulingSnapshot, rows: &[RulingRow]) {
        let mut map = self.lock();
        for row in rows {
            let Some(book) = map.get_mut(row.instance.as_str()) else {
                continue;
            };
            let epoch = snapshot
                .0
                .get(row.instance.as_str())
                .and_then(|subjects| subjects.get(&row.counterparty));
            let unchanged = book
                .subjects
                .get(&row.counterparty)
                .is_some_and(|s| epoch.is_some_and(|epoch| Arc::ptr_eq(epoch, &s.decision_epoch)));
            if unchanged {
                replay_decision(book, row);
            }
        }
    }

    pub fn admit<'a>(
        &self,
        instance: &Arc<str>,
        entries: impl IntoIterator<Item = (String, TrustEntry)>,
        demoted: impl IntoIterator<Item = (&'a str, u64)>,
    ) {
        self.admit_with_rulings(instance, entries, demoted, &[]);
    }

    pub(crate) fn admit_with_rulings<'a>(
        &self,
        instance: &Arc<str>,
        entries: impl IntoIterator<Item = (String, TrustEntry)>,
        demoted: impl IntoIterator<Item = (&'a str, u64)>,
        decided: &[RulingRow],
    ) {
        self.admit_read_since(instance, entries, demoted, decided, None);
    }

    /// [`Self::admit_with_rulings`] for rows `decided` read after `read_at` was taken. A
    /// counterparty decided in this process since `read_at` (its decision epoch moved) replays none
    /// of them: its live state holds a decision newer than every row read before it, and replaying
    /// one would undo it (a revocation made while a reload read its rows would come back approved).
    /// Any other counterparty replays them, so a reload still reads what another replica decided.
    pub(crate) fn admit_read_since<'a>(
        &self,
        instance: &Arc<str>,
        entries: impl IntoIterator<Item = (String, TrustEntry)>,
        demoted: impl IntoIterator<Item = (&'a str, u64)>,
        decided: &[RulingRow],
        read_at: Option<&RulingSnapshot>,
    ) {
        let entries: BTreeMap<String, TrustEntry> = entries.into_iter().collect();
        let mut map = self.lock();
        let old = map.remove(instance).unwrap_or_default();
        let decided_since: std::collections::BTreeSet<&str> =
            read_at.map_or_else(std::collections::BTreeSet::new, |snapshot| {
                let then = snapshot.0.get(instance.as_ref());
                entries
                    .keys()
                    .filter(|name| {
                        let was = then.and_then(|subjects| subjects.get(name.as_str()));
                        let is = old.subjects.get(name.as_str()).map(|s| &s.decision_epoch);
                        match (was, is) {
                            (None, None) => false,
                            (Some(was), Some(is)) => !Arc::ptr_eq(was, is),
                            _ => true,
                        }
                    })
                    .map(String::as_str)
                    .collect()
            });
        let mut subjects = BTreeMap::new();
        for (name, entry) in &entries {
            let same = old.entries.get(name).map(|e| &e.pin) == Some(&entry.pin);
            let mut s = match old.subjects.get(name) {
                Some(was) if same => was.clone(),
                Some(was) => was.redeclared(entry),
                None => Subject::declared(entry),
            };
            s.decision_epoch = Arc::new(());
            // An item demoted by drift is demoted against the approval it drifted from. A reload
            // whose configuration approves the item at another digest is the operator deciding it
            // again: the demotion of the old approval no longer stands (an operator ruling on the
            // item, `granted`, still wins over both and keeps it).
            if let Some(was) = old.entries.get(name) {
                let granted = &s.granted;
                s.demoted.retain(|item| {
                    granted.contains_key(item) || was.approved.get(item) == entry.approved.get(item)
                });
            }
            if entry.rootless() {
                s.unroot();
            }
            subjects.insert(name.clone(), s);
        }
        for (name, at_ms) in demoted {
            if let Some(s) = subjects.get_mut(name) {
                s.quarantined = true;
                s.ledger.last_drift_ms =
                    Some(s.ledger.last_drift_ms.map_or(at_ms, |d| d.max(at_ms)));
            }
        }
        let replayed: Vec<&RulingRow> = decided
            .iter()
            .filter(|r| {
                r.instance == instance.as_ref() && !decided_since.contains(r.counterparty.as_str())
            })
            .collect();
        let mut book = Book {
            entries,
            subjects,
            deciding: old.deciding,
        };
        for row in replayed {
            replay_decision(&mut book, row);
        }
        map.insert(Arc::clone(instance), book);
    }

    pub fn sight(
        &self,
        instance: &str,
        counterparty: &str,
        hash: &str,
        now_ms: u64,
    ) -> Result<(Sight, Effect), Unjudged> {
        let mut map = self.lock();
        let book = map.get_mut(instance).ok_or(Unjudged::UnknownInstance)?;
        let (entry, s) = book
            .subject_mut(counterparty)
            .ok_or(Unjudged::UnknownCounterparty)?;
        let backoff = entry.policy.recovery_backoff_ms;
        s.ledger.last_checked_ms = Some(now_ms);
        s.last_seen = Some(hash.to_string());
        let pinned = s.pinned.as_deref();
        if pinned.is_none() && s.quarantined {
            return Ok((Sight::Quarantined, Effect::None));
        }
        if pinned.is_none() {
            return Ok((Sight::New, Effect::None));
        }
        let at_pin = pinned == Some(hash);
        if s.pending && !s.quarantined {
            s.confirmed = at_pin;
            return Ok((Sight::New, Effect::None));
        }
        if !at_pin {
            s.ledger.drift_observations += 1;
            s.ledger.last_drift_ms = Some(now_ms);
            if s.quarantined {
                return Ok((Sight::Quarantined, Effect::None));
            }
            s.quarantined = true;
            return Ok((Sight::Drifted, Effect::Demote));
        }
        if !s.quarantined {
            s.confirmed = true;
            return Ok((
                if s.revoked { Sight::New } else { Sight::Same },
                Effect::None,
            ));
        }
        let held = s
            .ledger
            .last_drift_ms
            .is_some_and(|drifted| now_ms < drifted || now_ms - drifted < backoff);
        if held {
            return Ok((Sight::Quarantined, Effect::None));
        }
        s.quarantined = false;
        s.confirmed = true;
        Ok((
            if s.pending { Sight::New } else { Sight::Same },
            Effect::Clear,
        ))
    }

    pub fn last_verdict(&self, instance: &str, counterparty: &str) -> Result<Sight, Unjudged> {
        let map = self.lock();
        let book = map.get(instance).ok_or(Unjudged::UnknownInstance)?;
        let (_, s) = book
            .subject(counterparty)
            .ok_or(Unjudged::UnknownCounterparty)?;
        Ok(s.verdict())
    }

    pub fn root_key(&self, instance: &str, counterparty: &str) -> Result<Option<String>, Unjudged> {
        let map = self.lock();
        let book = map.get(instance).ok_or(Unjudged::UnknownInstance)?;
        let entry = book
            .entries
            .get(counterparty)
            .ok_or(Unjudged::UnknownCounterparty)?;
        Ok(entry
            .pin
            .as_ref()
            .filter(|p| p.root)
            .and_then(|p| p.key.clone()))
    }

    pub fn decide(
        &self,
        instance: &str,
        counterparty: &str,
        item: Option<&str>,
        decision: Ruling,
        reviewed: Option<Reviewed<'_>>,
    ) -> Result<(KeyRow, RulingRow), Undecided> {
        let permit = self.begin_decision(instance, counterparty, item)?;
        let fact = self.rule(instance, counterparty, item, decision, reviewed)?;
        let row = permit.apply(&fact)?;
        Ok((row, fact))
    }

    pub fn rule(
        &self,
        instance: &str,
        counterparty: &str,
        item: Option<&str>,
        decision: Ruling,
        reviewed: Option<Reviewed<'_>>,
    ) -> Result<RulingRow, Undecided> {
        let map = self.lock();
        let book = map.get(instance).ok_or(Undecided::NoSuchKey)?;
        let (entry, s) = book.subject(counterparty).ok_or(Undecided::NoSuchKey)?;
        if decision == Ruling::Approve && entry.rootless() {
            return Err(Undecided::Rootless);
        }

        if let Some(reviewed) = reviewed {
            let (seen, approved) = match item {
                None => (s.last_seen.as_deref(), s.pinned.as_deref()),
                Some(item) => (
                    s.items.get(item).map(String::as_str),
                    s.approval(entry, item),
                ),
            };
            let current = match decision {
                Ruling::Approve => reviewed.matches(seen),
                Ruling::Revoke => reviewed.matches(seen) || reviewed.matches(approved),
            };
            if !current {
                return Err(Undecided::Stale);
            }
        }
        let approved = match (item, decision) {
            (None, Ruling::Approve) => Some(
                s.last_seen
                    .clone()
                    .or_else(|| declared_pin(entry))
                    .or_else(|| s.pinned.clone())
                    .ok_or(Undecided::NothingSighted)?,
            ),
            (None, Ruling::Revoke) => None,
            (Some(item), decision) => {
                let known = s.items.contains_key(item)
                    || s.granted.contains_key(item)
                    || entry.approved.contains_key(item);
                if !known {
                    return Err(Undecided::NoSuchKey);
                }
                match decision {
                    Ruling::Approve => Some(
                        s.items
                            .get(item)
                            .cloned()
                            .or_else(|| s.approval(entry, item).map(str::to_string))
                            .or_else(|| entry.approved.get(item).cloned())
                            .ok_or(Undecided::NothingSighted)?,
                    ),
                    Ruling::Revoke => None,
                }
            }
        };

        if approved.as_deref() == Some(UNVERIFIED_SIGHTING) {
            return Err(Undecided::Unverified);
        }
        Ok(RulingRow {
            instance: instance.to_string(),
            counterparty: counterparty.to_string(),
            item: item.map(str::to_string),
            approved,
            declared: entry.pin.clone(),
            demoted: false,
            decided_by: None,
            decided_at: None,
            operation: None,
        })
    }

    pub fn apply(&self, fact: &RulingRow) -> Result<KeyRow, Undecided> {
        let permit =
            self.begin_decision(&fact.instance, &fact.counterparty, fact.item.as_deref())?;
        permit.apply(fact)
    }

    fn apply_owned(&self, fact: &RulingRow) -> Result<KeyRow, Undecided> {
        let mut map = self.lock();
        let book = map
            .get_mut(fact.instance.as_str())
            .ok_or(Undecided::NoSuchKey)?;
        let entry = book
            .entries
            .get(&fact.counterparty)
            .ok_or(Undecided::NoSuchKey)?;
        if entry.pin != fact.declared {
            return Err(Undecided::Stale);
        }
        if fact.approved.is_some() && entry.rootless() {
            return Err(Undecided::Rootless);
        }
        let (entry, s) = book
            .subject_mut(&fact.counterparty)
            .ok_or(Undecided::NoSuchKey)?;
        match (&fact.item, &fact.approved) {
            (None, Some(at)) => {
                s.confirmed = s.pinned.as_ref() == Some(at) && s.confirmed;
                s.pinned = Some(at.clone());
                s.pending = false;
                s.quarantined = false;
                s.revoked = false;
                s.ledger.last_drift_ms = None;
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
        Ok(row_of(
            &fact.instance,
            &fact.counterparty,
            fact.item.as_deref(),
            entry,
            s,
        ))
    }

    pub fn admit_decided<'a>(&self, instance: &str, rows: impl IntoIterator<Item = &'a RulingRow>) {
        let mut map = self.lock();
        let Some(book) = map.get_mut(instance) else {
            return;
        };
        for row in rows.into_iter().filter(|r| r.instance == instance) {
            replay_decision(book, row);
            if let Some(s) = book.subjects.get_mut(&row.counterparty) {
                s.decision_epoch = Arc::new(());
            }
        }
    }

    #[must_use]
    pub fn rows(&self) -> Vec<KeyRow> {
        let map = self.lock();
        let mut instances: Vec<_> = map.iter().collect();
        instances.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = Vec::new();
        for (instance, book) in instances {
            for name in book.entries.keys() {
                let Some((entry, s)) = book.subject(name) else {
                    continue;
                };
                let s = &*s;
                out.push(row_of(instance, name, None, entry, s));
                let mut items: std::collections::BTreeSet<&str> =
                    s.items.keys().map(String::as_str).collect();
                items.extend(s.granted.keys().map(String::as_str));
                items.extend(entry.approved.keys().map(String::as_str));
                for item in items {
                    out.push(row_of(instance, name, Some(item), entry, s));
                }
            }
        }
        out
    }

    /// Every admitted counterparty's trust facts (r3 §3.4 `subjects`), copied under the lock and
    /// ordered by instance then counterparty. An admin-path read.
    #[must_use]
    pub fn counterparties(&self) -> Vec<CounterpartyFacts> {
        let map = self.lock();
        let mut instances: Vec<_> = map.iter().collect();
        instances.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = Vec::new();
        for (instance, book) in instances {
            for name in book.entries.keys() {
                let Some((entry, s)) = book.subject(name) else {
                    continue;
                };
                out.push(CounterpartyFacts {
                    row: row_of(instance, name, None, entry, &s),
                    pin: entry.pin.clone(),
                    policy: entry.policy.clone(),
                    ledger: s.ledger.clone(),
                    pending: s.pending,
                    quarantined: s.quarantined,
                    revoked: s.revoked,
                    confirmed: s.confirmed,
                    demoted: s.demoted.iter().cloned().collect(),
                });
            }
        }
        out
    }

    pub fn sight_item(
        &self,
        instance: &str,
        counterparty: &str,
        item: &str,
        digest: &str,
    ) -> Result<Sight, Unjudged> {
        self.sight_item_kept(instance, counterparty, item, digest)
            .map(|(sight, _)| sight)
    }

    pub fn sight_item_kept(
        &self,
        instance: &str,
        counterparty: &str,
        item: &str,
        digest: &str,
    ) -> Result<(Sight, Option<RulingRow>), Unjudged> {
        let mut map = self.lock();
        let book = map.get_mut(instance).ok_or(Unjudged::UnknownInstance)?;
        let (entry, s) = book
            .subject_mut(counterparty)
            .ok_or(Unjudged::UnknownCounterparty)?;
        if item.len() > super::plane_book::MAX_NAMED
            || (s.items.len() >= MAX_SUBJECT_ITEMS && !s.items.contains_key(item))
        {
            return Err(Unjudged::ItemRefused);
        }
        let before = s.items.insert(item.to_string(), digest.to_string());
        let moved = s
            .approval(entry, item)
            .filter(|at| *at != digest && !s.demoted.contains(item))
            .map(str::to_string);
        let demotion = moved.map(|at| {
            s.decision_epoch = Arc::new(());
            s.demoted.insert(item.to_string());
            RulingRow {
                instance: instance.to_string(),
                counterparty: counterparty.to_string(),
                item: Some(item.to_string()),
                approved: Some(at),
                declared: entry.pin.clone(),
                demoted: true,
                decided_by: Some(DecidedBy::Kernel),
                decided_at: Some(crate::store::now()),
                operation: None,
            }
        });
        let sight = if s.quarantined {
            Sight::Quarantined
        } else {
            match before {
                None => Sight::New,
                Some(d) if d == digest => Sight::Same,
                Some(_) => Sight::Drifted,
            }
        };
        Ok((sight, demotion))
    }

    pub fn judge(&self, instance: &str, facts: &TrustFacts<'_>) -> Result<(), Distrust> {
        let map = self.lock();
        let book = map.get(instance).ok_or(Distrust::Unknown)?;
        let (entry, s) = book.subject(facts.counterparty).ok_or(Distrust::Unknown)?;
        if s.quarantined {
            return Err(Distrust::Quarantined);
        }
        if s.revoked || s.pending {
            return Err(Distrust::NotApproved);
        }
        let Some(item) = facts.item else {
            return match (&s.pinned, &s.last_seen) {
                (Some(_), _) => Ok(()),
                (None, None) => Err(Distrust::Unsighted),
                (None, Some(_)) => Err(Distrust::NotApproved),
            };
        };
        if s.demoted.contains(item) {
            return Err(Distrust::Changed);
        }
        let offered = facts
            .digest
            .or_else(|| s.items.get(item).map(String::as_str));
        match s.approval(entry, item) {
            None if facts.digest.is_none()
                && !s.items.contains_key(item)
                && !s.granted.contains_key(item)
                && !entry.approved.contains_key(item) =>
            {
                Err(Distrust::UnknownItem)
            }
            None => Err(Distrust::NotApproved),

            Some(_) if offered.is_none() => Err(Distrust::Unsighted),
            Some(at) if Some(at) == offered => Ok(()),
            Some(_) => Err(Distrust::Changed),
        }
    }

    /// THE DESTINATION AS A WHOLE, as core's Verify step reads it (ONE-PATH step 2,
    /// `plane_driver::verify_step`): whether the operator approved routing to `counterparty` of
    /// `instance` at all. [`Distrust::Unknown`] when the instance declares no such counterparty
    /// (the record is not this book's). A quarantined, revoked or pending counterparty is refused.
    /// An approved catalogue serves; so does a counterparty with an item approval (written in
    /// config or decided by the operator), whose items the plane's own Approve judges one by one.
    /// Anything else was never approved: [`Distrust::Unsighted`] before its first sighting,
    /// [`Distrust::NotApproved`] after it.
    pub fn verify_destination(&self, instance: &str, counterparty: &str) -> Result<(), Distrust> {
        let map = self.lock();
        let book = map.get(instance).ok_or(Distrust::Unknown)?;
        let (entry, s) = book.subject(counterparty).ok_or(Distrust::Unknown)?;
        if s.quarantined {
            return Err(Distrust::Quarantined);
        }
        if s.revoked || s.pending {
            return Err(Distrust::NotApproved);
        }
        let item_approved = s.granted.values().any(Option::is_some)
            || entry
                .approved
                .keys()
                .any(|item| !matches!(s.granted.get(item), Some(None)));
        match (&s.pinned, &s.last_seen) {
            (Some(_), _) => Ok(()),
            _ if item_approved => Ok(()),
            (None, None) => Err(Distrust::Unsighted),
            (None, Some(_)) => Err(Distrust::NotApproved),
        }
    }

    #[must_use]
    pub fn due(&self, instance: &str) -> Option<Vec<String>> {
        self.lock().get(instance).map(|_| Vec::new())
    }

    /// The counterparties of `instance` whose re-verification is due at `now_ms` (IF §12.14 `due`): never
    /// sighted, the clock went backwards since the last sighting, or a non-zero `reverify_ttl` has elapsed (a zero
    /// cadence re-verifies only an unsighted counterparty). `None` for an instance never admitted.
    #[must_use]
    pub fn due_at(&self, instance: &str, now_ms: u64) -> Option<Vec<String>> {
        let map = self.lock();
        let book = map.get(instance)?;
        let mut out = Vec::new();
        for name in book.entries.keys() {
            if Self::is_due(book, name, now_ms) {
                out.push(name.clone());
            }
        }
        Some(out)
    }

    /// Whether the one counterparty `name` of `instance` is due re-verification at `now_ms`, by [`Self::due_at`]'s
    /// rule, read without listing the others: what the probe service asks per member on its tick. `false` for an
    /// instance never admitted or a counterparty the book holds no entry for.
    #[must_use]
    pub fn due_one(&self, instance: &str, name: &str, now_ms: u64) -> bool {
        let map = self.lock();
        map.get(instance)
            .is_some_and(|book| Self::is_due(book, name, now_ms))
    }

    /// [`Self::due_at`]'s rule for one counterparty of one instance's book.
    fn is_due(book: &Book, name: &str, now_ms: u64) -> bool {
        use super::reverify::{due, Due};
        let Some((entry, s)) = book.subject(name) else {
            return false;
        };
        match due(&s.ledger, &entry.policy, now_ms, false) {
            Due::NeverChecked | Due::ClockWentBackwards | Due::OperatorSync => true,
            Due::TtlExpired => entry.policy.ttl_ms > 0,
            Due::No => false,
        }
    }
}

fn row_of(
    instance: &str,
    counterparty: &str,
    item: Option<&str>,
    entry: &TrustEntry,
    s: &Subject,
) -> KeyRow {
    let (state, approved, seen) = match item {
        None => (s.state(), s.pinned.clone(), s.last_seen.clone()),
        Some(item) => (
            s.item_state(entry, item),
            s.approval(entry, item).map(str::to_string),
            s.items.get(item).cloned(),
        ),
    };
    KeyRow {
        instance: instance.to_string(),
        counterparty: counterparty.to_string(),
        item: item.map(str::to_string),
        state,
        approved,
        seen,
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/book_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/serve_gate_tests.rs"]
mod serve_gate_tests;
