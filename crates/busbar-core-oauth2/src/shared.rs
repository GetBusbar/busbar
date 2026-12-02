// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::borrow::{Borrow, Cow};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_contract::host_records::conditional::Decision;
use busbar_contract::Secret;
use busbar_kernel::persistence::facade::PendingId;
use busbar_kernel::persistence::scoped::{self, Expected, ScopedStore};
use oauth_as::authorization::{AuthorizationCodeRecord, AuthorizationCodeState};
use oauth_as::client::{Client, ClientId};
use oauth_as::consent::ConsentRecord;
use oauth_as::device::{normalize_user_code, DeviceGrant, DeviceGrantState};
use oauth_as::par::PushedAuthorizationRequest;
use oauth_as::store::{RevocationWindow, Storage, StorageError, WriteOutcome};
use oauth_as::token::{IssuedToken, RefreshTokenRecord};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub(crate) const LABEL: &str = "\u{1}oauth_as\u{1}";

pub(crate) const VERSION_CLAIM_SECS: u64 = 120;

pub(crate) const CLOCK_SKEW_SECS: u64 = 30;

pub(crate) const RETIRE_AFTER_SECS: u64 = VERSION_CLAIM_SECS + CLOCK_SKEW_SECS;

pub(crate) const INDEX_GRACE_SECS: u64 = 600;

pub(crate) const SWAP_ATTEMPTS: u32 = 64;

// Preserve the OAuth logical-cell admission boundary that preceded the native
// port. This is a domain budget, independent of generic Store bounds.
const MAX_LOGICAL_CELL_BYTES: usize = 16 * 1024 * 1024;

/// A stored key: made once per operation and shared by every row of a request that names it and
/// every attempt of the swap that writes it. A pending request outlives its call (it is retained
/// across cancellation and resubmitted), so it holds its keys, never borrows them.
pub(crate) type Key = Arc<str>;

/// A conditional request as this adapter builds it: its predicates and mutations, made where they
/// are written and held whole by the pending entry, which lends the store its rows at each submit.
pub(crate) struct Candidate {
    pub(crate) predicates: Vec<Predicate>,
    pub(crate) mutations: Vec<Mutation>,
}

/// One predicate of a [`Candidate`]: its schema is a fixed stored name, its key shared.
pub(crate) struct Predicate {
    pub(crate) schema: &'static str,
    pub(crate) key: Key,
    pub(crate) expected: Expected,
}

/// One mutation of a [`Candidate`], named as a [`Predicate`] is.
pub(crate) enum Mutation {
    Put {
        schema: &'static str,
        key: Key,
        value: Secret<Vec<u8>>,
    },
    Delete {
        schema: &'static str,
        key: Key,
    },
}

type Seal = busbar_contract::caps::Grant<busbar_contract::caps::Sign>;

impl Predicate {
    /// This predicate, lent to the store: its expected bytes are read under `seal`.
    fn row<'a>(&'a self, seal: &Seal) -> scoped::PredicateRow<'a> {
        scoped::PredicateRow {
            schema: self.schema,
            key: self.key.as_bytes(),
            expected: match &self.expected {
                Expected::Absent => scoped::ExpectedRow::Absent,
                Expected::Exact(value) => scoped::ExpectedRow::Exact(value.expose(seal).as_slice()),
            },
        }
    }
}

impl Mutation {
    /// This mutation, lent to the store: a put's value is read under `seal`.
    fn row<'a>(&'a self, seal: &Seal) -> scoped::MutationRow<'a> {
        match self {
            Mutation::Put { schema, key, value } => scoped::MutationRow::Put {
                schema,
                key: key.as_bytes(),
                value: value.expose(seal).as_slice(),
            },
            Mutation::Delete { schema, key } => scoped::MutationRow::Delete {
                schema,
                key: key.as_bytes(),
            },
        }
    }

    /// The schema and key this mutation writes.
    fn address(&self) -> (&'static str, &Key) {
        match self {
            Mutation::Put { schema, key, .. } | Mutation::Delete { schema, key } => (*schema, key),
        }
    }
}

impl Candidate {
    /// Every address a row of this request names.
    fn addresses(&self) -> impl Iterator<Item = (&'static str, &Key)> {
        self.predicates
            .iter()
            .map(|p| (p.schema, &p.key))
            .chain(self.mutations.iter().map(Mutation::address))
    }
}

/// The guard a predicate states over the raw cell it read: absent, or exactly those bytes (held
/// as the store's secret value).
pub(crate) fn guard(raw: Option<Vec<u8>>) -> Expected {
    raw.map_or(Expected::Absent, |bytes| {
        Expected::Exact(Secret::new(bytes))
    })
}

/// The stored kind (`LABEL` and the name) and atomic schema (the kind and `.atomic.v1`) of every
/// name the issuer's store names, written out here once, so no text is made per call.
macro_rules! stored_names {
    ($($name:literal),* $(,)?) => {
        fn known_kind(name: &str) -> Option<&'static str> {
            match name {
                $($name => Some(concat!("\u{1}oauth_as\u{1}", $name)),)*
                _ => None,
            }
        }
        fn known_atomic_schema(name: &str) -> Option<&'static str> {
            match name {
                $($name => Some(concat!("\u{1}oauth_as\u{1}", $name, ".atomic.v1")),)*
                _ => None,
            }
        }
    };
}

stored_names!(
    "bucket", "family", "uc", "key", "ix.tok", "ix.rt", "ix.code", "ix.par", "ix.dev", "ix.cons",
    "ix.fam", "ix.subj", "ix.", "session", "stake", "replay", "spent", "shown",
);

pub(crate) fn kind(name: &str) -> &'static str {
    known_kind(name).unwrap_or_else(|| super::cold::stored_name_first(name, false))
}

/// The stored name of index `ix` (`tok`, `rt`, `code`, `par`, `dev`, `cons`, `fam`): `ix.` and
/// its name, from the fixed set the issuer registers (issuer.rs), so no text is made per call.
fn ix_name(ix: &str) -> &'static str {
    match ix {
        "tok" => "ix.tok",
        "rt" => "ix.rt",
        "code" => "ix.code",
        "par" => "ix.par",
        "dev" => "ix.dev",
        "cons" => "ix.cons",
        "fam" => "ix.fam",
        // Every caller names one of the above; an unregistered index has no store name.
        _ => "ix.",
    }
}

pub(crate) fn atomic_kind(name: &str) -> bool {
    matches!(name, "bucket" | "family" | "uc" | "key") || name.starts_with("ix.")
}

pub(crate) fn atomic_schema(name: &str) -> &'static str {
    known_atomic_schema(name).unwrap_or_else(|| super::cold::stored_name_first(name, true))
}

pub(crate) fn authority_body(value: &[u8]) -> Result<Option<&[u8]>, StorageError> {
    match value.split_first() {
        Some((b'-', nonce)) if nonce.len() == 32 => Ok(None),
        Some((b'-', _)) | None => Err(StorageError::new(
            "oauth_as store: invalid authoritative record",
        )),
        _ => Ok(Some(value)),
    }
}

/// A retired cell's body: `-` and a fresh nonce, in the nonce's own allocation.
pub(crate) fn tombstone() -> Result<Vec<u8>, StorageError> {
    let mut body = nonce()?.into_bytes();
    body.insert(0, b'-');
    Ok(body)
}

pub(crate) fn digest(value: &str) -> String {
    hex::encode(busbar_contract::crypto::sha256(value.as_bytes()))
}

/// [`digest`] as a stored [`Key`]: the same 64 lowercase hex digits, written on the stack and held
/// once, in the key every row and attempt naming it shares.
pub(crate) fn digest_key(value: &str) -> Key {
    let mut hex = [0u8; 64];
    let _ = hex::encode_to_slice(busbar_contract::crypto::sha256(value.as_bytes()), &mut hex);
    Key::from(std::str::from_utf8(&hex).unwrap_or_default())
}

fn nonce() -> Result<String, StorageError> {
    let mut bytes = [0u8; 16];
    busbar_contract::crypto::fill(&mut bytes).map_err(|_| {
        StorageError::new("oauth_as store: the system's random source gave nothing")
    })?;
    Ok(hex::encode(bytes))
}

/// The node clock's one wall reading, as a [`SystemTime`].
pub(crate) fn now_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(busbar_kernel::store::now_ns())
}

pub(crate) fn now_secs() -> u64 {
    busbar_kernel::store::now_ns() / 1_000_000_000
}

pub(crate) fn secs_of(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub(crate) fn failed(what: &str, f: impl std::fmt::Debug) -> StorageError {
    super::cold::store_failed(what, f)
}

fn decode_failed(what: &str, e: &busbar_contract::json::Error) -> StorageError {
    super::cold::store_decode_failed(what, e)
}

pub(crate) fn encode<T: Serialize>(what: &str, value: &T) -> Result<Vec<u8>, StorageError> {
    busbar_contract::json::to_vec(value).map_err(|e| super::cold::store_encode_failed(what, &e))
}

pub(crate) fn decode<T: DeserializeOwned>(what: &str, body: &[u8]) -> Result<T, StorageError> {
    busbar_contract::json::parse(body).map_err(|e| decode_failed(what, &e))
}

fn user_code(d: &DeviceGrant) -> (String, String) {
    (normalize_user_code(&d.user_code), d.device_code.clone())
}

/// A revocation barrier's two instants (`oauth_as::store::RevocationWindow`, kept).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Times {
    pub(crate) recorded_at: SystemTime,
    pub(crate) until: SystemTime,
}

impl Times {
    fn merge(slot: &mut Option<Times>, w: RevocationWindow) {
        let t = slot.get_or_insert(Times {
            recorded_at: w.recorded_at,
            until: w.until,
        });
        t.until = t.until.max(w.until);
        t.recorded_at = t.recorded_at.max(w.recorded_at);
    }

    fn covers(&self, established: SystemTime) -> bool {
        established <= self.recorded_at
    }
}

/// A record a [`Bucket`] holds, named by one of its own fields.
pub(crate) trait Record {
    fn id(&self) -> &str;
}

impl Record for IssuedToken {
    fn id(&self) -> &str {
        &self.access_token
    }
}

impl Record for RefreshTokenRecord {
    fn id(&self) -> &str {
        &self.refresh_token
    }
}

impl Record for AuthorizationCodeRecord {
    fn id(&self) -> &str {
        &self.code
    }
}

impl Record for PushedAuthorizationRequest {
    fn id(&self) -> &str {
        &self.request_uri
    }
}

impl Record for DeviceGrant {
    fn id(&self) -> &str {
        &self.device_code
    }
}

impl Record for ConsentRecord {
    fn id(&self) -> &str {
        &self.consent_id
    }
}

/// A record ordered and looked up by its own id, so the set holding it needs no key beside it.
struct ById<R>(R);

impl<R: Record> PartialEq for ById<R> {
    fn eq(&self, other: &Self) -> bool {
        self.0.id() == other.0.id()
    }
}

impl<R: Record> Eq for ById<R> {}

impl<R: Record> PartialOrd for ById<R> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<R: Record> Ord for ById<R> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.id().cmp(other.0.id())
    }
}

impl<R: Record> Borrow<str> for ById<R> {
    fn borrow(&self) -> &str {
        self.0.id()
    }
}

/// One kind of a bucket's records, keyed by each record's own id: the record moves in whole and
/// its id is the key, never a copy of it. Stored as the map `{id: record}` it always was.
pub(crate) struct Records<R>(BTreeSet<ById<R>>);

impl<R> Default for Records<R> {
    fn default() -> Self {
        Self(BTreeSet::new())
    }
}

impl<R: Record> Records<R> {
    /// Holds `record` under its own id, in place of any record with that id.
    pub(crate) fn insert(&mut self, record: R) {
        self.0.replace(ById(record));
    }

    pub(crate) fn get(&self, id: &str) -> Option<&R> {
        self.0.get(id).map(|r| &r.0)
    }

    pub(crate) fn remove(&mut self, id: &str) -> Option<R> {
        self.0.take(id).map(|r| r.0)
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|r| r.0.id())
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &R> {
        self.0.iter().map(|r| &r.0)
    }

    pub(crate) fn into_values(self) -> impl Iterator<Item = R> {
        self.0.into_iter().map(|r| r.0)
    }

    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&R) -> bool) {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "revocation (family or consent grant) only: sweeps the one client bucket's records by a predicate no key indexes; the sweep is the operation"
            )
        )]
        self.0.retain(|r| keep(&r.0));
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

impl<R: Record + Serialize> Serialize for Records<R> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter().map(|r| (r.0.id(), &r.0)))
    }
}

impl<'de, R: Record + Deserialize<'de>> Deserialize<'de> for Records<R> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit<R>(std::marker::PhantomData<R>);

        impl<'de, R: Record + Deserialize<'de>> serde::de::Visitor<'de> for Visit<R> {
            type Value = Records<R>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a map of records, each under its own id")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut records = Records::default();
                while let Some((key, record)) = map.next_entry::<Cow<'de, str>, R>()? {
                    if key != record.id() {
                        return Err(serde::de::Error::custom(
                            "oauth_as store: a stored record is not under its own id",
                        ));
                    }
                    records.insert(record);
                }
                Ok(records)
            }
        }

        d.deserialize_map(Visit(std::marker::PhantomData))
    }
}

/// EVERYTHING ONE CLIENT HOLDS, swapped whole.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Bucket {
    /// The client this bucket is for, as written: what the sweep walks the buckets by.
    pub(crate) id: String,
    pub(crate) client: Option<Client>,
    pub(crate) client_barrier: Option<Times>,
    pub(crate) consent_barriers: BTreeMap<String, Times>,
    pub(crate) tokens: Records<IssuedToken>,
    pub(crate) refresh: Records<RefreshTokenRecord>,
    pub(crate) codes: Records<AuthorizationCodeRecord>,
    pub(crate) pushed: Records<PushedAuthorizationRequest>,
    pub(crate) devices: Records<DeviceGrant>,
    pub(crate) consents: Records<ConsentRecord>,
}

impl Bucket {
    fn barred(&self, subject: Option<&str>, established: SystemTime) -> bool {
        if self
            .client_barrier
            .is_some_and(|t| t.covers(established) || self.client.is_none())
        {
            return true;
        }
        subject.is_some_and(|s| {
            self.consent_barriers
                .get(s)
                .is_some_and(|t| t.covers(established))
        })
    }

    pub(crate) fn records(&self) -> usize {
        self.tokens.len() + self.refresh.len() + self.codes.len() + self.devices.len()
    }

    pub(crate) fn idle(&self) -> bool {
        self.records() == 0 && self.pushed.is_empty() && self.consents.is_empty()
    }

    pub(crate) fn holds_nothing(&self) -> bool {
        self.client.is_none()
            && self.client_barrier.is_none()
            && self.consent_barriers.is_empty()
            && self.idle()
    }
}

/// The versioned envelope a bucket is kept in.
#[derive(Serialize, Deserialize)]
pub(crate) struct Cell<T> {
    pub(crate) v: u64,
    pub(crate) b: T,
    /// When this version was written (Unix seconds): what the sweep retires a cell by.
    #[serde(default)]
    pub(crate) at: u64,
    /// The cell's own id, so the sweep can name it again.
    #[serde(default)]
    pub(crate) id: String,
    /// The cell's epoch, picked by the write that created it.
    #[serde(default)]
    pub(crate) e: String,
}

/// A [`Cell`] as it is written: the same fields in the same order, its id and epoch lent.
#[derive(Serialize)]
struct CellOut<'a, T> {
    v: u64,
    b: T,
    at: u64,
    id: &'a str,
    e: &'a str,
}

pub(crate) enum Swap<R> {
    Write(R),

    Keep(R),

    Retire(R, bool),
}

impl<R> Swap<R> {
    pub(crate) fn when(changed: bool, r: R) -> Self {
        if changed {
            Swap::Write(r)
        } else {
            Swap::Keep(r)
        }
    }
}

struct Pending {
    state: tokio::sync::Mutex<PendingState>,
    /// Where this entry is listed: its place in submit order, never reused (what `settle` walks
    /// the list by).
    seq: u64,
    /// The receipt identity (a held class-M op), kept with the request until the definitive
    /// decision drops both.
    op: scoped::Op,
    candidate: Candidate,
}

#[derive(Default)]
struct PendingState {
    id: Option<PendingId>,
    decision: Option<Decision>,
}

/// The requests not yet definitively decided, in submit order, each listed by its `seq`.
#[derive(Default)]
struct PendingList {
    next: u64,
    by_seq: BTreeMap<u64, Arc<Pending>>,
    /// The seqs of the entries naming each schema, and of those naming each key of it: a read
    /// finds the next request touching its address by lookup, never by walking the list.
    by_schema: BTreeMap<&'static str, BTreeSet<u64>>,
    by_address: BTreeMap<&'static str, BTreeMap<Key, BTreeSet<u64>>>,
}

impl PendingList {
    /// Lists `pending` under its seq and every address its rows name.
    fn insert(&mut self, pending: &Arc<Pending>) {
        let seq = pending.seq;
        for (schema, key) in pending.candidate.addresses() {
            self.by_schema.entry(schema).or_default().insert(seq);
            self.by_address
                .entry(schema)
                .or_default()
                .entry(Key::clone(key))
                .or_default()
                .insert(seq);
        }
        self.by_seq.insert(seq, Arc::clone(pending));
    }

    /// Drops the entry listed at `seq`, and its addresses.
    fn remove(&mut self, seq: u64) {
        let Some(pending) = self.by_seq.remove(&seq) else {
            return;
        };
        for (schema, key) in pending.candidate.addresses() {
            if let Some(seqs) = self.by_schema.get_mut(schema) {
                seqs.remove(&seq);
                if seqs.is_empty() {
                    self.by_schema.remove(schema);
                }
            }
            if let Some(keys) = self.by_address.get_mut(schema) {
                if let Some(seqs) = keys.get_mut(&**key) {
                    seqs.remove(&seq);
                    if seqs.is_empty() {
                        keys.remove(&**key);
                    }
                }
                if keys.is_empty() {
                    self.by_address.remove(schema);
                }
            }
        }
    }

    /// The first listed request in `from..end` that names `schema` (and `key`, when one is given).
    fn first_naming(
        &self,
        schema: &str,
        key: Option<&[u8]>,
        from: u64,
        end: u64,
    ) -> Option<Arc<Pending>> {
        let seqs = match key {
            None => self.by_schema.get(schema)?,
            Some(key) => self
                .by_address
                .get(schema)?
                .get(std::str::from_utf8(key).ok()?)?,
        };
        let seq = seqs.range(from..end).next()?;
        self.by_seq.get(seq).map(Arc::clone)
    }
}

#[cfg(test)]
impl PendingList {
    /// Whether no request awaits its definitive decision.
    fn is_empty(&self) -> bool {
        self.by_seq.is_empty()
    }
}

struct ClaimState {
    expires_at: u64,
    pending: Option<scoped::PendingClaim>,
    terminal: bool,
}
type ClaimCell = Arc<tokio::sync::Mutex<ClaimState>>;
/// The claim gates, by kind and then by token: a token is keyed once, on its claim's first sight,
/// and its gate is shared by every caller of the claim until the last one leaves.
type ClaimEntries = Mutex<BTreeMap<&'static str, BTreeMap<Box<str>, ClaimCell>>>;

struct ClaimLease<'a> {
    entries: &'a ClaimEntries,
    kind: &'static str,
    token: &'a str,
    state: ClaimCell,
}
impl Drop for ClaimLease<'_> {
    fn drop(&mut self) {
        // Keep one gate while any caller can still use it. The last waiter also
        // cleans a terminal entry when cancellation prevents a normal return.
        let mut claims = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let Some(tokens) = claims.get_mut(self.kind) else {
            return;
        };
        if tokens
            .get(self.token)
            .is_some_and(|current| Arc::ptr_eq(current, &self.state))
            && Arc::strong_count(&self.state) == 2
            && self.state.try_lock().is_ok_and(|state| state.terminal)
        {
            tokens.remove(self.token);
        }
    }
}

pub(crate) struct Shared {
    pub(crate) store: Arc<ScopedStore>,
    pending: Mutex<PendingList>,
    claims: ClaimEntries,
}

impl Shared {
    pub(crate) fn new(store: Arc<ScopedStore>) -> Self {
        Self {
            store,
            pending: Mutex::new(PendingList::default()),
            claims: Mutex::new(BTreeMap::new()),
        }
    }

    fn decision(outcome: scoped::Outcome) -> Result<Decision, StorageError> {
        match outcome {
            scoped::Outcome::Applied => Ok(Decision::Applied),
            scoped::Outcome::ConditionConflict => Ok(Decision::ConditionConflict),
            other => Err(failed("unresolved conditional record", other)),
        }
    }

    pub(crate) async fn submit(&self, candidate: Candidate) -> Result<Decision, StorageError> {
        let oversized = {
            let seal = busbar_kernel::seal::lend();
            let over = |schema: &str, value: &Secret<Vec<u8>>| {
                schema.ends_with(".atomic.v1") && value.expose(&seal).len() > MAX_LOGICAL_CELL_BYTES
            };
            candidate.mutations.iter().any(|mutation| {
                matches!(mutation,
                    Mutation::Put {schema,value,..} if over(schema, value)
                )
            }) || candidate.predicates.iter().any(|predicate| {
                matches!(&predicate.expected,
                    Expected::Exact(value) if over(predicate.schema, value)
                )
            })
        };
        if oversized {
            return Err(StorageError::new(
                "oauth_as store: logical cell exceeds byte budget",
            ));
        }
        // The receipt identity is a held class-M op minted here (DES-264): the pending entry
        // keeps it with the request until the definitive decision drops both.
        let op = self
            .store
            .record_op()
            .await
            .map_err(|e| failed("conditional record identity", e))?;
        // The candidate is this call's own: it moves into the pending entry whole.
        let pending = {
            let mut list = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            let seq = list.next;
            list.next += 1;
            let pending = Arc::new(Pending {
                state: tokio::sync::Mutex::new(PendingState::default()),
                seq,
                op,
                candidate,
            });
            list.insert(&pending);
            pending
        };
        self.submit_pending(pending).await
    }

    async fn submit_pending(&self, pending: Arc<Pending>) -> Result<Decision, StorageError> {
        // Every waiter shares the definitive answer. Cancellation releases this
        // gate while the immutable request and CoreStore attempt remain owned.
        let mut state = pending.state.lock().await;
        if let Some(decision) = state.decision {
            return Ok(decision);
        }
        let outcome = match state.id {
            Some(id) => self.store.retry(id).await,
            None => {
                // The rows are lent over the pending request's own facts, read once by the store.
                let seal = busbar_kernel::seal::lend();
                let request = &pending.candidate;
                self.store
                    .conditional_lent_timed(
                        &pending.op,
                        request.predicates.iter().map(|p| p.row(&seal)),
                        request.mutations.iter().map(|m| m.row(&seal)),
                        None,
                    )
                    .await
            }
        }
        .map_err(|e| failed("conditional record", e))?;
        match outcome {
            scoped::Outcome::Pending(id)
            | scoped::Outcome::Reconcile(id)
            | scoped::Outcome::Busy(Some(id)) => state.id = Some(id),
            scoped::Outcome::Busy(None) => {}
            _ => {
                state.decision = Self::decision(outcome).ok();
                // Its own place: a seq is never reused, so this drops this entry or nothing.
                self.pending
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(pending.seq);
            }
        }
        Self::decision(outcome)
    }

    pub(crate) async fn settle(
        &self,
        schema: &str,
        key: Option<&[u8]>,
    ) -> Result<(), StorageError> {
        // The requests pending when the read began that touch its address, one at a time in
        // submission order: each is found again past the last one's place, so no list of them is
        // made. One decided meanwhile is gone from the list, and was settled by whoever decided it.
        let end = self.pending.lock().unwrap_or_else(|p| p.into_inner()).next;
        let mut from = 0;
        loop {
            let next = self
                .pending
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .first_naming(schema, key, from, end);
            let Some(pending) = next else {
                return Ok(());
            };
            from = pending.seq + 1;
            self.submit_pending(pending).await?;
        }
    }

    /// One cell's swap: its guard over the raw bytes read (`expected`) and its put, both naming
    /// the one shared `id`.
    pub(crate) fn candidate(
        schema: &'static str,
        id: impl Into<Key>,
        expected: Option<Vec<u8>>,
        value: Vec<u8>,
    ) -> Candidate {
        let key: Key = id.into();
        Candidate {
            predicates: vec![Predicate {
                schema,
                key: Arc::clone(&key),
                expected: guard(expected),
            }],
            mutations: vec![Mutation::Put {
                schema,
                key,
                value: Secret::new(value),
            }],
        }
    }

    async fn bucket_indexes(
        &self,
        request: &mut Candidate,
        bucket: &Bucket,
        now: u64,
    ) -> Result<(), StorageError> {
        let mut indexes = BTreeMap::new();
        // Each map's keys read in place, in the same order as before.
        let keyed = bucket
            .tokens
            .keys()
            .map(|k| ("tok", k))
            .chain(bucket.refresh.keys().map(|k| ("rt", k)))
            .chain(bucket.codes.keys().map(|k| ("code", k)))
            .chain(bucket.pushed.keys().map(|k| ("par", k)))
            .chain(bucket.devices.keys().map(|k| ("dev", k)))
            .chain(bucket.consents.keys().map(|k| ("cons", k)));
        for (ix, key) in keyed {
            indexes.insert((ix, digest_key(key)), ());
        }
        for family in bucket
            .tokens
            .values()
            .filter_map(|t| t.family_id.as_deref())
            .chain(bucket.refresh.values().map(|r| r.family_id.as_str()))
        {
            indexes.insert(("fam", digest_key(family)), ());
        }
        for ((ix, id), ()) in indexes {
            let row = IndexRow {
                client: bucket.id.as_str(),
                key: &*id,
                at: now,
            };
            let value = encode("index", &row)?;
            request.mutations.push(Mutation::Put {
                schema: atomic_schema(ix_name(ix)),
                key: id,
                value: Secret::new(value),
            });
        }
        let mut subjects = BTreeMap::new();
        for consent in bucket.consents.values() {
            subjects.insert(digest_key(&consent.subject), ());
        }
        for (id, ()) in subjects {
            let raw = self.authority(SUBJECT_INDEX, &id).await?;
            let cell: Option<Cell<SubjectIndex>> = raw
                .as_deref()
                .map(authority_body)
                .transpose()?
                .flatten()
                .map(|body| decode(SUBJECT_INDEX, body))
                .transpose()?;
            let mut cell = cell.unwrap_or(Cell {
                v: 0,
                b: SubjectIndex::default(),
                at: 0,
                id: String::new(),
                e: nonce()?,
            });
            cell.v = cell.v.checked_add(1).ok_or_else(|| {
                StorageError::new("oauth_as store: subject index version exhausted")
            })?;
            cell.at = now;
            cell.id.clear();
            cell.id.push_str(&id);
            if cell
                .b
                .clients
                .get(&bucket.id)
                .is_none_or(|i| now.saturating_sub(i.at) > INDEX_GRACE_SECS / 2)
            {
                cell.b
                    .clients
                    .insert(bucket.id.clone(), Indexed { at: now });
            }
            let schema = atomic_schema(SUBJECT_INDEX);
            request.predicates.push(Predicate {
                schema,
                key: Arc::clone(&id),
                expected: guard(raw),
            });
            request.mutations.push(Mutation::Put {
                schema,
                key: id,
                value: Secret::new(encode(SUBJECT_INDEX, &cell)?),
            });
        }
        let mut codes = BTreeMap::new();
        for grant in bucket.devices.values() {
            let (code, owner) = user_code(grant);
            codes.insert(digest_key(&code), owner);
        }
        let previous: Option<Cell<Bucket>> = request
            .predicates
            .iter()
            .find(|p| p.schema == atomic_schema("bucket"))
            .and_then(|p| match &p.expected {
                Expected::Exact(body) => Some(body.expose(&busbar_kernel::seal::lend()).as_slice()),
                Expected::Absent => None,
            })
            .map(authority_body)
            .transpose()?
            .flatten()
            .map(|body| decode("bucket", body))
            .transpose()?;
        let mut released = BTreeMap::new();
        if let Some(previous) = previous {
            for grant in previous.b.devices.values() {
                let (code, owner) = user_code(grant);
                let id = digest_key(&code);
                if !codes.contains_key(&id) {
                    released.insert(id, owner);
                }
            }
        }
        for (id, owner) in released {
            let raw = self.authority("uc", &id).await?;
            let cell: Option<Cell<Option<String>>> = raw
                .as_deref()
                .map(authority_body)
                .transpose()?
                .flatten()
                .map(|body| decode("uc", body))
                .transpose()?;
            let Some(mut cell) = cell else {
                continue;
            };
            if cell.b.as_deref() != Some(owner.as_str()) {
                continue;
            }
            let value = if now.saturating_sub(cell.at) > RETIRE_AFTER_SECS {
                tombstone()?
            } else {
                cell.v = cell.v.checked_add(1).ok_or_else(|| {
                    StorageError::new("oauth_as store: user-code index version exhausted")
                })?;
                cell.b = None;
                cell.at = now;
                cell.id.clear();
                cell.id.push_str(&id);
                encode("uc", &cell)?
            };
            let schema = atomic_schema("uc");
            request.predicates.push(Predicate {
                schema,
                key: Arc::clone(&id),
                expected: guard(raw),
            });
            request.mutations.push(Mutation::Put {
                schema,
                key: id,
                value: Secret::new(value),
            });
        }
        for (id, owner) in codes {
            let raw = self.authority("uc", &id).await?;
            let cell: Option<Cell<Option<String>>> = raw
                .as_deref()
                .map(authority_body)
                .transpose()?
                .flatten()
                .map(|body| decode("uc", body))
                .transpose()?;
            let mut cell = cell.unwrap_or(Cell {
                v: 0,
                b: None,
                at: 0,
                id: String::new(),
                e: nonce()?,
            });
            if cell.b.as_deref().is_some_and(|held| held != owner) {
                return Err(StorageError::new(
                    "user code is already indexed for a different device_code",
                ));
            }
            cell.v = cell.v.checked_add(1).ok_or_else(|| {
                StorageError::new("oauth_as store: user-code index version exhausted")
            })?;
            cell.at = now;
            cell.id.clear();
            cell.id.push_str(&id);
            cell.b = Some(owner);
            let schema = atomic_schema("uc");
            request.predicates.push(Predicate {
                schema,
                key: Arc::clone(&id),
                expected: guard(raw),
            });
            request.mutations.push(Mutation::Put {
                schema,
                key: id,
                value: Secret::new(encode("uc", &cell)?),
            });
        }
        Ok(())
    }

    async fn read_record(&self, schema: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.store
            .get(schema, key)
            .await
            .map(|v| v.map(|v| v.into_exposed(&busbar_kernel::seal::lend())))
            .map_err(|e| failed("read record", e))
    }

    pub(crate) async fn authority(
        &self,
        name: &str,
        id: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let schema = atomic_schema(name);
        self.settle(schema, Some(id.as_bytes())).await?;
        let value = self.read_record(schema, id.as_bytes()).await?;
        if let Some(value) = &value {
            authority_body(value)?;
        }
        Ok(value)
    }

    pub(crate) fn schema(name: &str) -> &'static str {
        if atomic_kind(name) {
            atomic_schema(name)
        } else {
            kind(name)
        }
    }

    pub(crate) async fn get_body(
        &self,
        name: &str,
        id: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        if atomic_kind(name) {
            // A live authoritative body is the whole record: hand the read back, uncopied.
            return match self.authority(name, id).await? {
                Some(v) => {
                    let live = authority_body(&v)?.is_some();
                    Ok(live.then_some(v))
                }
                None => Ok(None),
            };
        }
        let schema = Self::schema(name);
        self.settle(schema, Some(id.as_bytes())).await?;
        self.read_record(schema, id.as_bytes()).await
    }

    async fn get<T: DeserializeOwned>(
        &self,
        name: &str,
        id: &str,
    ) -> Result<Option<T>, StorageError> {
        self.get_body(name, id)
            .await?
            .map(|body| decode(name, &body))
            .transpose()
    }

    async fn put_body(
        &self,
        name: &str,
        id: impl Into<Key>,
        body: Vec<u8>,
    ) -> Result<(), StorageError> {
        if atomic_kind(name) {
            return Err(StorageError::new(
                "oauth_as store: authoritative records require an exact candidate",
            ));
        }
        let key: Key = id.into();
        let schema = Self::schema(name);
        self.settle(schema, Some(key.as_bytes())).await?;
        self.submit(Candidate {
            predicates: vec![],
            mutations: vec![Mutation::Put {
                schema,
                key,
                value: Secret::new(body),
            }],
        })
        .await
        .map(drop)
    }

    async fn put<T: Serialize>(
        &self,
        name: &str,
        id: impl Into<Key>,
        value: &T,
    ) -> Result<(), StorageError> {
        self.put_body(name, id, encode(name, value)?).await
    }

    async fn claim(&self, name: &str, token: &str, expires_at: u64) -> Result<bool, StorageError> {
        let kind = kind(name);
        self.store
            .register_claims(kind)
            .map_err(|error| failed("register claim cleanup", error))?;
        let state = {
            let mut claims = self.claims.lock().unwrap_or_else(|p| p.into_inner());
            let tokens = claims.entry(kind).or_default();
            match tokens.get(token) {
                Some(state) => Arc::clone(state),
                None => {
                    let state = Arc::new(tokio::sync::Mutex::new(ClaimState {
                        expires_at,
                        pending: None,
                        terminal: false,
                    }));
                    super::cold::first_keyed(tokens, token, Arc::clone(&state));
                    state
                }
            }
        };
        let lease = ClaimLease {
            entries: &self.claims,
            kind,
            token,
            state,
        };
        // One delivery owner resolves this address at a time. A competing caller
        // observes the durable consumed claim after the first owner finishes;
        // cancellation keeps the same expiry and native attempt available to retry.
        let mut claim = lease.state.lock().await;
        if claim.terminal {
            claim.expires_at = expires_at;
            claim.terminal = false;
        }
        if claim.expires_at != expires_at {
            return Err(StorageError::new(
                "oauth_as store: pending claim expiry changed",
            ));
        }
        let outcome = match claim.pending {
            Some(claim) => self.store.retry_claim(kind, claim).await,
            None => self.store.redeem(kind, token, expires_at).await,
        }
        .map_err(|e| failed("redeem", e))?;
        match outcome {
            scoped::ClaimOutcome::Claimed
            | scoped::ClaimOutcome::AlreadyClaimed
            | scoped::ClaimOutcome::Expired => {
                claim.pending = None;
                claim.terminal = true;
                Ok(matches!(outcome, scoped::ClaimOutcome::Claimed))
            }
            scoped::ClaimOutcome::Pending(pending)
            | scoped::ClaimOutcome::Reconcile(pending)
            | scoped::ClaimOutcome::Busy(pending) => {
                claim.pending = Some(pending);
                Err(failed("unresolved claim", outcome))
            }
        }
    }

    pub(crate) async fn read_cell<T: DeserializeOwned + Default>(
        &self,
        kind_name: &str,
        id: &str,
    ) -> Result<(u64, u64, String, T), StorageError> {
        Ok(match self.get::<Cell<T>>(kind_name, id).await? {
            None => (0, 0, String::new(), T::default()),
            Some(c) => (c.v, c.at, c.e, c.b),
        })
    }

    pub(crate) async fn cas_cell<T, R>(
        &self,
        kind_name: &str,
        id: impl Into<Key>,
        now: u64,
        f: impl FnMut(&mut T, u64) -> Result<Swap<R>, StorageError>,
    ) -> Result<R, StorageError>
    where
        T: Serialize + DeserializeOwned + Default,
    {
        self.cas_cell_guarded(kind_name, id.into(), None, now, f)
            .await?
            .ok_or_else(|| StorageError::new("oauth_as store: unexpected family guard"))
    }

    async fn cas_cell_guarded<T, R>(
        &self,
        kind_name: &str,
        id: Key,
        family: Option<&str>,
        now: u64,
        mut f: impl FnMut(&mut T, u64) -> Result<Swap<R>, StorageError>,
    ) -> Result<Option<R>, StorageError>
    where
        T: Serialize + DeserializeOwned + Default,
    {
        let schema = atomic_schema(kind_name);
        // The family's key, made once: every attempt's guard shares it.
        let family_id = family.map(digest_key);
        for attempt in 0..SWAP_ATTEMPTS {
            let family_guard = if let Some(family_id) = &family_id {
                let raw = self.authority("family", family_id).await?;
                let cell: Option<Cell<FamilyBar>> = raw
                    .as_deref()
                    .map(authority_body)
                    .transpose()?
                    .flatten()
                    .map(|body| decode("family", body))
                    .transpose()?;
                if cell.is_some_and(|c| c.b.times.is_some()) {
                    return Ok(None);
                }
                Some(Predicate {
                    schema: atomic_schema("family"),
                    key: Arc::clone(family_id),
                    expected: guard(raw),
                })
            } else {
                None
            };
            let raw = self.authority(kind_name, &id).await?;
            let cell: Option<Cell<T>> = raw
                .as_deref()
                .map(authority_body)
                .transpose()?
                .flatten()
                .map(|body| decode(kind_name, body))
                .transpose()?;
            let (v, at, epoch, mut value) = match cell {
                Some(c) => (c.v, c.at, c.e, c.b),
                None => (0, 0, String::new(), T::default()),
            };
            let (answer, retire) = match f(&mut value, at)? {
                Swap::Keep(r) => return Ok(Some(r)),
                Swap::Write(r) => (r, false),
                Swap::Retire(r, changed) => {
                    if v != 0 && now.saturating_sub(at) > RETIRE_AFTER_SECS {
                        (r, true)
                    } else if changed && v != 0 {
                        (r, false)
                    } else {
                        return Ok(Some(r));
                    }
                }
            };
            let next = v
                .checked_add(1)
                .ok_or_else(|| StorageError::new("oauth_as store: cell version exhausted"))?;

            let epoch = if v == 0 { nonce()? } else { epoch };
            let body = if retire {
                tombstone()?
            } else {
                let cell = CellOut {
                    v: next,
                    b: &value,
                    at: now,
                    id: &id,
                    e: &epoch,
                };
                encode(kind_name, &cell)?
            };
            let mut candidate = Self::candidate(schema, Arc::clone(&id), raw, body);
            let request = &mut candidate;
            if let Some(guard) = family_guard {
                request.predicates.push(guard);
            }
            if kind_name == "bucket" {
                let body = encode(kind_name, &value)?;
                let bucket = decode::<Bucket>(kind_name, &body)?;
                self.bucket_indexes(request, &bucket, now).await?;
            }
            match self.submit(candidate).await? {
                Decision::Applied => return Ok(Some(answer)),
                Decision::ConditionConflict => {}
            }

            tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(20)))).await;
        }
        Err(super::cold::no_version_won(kind_name, SWAP_ATTEMPTS))
    }

    pub(crate) async fn bucket(&self, client_id: &str) -> Result<Bucket, StorageError> {
        Ok(self
            .read_cell::<Bucket>("bucket", &digest(client_id))
            .await?
            .3)
    }

    pub(crate) async fn update<R>(
        &self,
        client_id: &str,
        now: u64,
        mut f: impl FnMut(&mut Bucket, u64) -> Result<Swap<R>, StorageError>,
    ) -> Result<R, StorageError> {
        self.cas_cell(
            "bucket",
            digest_key(client_id),
            now,
            |b: &mut Bucket, at| {
                if b.id != client_id {
                    b.id.clear();
                    b.id.push_str(client_id);
                }
                f(b, at)
            },
        )
        .await
    }

    async fn update_guarded<R>(
        &self,
        client_id: &str,
        family: Option<&str>,
        now: u64,
        mut f: impl FnMut(&mut Bucket, u64) -> Result<Swap<R>, StorageError>,
    ) -> Result<Option<R>, StorageError> {
        self.cas_cell_guarded(
            "bucket",
            digest_key(client_id),
            family,
            now,
            |b: &mut Bucket, at| {
                if b.id != client_id {
                    b.id.clear();
                    b.id.push_str(client_id);
                }
                f(b, at)
            },
        )
        .await
    }

    async fn index(
        &self,
        ix: &str,
        key: &str,
        client_id: &str,
        now: u64,
    ) -> Result<(), StorageError> {
        let id = digest_key(key);
        let row = IndexRow {
            client: client_id,
            key: &*id,
            at: now,
        };
        let name = ix_name(ix);
        for _ in 0..SWAP_ATTEMPTS {
            let raw = self.authority(name, &id).await?;
            let candidate = Self::candidate(
                atomic_schema(name),
                Arc::clone(&id),
                raw,
                encode(name, &row)?,
            );
            if self.submit(candidate).await? == Decision::Applied {
                return Ok(());
            }
        }
        Err(StorageError::new(
            "oauth_as store: index repeatedly conflicted",
        ))
    }

    async fn client_of(&self, ix: &str, key: &str) -> Result<Option<String>, StorageError> {
        let Some(body) = self.get_body(ix_name(ix), &digest(key)).await? else {
            return Ok(None);
        };
        decode::<IndexRow>(ix, &body).map(|row| Some(row.client))
    }

    async fn lookup<R>(
        &self,
        ix: &str,
        key: &str,
        pick: impl FnOnce(Bucket) -> Option<R>,
    ) -> Result<Option<R>, StorageError> {
        let Some(client) = self.client_of(ix, key).await? else {
            return Ok(None);
        };
        Ok(pick(self.bucket(&client).await?))
    }

    async fn take<R>(
        &self,
        ix: &str,
        key: &str,
        mut pick: impl FnMut(&mut Bucket) -> Option<R>,
    ) -> Result<Option<R>, StorageError> {
        let Some(client) = self.client_of(ix, key).await? else {
            return Ok(None);
        };
        self.update(&client, now_secs(), |b, _| {
            let taken = pick(b);
            Ok(Swap::when(taken.is_some(), taken))
        })
        .await
    }

    async fn index_subject(
        &self,
        key: &str,
        client_id: &str,
        now: u64,
    ) -> Result<(), StorageError> {
        self.cas_cell::<SubjectIndex, ()>(SUBJECT_INDEX, digest_key(key), now, |ix, _| {
            if ix
                .clients
                .get(client_id)
                .is_some_and(|i| now.saturating_sub(i.at) <= INDEX_GRACE_SECS / 2)
            {
                return Ok(Swap::Keep(()));
            }
            // A client already indexed is refreshed where it lies; a new one is keyed once.
            match ix.clients.get_mut(client_id) {
                Some(indexed) => *indexed = Indexed { at: now },
                None => super::cold::first_keyed(&mut ix.clients, client_id, Indexed { at: now }),
            }
            Ok(Swap::Write(()))
        })
        .await
    }

    async fn family_barred(&self, family_id: Option<&str>) -> Result<bool, StorageError> {
        let Some(family) = family_id else {
            return Ok(false);
        };
        let (_, _, _, bar) = self
            .read_cell::<FamilyBar>("family", &digest(family))
            .await?;
        Ok(bar.times.is_some())
    }

    async fn revoke_family(
        &self,
        family_id: &str,
        window: RevocationWindow,
    ) -> Result<u64, StorageError> {
        let id = digest_key(family_id);
        let now = now_secs();
        for attempt in 0..SWAP_ATTEMPTS {
            let raw = self.authority("family", &id).await?;
            let cell: Option<Cell<FamilyBar>> = raw
                .as_deref()
                .map(authority_body)
                .transpose()?
                .flatten()
                .map(|body| decode("family", body))
                .transpose()?;
            let mut cell = cell.unwrap_or(Cell {
                v: 0,
                b: FamilyBar::default(),
                at: 0,
                id: String::new(),
                e: nonce()?,
            });
            cell.v = cell
                .v
                .checked_add(1)
                .ok_or_else(|| StorageError::new("oauth_as store: family version exhausted"))?;
            cell.at = now;
            cell.id.clear();
            cell.id.push_str(&id);
            cell.b.id.clear();
            cell.b.id.push_str(&id);
            Times::merge(&mut cell.b.times, window);
            let mut request = Self::candidate(
                atomic_schema("family"),
                Arc::clone(&id),
                raw,
                encode("family", &cell)?,
            );
            let request_body = &mut request;

            let index = self.authority("ix.fam", &id).await?;
            let owner: Option<IndexRow> = index
                .as_deref()
                .map(authority_body)
                .transpose()?
                .flatten()
                .map(|body| decode("ix.fam", body))
                .transpose()?;
            request_body.predicates.push(Predicate {
                schema: atomic_schema("ix.fam"),
                key: Arc::clone(&id),
                expected: guard(index),
            });
            let mut removed = 0;
            if let Some(owner) = owner {
                let bucket_id = digest_key(&owner.client);
                let bucket_raw = self.authority("bucket", &bucket_id).await?;
                let bucket: Option<Cell<Bucket>> = bucket_raw
                    .as_deref()
                    .map(authority_body)
                    .transpose()?
                    .flatten()
                    .map(|body| decode("bucket", body))
                    .transpose()?;
                if let Some(mut bucket) = bucket {
                    bucket.b.id.clone_from(&owner.client);
                    let before = bucket.b.tokens.len() + bucket.b.refresh.len();
                    bucket
                        .b
                        .tokens
                        .retain(|t| t.family_id.as_deref() != Some(family_id));
                    bucket.b.refresh.retain(|r| r.family_id != family_id);
                    removed = (before - bucket.b.tokens.len() - bucket.b.refresh.len()) as u64;
                    request_body.predicates.push(Predicate {
                        schema: atomic_schema("bucket"),
                        key: Arc::clone(&bucket_id),
                        expected: guard(bucket_raw),
                    });
                    if removed != 0 {
                        bucket.v = bucket.v.checked_add(1).ok_or_else(|| {
                            StorageError::new("oauth_as store: bucket version exhausted")
                        })?;
                        bucket.at = now;
                        bucket.id.clear();
                        bucket.id.push_str(&bucket_id);
                        request_body.mutations.push(Mutation::Put {
                            schema: atomic_schema("bucket"),
                            key: bucket_id,
                            value: Secret::new(encode("bucket", &bucket)?),
                        });
                        self.bucket_indexes(request_body, &bucket.b, now).await?;
                    }
                } else {
                    request_body.predicates.push(Predicate {
                        schema: atomic_schema("bucket"),
                        key: bucket_id,
                        expected: guard(bucket_raw),
                    });
                }
            }
            match self.submit(request).await? {
                Decision::Applied => return Ok(removed),
                Decision::ConditionConflict => {
                    tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(20)))).await
                }
            }
        }
        Err(StorageError::new(
            "oauth_as store: family revocation repeatedly conflicted",
        ))
    }

    async fn hold_user_code(
        &self,
        normalized: &str,
        device_code: &str,
    ) -> Result<(), StorageError> {
        self.cas_cell::<Option<Cow<'_, str>>, ()>(
            "uc",
            digest_key(normalized),
            now_secs(),
            |held, _| match held.as_deref() {
                Some(owner) if owner != device_code => Err(StorageError::new(
                    "user code is already indexed for a different device_code",
                )),
                Some(_) => Ok(Swap::Keep(())),
                None => {
                    *held = Some(Cow::Borrowed(device_code));
                    Ok(Swap::Write(()))
                }
            },
        )
        .await
    }

    async fn user_code_owner(&self, normalized: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .read_cell::<Option<String>>("uc", &digest(normalized))
            .await?
            .3)
    }

    pub(crate) async fn open_session(
        &self,
        id: &str,
        subject: &str,
        ttl: Duration,
    ) -> Result<(), StorageError> {
        let key = digest_key(id);
        let row = SessionRowOut {
            subject,
            until: now_secs() + ttl.as_secs(),
            id: &key,
        };
        self.put("session", Arc::clone(&key), &row).await
    }

    pub(crate) async fn session_subject(&self, id: &str) -> Result<Option<String>, StorageError> {
        self.session_subject_at(id, now_secs()).await
    }

    async fn session_subject_at(&self, id: &str, now: u64) -> Result<Option<String>, StorageError> {
        Ok(self
            .get::<SessionRow>("session", &digest(id))
            .await?
            .filter(|row| row.until > now)
            .map(|row| row.subject))
    }

    pub(crate) async fn stake(
        &self,
        id: &str,
        key: &crate::consent::Key,
        approve: bool,
        ttl: Duration,
    ) -> Result<(), StorageError> {
        let now = now_secs();
        if self.session_subject_at(id, now).await?.is_none() {
            return Ok(());
        }
        let row_id = StakeId::of(id, key);
        let nonce = nonce()?;
        let row = StakeRowOut {
            approve,
            until: now + ttl.as_secs(),
            id: row_id.as_str(),
            nonce: &nonce,
        };
        self.put("stake", row.id, &row).await
    }

    async fn stake_row(
        &self,
        id: &str,
        key: &crate::consent::Key,
    ) -> Result<Option<StakeRow>, StorageError> {
        Ok(self
            .get::<StakeRow>("stake", StakeId::of(id, key).as_str())
            .await?
            .filter(|row| row.until > now_secs()))
    }

    pub(crate) async fn is_staked(
        &self,
        id: &str,
        key: &crate::consent::Key,
    ) -> Result<bool, StorageError> {
        Ok(self.stake_row(id, key).await?.is_some())
    }

    pub(crate) async fn spend(
        &self,
        id: &str,
        key: &crate::consent::Key,
    ) -> Result<Option<bool>, StorageError> {
        let Some(row) = self.stake_row(id, key).await? else {
            return Ok(None);
        };
        let mut token = StakeId::of(id, key);
        if !row.nonce.is_empty() && !token.push(&row.nonce) {
            return Err(StorageError::new(
                "oauth_as store: a stake row's nonce is longer than any this store writes",
            ));
        }
        Ok(self
            .claim("spent", token.as_str(), row.until)
            .await?
            .then_some(row.approve))
    }

    /// A PENDING pushed request: live, and not the spent marker oauth-as 1.2 leaves under a used
    /// handle (`is_spent`). A spent handle has nothing to consent to; it goes to the library, which
    /// refuses it to the client (RFC 9126 s4, RFC 6749 s4.1.2.1).
    pub(crate) async fn pushed(
        &self,
        request_uri: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, StorageError> {
        let now = now_time();
        self.lookup("par", request_uri, |mut b| {
            b.pushed
                .remove(request_uri)
                .filter(|p| p.expires_at > now && !p.is_spent())
        })
        .await
    }

    pub(crate) async fn mark_pushed_shown(
        &self,
        request_uri: &str,
        until: SystemTime,
    ) -> Result<bool, StorageError> {
        Ok(!self
            .claim("shown", &digest(request_uri), secs_of(until))
            .await?)
    }

    /// The kept signing key row exactly as stored: what a reader of the store sees.
    #[cfg(test)]
    pub(crate) async fn kept_signing_row(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.get_body("key", "signing").await
    }
}

/// A [`SessionRow`] as it is written: the same fields in the same order (the same stored bytes),
/// borrowed from the caller, since the row is only encoded here.
#[derive(Serialize)]
struct SessionRowOut<'a> {
    subject: &'a str,
    until: u64,
    id: &'a str,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct SessionRow {
    pub(crate) subject: String,
    pub(crate) until: u64,
    /// The row's own id, so the sweep can delete it.
    #[serde(default)]
    pub(crate) id: String,
}

/// A stake row's id, `digest(id):digest(key)` (64 + 1 + 64 hex digits), and a spend token's
/// `:nonce` after it, written on the stack.
struct StakeId {
    buf: [u8; STAKE_ID + 1 + STAKE_NONCE_MAX],
    len: usize,
}

/// The length of `digest(id):digest(key)`.
const STAKE_ID: usize = 64 + 1 + 64;
/// The longest nonce a spend token carries: twice what [`nonce`] writes (32 hex digits).
const STAKE_NONCE_MAX: usize = 64;

impl StakeId {
    fn of(id: &str, key: &crate::consent::Key) -> Self {
        let mut buf = [0u8; STAKE_ID + 1 + STAKE_NONCE_MAX];
        // Lowercase hex, as `digest` writes it; each half is exactly 64 digits.
        let _ = hex::encode_to_slice(
            busbar_contract::crypto::sha256(id.as_bytes()),
            &mut buf[..64],
        );
        buf[64] = b':';
        let _ = hex::encode_to_slice(key.digest(), &mut buf[65..STAKE_ID]);
        Self { buf, len: STAKE_ID }
    }

    /// Append `:nonce`; `false`, and nothing appended, when it does not fit.
    fn push(&mut self, nonce: &str) -> bool {
        let end = self.len + 1 + nonce.len();
        let Some(room) = self.buf.get_mut(self.len..end) else {
            return false;
        };
        room[0] = b':';
        room[1..].copy_from_slice(nonce.as_bytes());
        self.len = end;
        true
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

/// A [`StakeRow`] as it is written: the same fields in the same order (the same stored bytes),
/// borrowed, since the row is only encoded here.
#[derive(Serialize)]
struct StakeRowOut<'a> {
    approve: bool,
    until: u64,
    id: &'a str,
    nonce: &'a str,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StakeRow {
    pub(crate) approve: bool,
    pub(crate) until: u64,
    /// The row's own id, so the sweep can delete it.
    #[serde(default)]
    pub(crate) id: String,
    /// This answer's own nonce: its spend claim names it, so each answer is spent once.
    #[serde(default)]
    pub(crate) nonce: String,
}

pub(crate) const LOST_ROW: &str = "oauth_as: a lapsed row was not reclaimed this tick";
pub(crate) const LOST_REPLAY: &str = "oauth_as: a lapsed replay row was not reclaimed this tick";

/// One claimed replay id, kept beside its claim so the sweep can count what it reclaims.
/// A [`ReplayRow`] as it is written: the same fields in the same order, borrowing the id.
#[derive(Serialize)]
struct ReplayRowOut<'a> {
    id: &'a str,
    until: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ReplayRow {
    pub(crate) id: String,
    pub(crate) until: u64,
}

pub(crate) const SUBJECT_INDEX: &str = "ix.subj";

/// A SUBJECT'S INDEX: every client the subject consented to, by client id.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct SubjectIndex {
    #[serde(default)]
    pub(crate) clients: BTreeMap<String, Indexed>,
}

/// When a client was indexed under a subject (Unix seconds).
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Indexed {
    pub(crate) at: u64,
}

/// One credential's index row: the client it was minted for, the credential's digest (the row's
/// id) and when the row was written.
#[derive(Serialize, Deserialize)]
pub(crate) struct IndexRow<S = String> {
    pub(crate) client: S,
    pub(crate) key: S,
    pub(crate) at: u64,
}

pub(crate) fn bucket_holds(b: &Bucket, ix: &str, key: &str) -> bool {
    let is = |value: &str| digest(value) == key;
    match ix {
        "tok" => b.tokens.keys().any(is),
        "rt" => b.refresh.keys().any(is),
        "code" => b.codes.keys().any(is),
        "par" => b.pushed.keys().any(is),
        "dev" => b.devices.keys().any(is),
        "cons" => b.consents.keys().any(is),
        _ => {
            b.tokens
                .values()
                .any(|t| t.family_id.as_deref().is_some_and(is))
                || b.refresh.values().any(|r| is(&r.family_id))
        }
    }
}

/// A token family's barrier, named by its family's digest so the sweep can find it again.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct FamilyBar {
    pub(crate) id: String,
    pub(crate) times: Option<Times>,
}

pub(crate) struct SharedStorage {
    shared: Arc<Shared>,
}

struct Guarded<'a> {
    client: &'a str,
    ix: &'a str,
    key: &'a str,
    family: Option<&'a str>,
    subject: Option<&'a str>,
    established: SystemTime,
}

impl SharedStorage {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    async fn put_guarded(
        &self,
        g: Guarded<'_>,
        insert: impl Fn(&mut Bucket),
        remove: impl Fn(&mut Bucket) -> bool,
    ) -> Result<WriteOutcome, StorageError> {
        let now = now_secs();
        let s = &self.shared;
        if let Some(f) = g.family {
            s.index("fam", f, g.client, now).await?;
        }
        s.index(g.ix, g.key, g.client, now).await?;
        let applied = s
            .update_guarded(g.client, g.family, now, |b, _| {
                if b.barred(g.subject, g.established) {
                    return Ok(Swap::Keep(false));
                }
                insert(b);
                Ok(Swap::Write(true))
            })
            .await?
            .unwrap_or(false);
        if !applied {
            return Ok(WriteOutcome::RefusedRevoked);
        }
        if s.family_barred(g.family).await? {
            s.update(g.client, now, |b, _| Ok(Swap::when(remove(b), ())))
                .await?;
            return Ok(WriteOutcome::RefusedRevoked);
        }
        Ok(WriteOutcome::Applied)
    }
}

impl Storage for SharedStorage {
    async fn get_client(&self, client_id: &ClientId) -> Result<Option<Arc<Client>>, StorageError> {
        Ok(self
            .shared
            .bucket(client_id.as_str())
            .await?
            .client
            .map(Arc::new))
    }

    async fn put_client(&self, client: Client) -> Result<(), StorageError> {
        let id = client.client_id.as_str();
        self.shared
            .update(id, now_secs(), |b, _| {
                b.client = Some(client.clone());
                Ok(Swap::Write(()))
            })
            .await
    }

    async fn compare_and_swap_client(
        &self,
        expected: &Client,
        updated: Client,
    ) -> Result<bool, StorageError> {
        let id = updated.client_id.as_str();
        self.shared
            .update(id, now_secs(), |b, _| {
                if b.client.as_ref() != Some(expected) {
                    return Ok(Swap::Keep(false));
                }
                b.client = Some(updated.clone());
                Ok(Swap::Write(true))
            })
            .await
    }

    async fn delete_client(
        &self,
        client_id: &ClientId,
        window: RevocationWindow,
    ) -> Result<bool, StorageError> {
        if client_id.as_str().is_empty() {
            return Err(StorageError::new(
                "a revocation needs a non-empty client_id; the empty string does not name an \
                 identity a barrier can be recorded for",
            ));
        }
        let existed = self
            .shared
            .update(client_id.as_str(), now_secs(), |b, _| {
                let existed = b.client.take().is_some();
                Times::merge(&mut b.client_barrier, window);
                b.tokens.clear();
                b.refresh.clear();
                b.codes.clear();
                b.pushed.clear();
                b.devices.clear();
                b.consents.clear();
                Ok(Swap::Write(existed))
            })
            .await?;
        Ok(existed)
    }

    async fn put_device_grant(&self, grant: DeviceGrant) -> Result<(), StorageError> {
        let now = now_secs();
        let s = &self.shared;
        let normalized = normalize_user_code(&grant.user_code);
        s.hold_user_code(&normalized, &grant.device_code).await?;
        let client = grant.client_id.as_str();
        s.index("dev", &grant.device_code, client, now).await?;
        s.update(client, now, |b, _| {
            b.devices.insert(grant.clone());
            Ok(Swap::Write(()))
        })
        .await?;
        Ok(())
    }

    async fn get_device_grant(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceGrant>, StorageError> {
        self.shared
            .lookup("dev", device_code, |mut b| b.devices.remove(device_code))
            .await
    }

    async fn find_device_grant_by_user_code(
        &self,
        normalized_user_code: &str,
    ) -> Result<Option<DeviceGrant>, StorageError> {
        let Some(device_code) = self.shared.user_code_owner(normalized_user_code).await? else {
            return Ok(None);
        };
        self.get_device_grant(&device_code).await
    }

    async fn take_device_grant(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceGrant>, StorageError> {
        self.shared
            .take("dev", device_code, |b| b.devices.remove(device_code))
            .await
    }

    async fn compare_and_swap_device_grant(
        &self,
        expected: &DeviceGrantState,
        updated: DeviceGrant,
    ) -> Result<bool, StorageError> {
        let s = &self.shared;
        let Some(client) = s.client_of("dev", &updated.device_code).await? else {
            return Ok(false);
        };
        let is_expected = |b: &Bucket| {
            b.devices
                .get(&updated.device_code)
                .is_some_and(|current| current.state == *expected)
        };

        if !is_expected(&s.bucket(&client).await?) {
            return Ok(false);
        }
        let normalized = normalize_user_code(&updated.user_code);
        if let Some(owner) = s.user_code_owner(&normalized).await? {
            if owner != updated.device_code {
                return Err(StorageError::new(
                    "user code is already indexed for a different device_code",
                ));
            }
        }
        let swapped = s
            .update(&client, now_secs(), |b, _| {
                if !is_expected(b) {
                    return Ok(Swap::Keep(false));
                }
                b.devices.insert(updated.clone());
                Ok(Swap::Write(true))
            })
            .await?;
        Ok(swapped)
    }

    async fn put_authorization_code(
        &self,
        record: AuthorizationCodeRecord,
    ) -> Result<(), StorageError> {
        let now = now_secs();
        let client = record.client_id.as_str();
        self.shared.index("code", &record.code, client, now).await?;
        self.shared
            .update(client, now, |b, _| {
                b.codes.insert(record.clone());
                Ok(Swap::Write(()))
            })
            .await
    }

    async fn compare_and_swap_authorization_code(
        &self,
        expected: &AuthorizationCodeState,
        updated: AuthorizationCodeRecord,
    ) -> Result<bool, StorageError> {
        let Some(client) = self.shared.client_of("code", &updated.code).await? else {
            return Ok(false);
        };
        self.shared
            .update(&client, now_secs(), |b, _| {
                match b.codes.get(&updated.code) {
                    Some(current) if current.state == *expected => {}
                    _ => return Ok(Swap::Keep(false)),
                }
                b.codes.insert(updated.clone());
                Ok(Swap::Write(true))
            })
            .await
    }

    async fn take_authorization_code(
        &self,
        code: &str,
    ) -> Result<Option<AuthorizationCodeRecord>, StorageError> {
        self.shared
            .take("code", code, |b| b.codes.remove(code))
            .await
    }

    async fn put_pushed_authorization_request(
        &self,
        record: PushedAuthorizationRequest,
    ) -> Result<WriteOutcome, StorageError> {
        let now = now_secs();
        let client = record.client_id.as_str();
        self.shared
            .index("par", &record.request_uri, client, now)
            .await?;
        self.shared
            .update(client, now, |b, _| {
                if b.barred(None, record.pushed_at) {
                    return Ok(Swap::Keep(WriteOutcome::RefusedRevoked));
                }
                b.pushed.insert(record.clone());
                Ok(Swap::Write(WriteOutcome::Applied))
            })
            .await
    }

    async fn take_pushed_authorization_request(
        &self,
        request_uri: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, StorageError> {
        self.shared
            .take("par", request_uri, |b| b.pushed.remove(request_uri))
            .await
    }

    async fn put_token(&self, token: IssuedToken) -> Result<WriteOutcome, StorageError> {
        let client = token.client_id.as_str();
        let access = token.access_token.as_str();
        let g = Guarded {
            client,
            ix: "tok",
            key: access,
            family: token.family_id.as_deref(),
            subject: token.subject.as_deref(),
            established: token.grant_established_at,
        };
        self.put_guarded(
            g,
            |b| {
                b.tokens.insert(token.clone());
            },
            |b| b.tokens.remove(access).is_some(),
        )
        .await
    }

    async fn get_token(
        &self,
        access_token: &str,
    ) -> Result<Option<Arc<IssuedToken>>, StorageError> {
        self.shared
            .lookup("tok", access_token, |mut b| {
                b.tokens.remove(access_token).map(Arc::new)
            })
            .await
    }

    async fn delete_token(&self, access_token: &str) -> Result<(), StorageError> {
        self.shared
            .take("tok", access_token, |b| b.tokens.remove(access_token))
            .await
            .map(drop)
    }

    async fn put_refresh_token(
        &self,
        record: RefreshTokenRecord,
    ) -> Result<WriteOutcome, StorageError> {
        let rt = record.refresh_token.as_str();
        let g = Guarded {
            client: record.client_id.as_str(),
            ix: "rt",
            key: rt,
            family: Some(&record.family_id),
            subject: record.subject.as_deref(),
            established: record.grant_established_at,
        };
        self.put_guarded(
            g,
            |b| {
                b.refresh.insert(record.clone());
            },
            |b| b.refresh.remove(rt).is_some(),
        )
        .await
    }

    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<Arc<RefreshTokenRecord>>, StorageError> {
        self.shared
            .lookup("rt", refresh_token, |mut b| {
                b.refresh.remove(refresh_token).map(Arc::new)
            })
            .await
    }

    async fn rotate_refresh_token(
        &self,
        expected: &RefreshTokenRecord,
        spent: &RefreshTokenRecord,
        access: &IssuedToken,
        next: Option<&RefreshTokenRecord>,
    ) -> Result<bool, StorageError> {
        let now = now_secs();
        let s = &self.shared;
        let client = expected.client_id.as_str();
        if s.family_barred(Some(&expected.family_id)).await? {
            return Ok(false);
        }
        s.index("tok", &access.access_token, client, now).await?;
        if let Some(f) = &access.family_id {
            s.index("fam", f, client, now).await?;
        }
        if let Some(n) = next {
            s.index("rt", &n.refresh_token, client, now).await?;
            s.index("fam", &n.family_id, client, now).await?;
        }
        let rotated = s
            .update_guarded(client, Some(&expected.family_id), now, |b, _| {
                if b.refresh.get(&expected.refresh_token) != Some(expected)
                    || b.barred(expected.subject.as_deref(), expected.grant_established_at)
                {
                    return Ok(Swap::Keep(false));
                }
                b.refresh.insert(spent.clone());
                b.tokens.insert(access.clone());
                if let Some(n) = next {
                    b.refresh.insert(n.clone());
                }
                Ok(Swap::Write(true))
            })
            .await?
            .unwrap_or(false);
        if rotated && s.family_barred(Some(&expected.family_id)).await? {
            s.update(client, now, |b, _| {
                b.tokens.remove(&access.access_token);
                if let Some(n) = next {
                    b.refresh.remove(&n.refresh_token);
                }
                Ok(Swap::Write(()))
            })
            .await?;
            return Ok(false);
        }
        Ok(rotated)
    }

    async fn take_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshTokenRecord>, StorageError> {
        self.shared
            .take("rt", refresh_token, |b| b.refresh.remove(refresh_token))
            .await
    }

    async fn revoke_token_family(
        &self,
        family_id: &str,
        window: RevocationWindow,
    ) -> Result<u64, StorageError> {
        if family_id.is_empty() {
            return Err(StorageError::new(
                "a revocation needs a non-empty family_id; the empty string does not name an \
                 identity a barrier can be recorded for",
            ));
        }
        self.shared.revoke_family(family_id, window).await
    }

    async fn put_consent(&self, record: ConsentRecord) -> Result<(), StorageError> {
        let now = now_secs();
        let s = &self.shared;
        let client = record.client_id.as_str();
        s.index("cons", &record.consent_id, client, now).await?;
        s.index_subject(&record.subject, client, now).await?;
        s.update(client, now, |b, _| {
            b.consents.insert(record.clone());
            Ok(Swap::Write(()))
        })
        .await
    }

    async fn compare_and_swap_consent(
        &self,
        expected: Option<&ConsentRecord>,
        updated: ConsentRecord,
    ) -> Result<bool, StorageError> {
        let now = now_secs();
        let s = &self.shared;
        let client = updated.client_id.as_str();
        s.index("cons", &updated.consent_id, client, now).await?;
        s.index_subject(&updated.subject, client, now).await?;
        s.update(client, now, |b, _| {
            let current = b
                .consents
                .values()
                .find(|c| c.client_id == updated.client_id && c.subject == updated.subject);
            match (current, expected) {
                (Some(live), Some(expected)) if live == expected => {}
                (None, None) => {}
                _ => return Ok(Swap::Keep(false)),
            }
            b.consents.insert(updated.clone());
            Ok(Swap::Write(true))
        })
        .await
    }

    async fn get_consent(
        &self,
        consent_id: &str,
    ) -> Result<Option<Arc<ConsentRecord>>, StorageError> {
        self.shared
            .lookup("cons", consent_id, |mut b| {
                b.consents.remove(consent_id).map(Arc::new)
            })
            .await
    }

    async fn find_consent(
        &self,
        client_id: &ClientId,
        subject: &str,
    ) -> Result<Option<Arc<ConsentRecord>>, StorageError> {
        Ok(self
            .shared
            .bucket(client_id.as_str())
            .await?
            .consents
            .into_values()
            .find(|c| &c.client_id == client_id && c.subject.as_ref() == subject)
            .map(Arc::new))
    }

    async fn consents_for_subject(
        &self,
        subject: &str,
    ) -> Result<Vec<Arc<ConsentRecord>>, StorageError> {
        self.shared.consents_of(subject).await
    }

    async fn revoke_consent(
        &self,
        consent_id: &str,
        window: RevocationWindow,
    ) -> Result<u64, StorageError> {
        let Some(client) = self.shared.client_of("cons", consent_id).await? else {
            return Ok(0);
        };
        let removed = self
            .shared
            .update(&client, now_secs(), |b, _| {
                let Some(peek) = b.consents.get(consent_id) else {
                    return Ok(Swap::Keep(0));
                };
                if peek.client_id.as_str().is_empty() || peek.subject.is_empty() {
                    return Err(StorageError::new(
                        "a revocation needs a non-empty client_id and subject; the empty string \
                         does not name an identity a barrier can be recorded for",
                    ));
                }
                let consent = b
                    .consents
                    .remove(consent_id)
                    .expect("the peek above read the same bucket");
                let cid = consent.client_id;
                let subject = consent.subject.into_string();
                let mut slot = b.consent_barriers.get(&subject).copied();
                Times::merge(&mut slot, window);
                let before = b.records();
                let of_grant = |client: &ClientId, s: Option<&str>| *client == cid && s == Some(subject.as_str());
                b.tokens
                    .retain(|t| !of_grant(&t.client_id, t.subject.as_deref()));
                b.refresh
                    .retain(|r| !of_grant(&r.client_id, r.subject.as_deref()));
                b.codes
                    .retain(|c| !of_grant(&c.client_id, Some(c.subject.as_str())));
                b.devices.retain(|d| {
                    let gone = d.client_id == cid
                        && matches!(&d.state, DeviceGrantState::Approved { subject: s } if *s == subject);
                    !gone
                });
                if let Some(t) = slot {
                    b.consent_barriers.insert(subject, t);
                }
                Ok(Swap::Write((before - b.records()) as u64))
            })
            .await?;
        Ok(removed)
    }

    async fn claim_replay_id(
        &self,
        id: &str,
        expires_at: SystemTime,
    ) -> Result<bool, StorageError> {
        let s = &self.shared;
        let key = digest_key(id);
        let won = s.claim("replay", &key, secs_of(expires_at)).await?;
        if won {
            let row = ReplayRowOut {
                id: &key,
                until: secs_of(expires_at),
            };
            s.put("replay", Arc::clone(&key), &row).await?;
        }
        Ok(won)
    }

    async fn sweep_expired(&self, now: SystemTime) -> Result<u64, StorageError> {
        self.shared.sweep_expired(now).await
    }
}

#[cfg(test)]
#[path = "tests/shared_tests.rs"]
mod shared_tests;
