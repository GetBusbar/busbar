// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `oauth-as` storage over `CoreStore` under host-private scope `oauth-as`.
//!
//! Per-client state lives in one versioned, AEAD-sealed `Bucket` cell swapped via CAS, with
//! digest index rows (`ix.*`), subject consent indexes, family revocation barriers, one-time
//! claim rows (`CoreStore::redeem`), and background expiry sweeping.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_engine::atrest::{Sealer, AEAD};
use busbar_engine::store::{Claim, CoreStore, Op, Outcome, Scope};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::secure::SecureVec;
use oauth_as::authorization::{AuthorizationCodeRecord, AuthorizationCodeState};
use oauth_as::client::{Client, ClientAuth, ClientId};
use oauth_as::consent::ConsentRecord;
use oauth_as::device::{normalize_user_code, DeviceGrant, DeviceGrantState};
use oauth_as::par::PushedAuthorizationRequest;
use oauth_as::store::{RevocationWindow, Storage, StorageError, WriteOutcome};
use oauth_as::token::{IssuedToken, RefreshTokenRecord, RefreshTokenState};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const INSTANCE: &str = "oauth-as";
const LABEL: &str = "\u{1}oauth_as\u{1}";
/// Minimum age after last update before an empty cell may be retired (version claim + clock skew).
const RETIRE_AFTER_SECS: u64 = 120 + 30;
/// Minimum age before an orphan index row may be swept.
const INDEX_GRACE_SECS: u64 = 600;
const SWAP_ATTEMPTS: u32 = 64;
const MAX_CELL_BYTES: usize = 16 * 1024 * 1024;
/// Idle timeout before an empty dynamically registered client is deleted.
pub(super) const REGISTERED_CLIENT_IDLE: Duration = Duration::from_secs(24 * 60 * 60);

const SUBJECTS: &str = "ix.subj";
/// The rows holding spent refresh tokens, one each: a presented one still revokes its family, and none weighs on
/// the client's bucket.
const SPENT_REFRESH: &str = "rt-spent";
/// The most spent records one bucket write moves to their own rows (a bucket of an earlier build holds them all).
const SPENT_PER_WRITE: usize = 64;
/// The most orphan index rows one commit of the sweep deletes.
const ORPHANS_PER_COMMIT: usize = 64;

busbar_engine::impl_one! {
    pub(super) fn kind(name: &str) -> String { format!("{LABEL}{name}") }
    pub(super) fn atomic(name: &str) -> String { format!("{LABEL}{name}.atomic.v1") }
    fn ix_atomic(ix: &str) -> String { format!("{LABEL}ix.{ix}.atomic.v1") }
    fn fail(what: &str, f: impl std::fmt::Debug) -> StorageError { StorageError::new(format!("oauth_as store: {what}: {f:?}")) }
    fn err(why: &str) -> StorageError { StorageError::new(format!("oauth_as store: {why}")) }
    fn taken() -> StorageError { StorageError::new("user code is already indexed for a different device_code") }
    pub(super) fn digest(value: &str) -> String { codec::hex_lower(&busbar_crypto::sha256(value.as_bytes())) }
    fn nonce() -> Result<String, StorageError> { busbar_crypto::random::<16>().map(|b| codec::hex_lower(&b)).map_err(|_| StorageError::new("oauth_as store: the system's random source gave nothing")) }
    pub(super) fn tombstone() -> Result<Vec<u8>, StorageError> { Ok(format!("-{}", nonce()?).into_bytes()) }
    pub(super) fn body(value: &[u8]) -> Result<Option<&[u8]>, StorageError> { match value.split_first() { Some((b'-', nonce)) if nonce.len() == 32 => Ok(None), Some((b'-', _)) | None => Err(err("invalid authoritative record")), _ => Ok(Some(value)) } }
}

fn encode<T: Serialize>(what: &str, value: &T) -> Result<Vec<u8>, StorageError> {
    busbar_plugin_sdk::json::to_vec(value)
        .map_err(|e| StorageError::new(format!("oauth_as store: {what} did not encode: {e}")))
}

fn decode<T: DeserializeOwned>(what: &str, body: &[u8]) -> Result<T, StorageError> {
    busbar_plugin_sdk::json::parse_foreign(body)
        .map_err(|e| StorageError::new(format!("oauth_as store: {what} did not decode: {e}")))
}

busbar_engine::impl_one! { fn secs_of(t: SystemTime) -> u64 { t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) } }

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Times {
    recorded_at: SystemTime,
    until: SystemTime,
}

impl Times {
    busbar_engine::impl_one! {
        fn merge(slot: &mut Option<Times>, w: RevocationWindow) { let t = slot.get_or_insert(Times { recorded_at: w.recorded_at, until: w.until }); t.until = t.until.max(w.until); t.recorded_at = t.recorded_at.max(w.recorded_at); }
        fn covers(self, established: SystemTime) -> bool { established <= self.recorded_at }
    }
}

type Map<R> = BTreeMap<String, R>;

/// Per-client bucket swapped atomically as one versioned cell.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Bucket {
    id: String,
    client: Option<Client>,
    client_barrier: Option<Times>,
    consent_barriers: BTreeMap<String, Times>,
    tokens: Map<IssuedToken>,
    refresh: Map<RefreshTokenRecord>,
    codes: Map<AuthorizationCodeRecord>,
    pushed: Map<PushedAuthorizationRequest>,
    devices: Map<DeviceGrant>,
    consents: Map<ConsentRecord>,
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

    busbar_engine::impl_one! {
        fn records(&self) -> usize { self.tokens.len() + self.refresh.len() + self.codes.len() + self.devices.len() }
        fn idle(&self) -> bool { self.records() == 0 && self.pushed.is_empty() && self.consents.is_empty() }
        fn holds_nothing(&self) -> bool { self.client.is_none() && self.client_barrier.is_none() && self.consent_barriers.is_empty() && self.idle() }
    }
}

/// The index rows (`ix.*` name, row id) that lead to `bucket`'s records.
fn index_keys(bucket: &Bucket) -> BTreeSet<(&'static str, String)> {
    let families = bucket.tokens.values();
    let families = families
        .filter_map(|t| t.family_id.as_deref())
        .chain(bucket.refresh.values().map(|r| r.family_id.as_str()));
    let plain = [
        ("tok", bucket.tokens.keys().cloned().collect::<Vec<_>>()),
        ("rt", bucket.refresh.keys().cloned().collect()),
        ("code", bucket.codes.keys().cloned().collect()),
        ("par", bucket.pushed.keys().map(|k| digest(k)).collect()),
        ("dev", bucket.devices.keys().map(|k| digest(k)).collect()),
        ("cons", bucket.consents.keys().map(|k| digest(k)).collect()),
        ("fam", families.map(digest).collect()),
    ];
    let named = |(ix, ids): (&'static str, Vec<String>)| ids.into_iter().map(move |id| (ix, id));
    plain.into_iter().flat_map(named).collect()
}

busbar_engine::impl_one! {
    /// The user codes (digest, device code) of `bucket`'s device grants.
    fn user_codes(bucket: &Bucket) -> BTreeMap<String, String> { let code_of = |d: &DeviceGrant| { (digest(&normalize_user_code(&d.user_code)), d.device_code.clone(),) }; bucket.devices.values().map(code_of).collect() }
}

/// What a bucket's records were indexed under before a change to it.
struct Indexes {
    keys: BTreeSet<(&'static str, String)>,
    codes: BTreeMap<String, String>,
}

impl Indexes {
    fn of(bucket: &Bucket) -> Self {
        Self {
            keys: index_keys(bucket),
            codes: user_codes(bucket),
        }
    }
}

busbar_engine::impl_one! {
    /// Takes up to [`SPENT_PER_WRITE`] spent refresh records out of `bucket`, by row id.
    fn take_spent(bucket: &mut Bucket) -> Vec<(String, RefreshTokenRecord)> { let ids: Vec<String> = bucket.refresh.iter().filter(|(_, r)| r.state == RefreshTokenState::Spent).take(SPENT_PER_WRITE).map(|(id, _)| id.clone()).collect(); ids.iter().filter_map(|id| bucket.refresh.remove_entry(id)).collect() }
}

/// Versioned envelope wrapping a persisted cell body.
#[derive(Serialize, Deserialize)]
pub(super) struct Cell<T> {
    pub(super) v: u64,
    pub(super) b: T,
    #[serde(default)]
    pub(super) at: u64,
    #[serde(default)]
    pub(super) id: String,
    #[serde(default)]
    pub(super) e: String,
}

impl<T> Cell<T> {
    fn fresh(b: T) -> Result<Self, StorageError> {
        let e = nonce()?;
        Ok(Self {
            v: 0,
            b,
            at: 0,
            id: String::new(),
            e,
        })
    }

    fn next(&mut self, what: &str, id: &str, now: u64) -> Result<(), StorageError> {
        let spent = || StorageError::new(format!("oauth_as store: {what} version exhausted"));
        self.v = self.v.checked_add(1).ok_or_else(spent)?;
        self.at = now;
        id.clone_into(&mut self.id);
        Ok(())
    }
}

pub(super) enum Swap<R> {
    Write(R),
    Keep(R),
    Retire(R, bool),
}

enum SwapAction {
    Write,
    Keep,
    Retire(bool),
}

impl<R> Swap<R> {
    fn when(changed: bool, r: R) -> Self {
        if changed {
            Swap::Write(r)
        } else {
            Swap::Keep(r)
        }
    }
}

#[derive(Serialize, Deserialize)]
struct IndexRow {
    client: String,
    key: String,
    at: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct SubjectIndex {
    #[serde(default)]
    clients: BTreeMap<String, Indexed>,
}

impl SubjectIndex {
    busbar_engine::impl_one! {
        fn touch(&mut self, client: &str, now: u64) -> bool { if self.clients.get(client).is_some_and(|i| now.saturating_sub(i.at) <= INDEX_GRACE_SECS / 2) { return false; } self.clients.insert(client.to_owned(), Indexed { at: now }); true }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
struct Indexed {
    at: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct FamilyBar {
    id: String,
    times: Option<Times>,
}

#[derive(Serialize, Deserialize)]
struct SessionRow {
    subject: String,
    until: u64,
    #[serde(default)]
    id: String,
}

#[derive(Serialize, Deserialize)]
struct StakeRow {
    approve: bool,
    until: u64,
    #[serde(default)]
    id: String,
    #[serde(default)]
    nonce: String,
}

#[derive(Serialize, Deserialize)]
struct ReplayRow {
    id: String,
    until: u64,
}

enum Row {
    Guard(String, String, Option<Vec<u8>>),
    Put(String, String, Vec<u8>),
    Delete(String, String),
}

/// The at-rest keys: the current one seals, and it or an earlier one (`auth.signing_keys_verify_only`) opens.
pub(super) struct Ring {
    current: Sealer,
    earlier: Vec<Sealer>,
}

impl From<Sealer> for Ring {
    fn from(current: Sealer) -> Self {
        Self::new(current, Vec::new())
    }
}

impl Ring {
    pub(super) fn new(current: Sealer, earlier: Vec<Sealer>) -> Self {
        Self { current, earlier }
    }

    pub(super) fn seal(&self, meta: [&str; 4], plain: &[u8]) -> Result<String, String> {
        self.current.seal_credential(meta, plain)
    }

    pub(super) fn open(&self, meta: [&str; 4], envelope: &str) -> Option<SecureVec> {
        std::iter::once(&self.current)
            .chain(&self.earlier)
            .find_map(|key| key.open_credential(meta, envelope))
    }

    /// Whether `envelope` is sealed under one of the earlier keys.
    pub(super) fn stale(&self, envelope: &[u8]) -> bool {
        let kid = envelope
            .strip_prefix(AEAD.as_bytes())
            .and_then(|rest| rest.split(|b| *b == b':').next());
        kid.is_some_and(|kid| self.earlier.iter().any(|key| key.kid().as_bytes() == kid))
    }
}

/// `oauth-as` storage over `CoreStore`, sealing cell bodies at rest.
pub(super) struct Kept {
    store: Arc<CoreStore>,
    scope: Scope,
    ring: Ring,
    /// Whether a sweep has found every row sealed under the current at-rest key.
    resealed: AtomicBool,
    /// Clients named by their metadata document: held in memory, never written to the store.
    pub(super) documents: super::cimd::Documents,
}

impl Kept {
    pub(super) fn sealed(store: Arc<CoreStore>, ring: impl Into<Ring>) -> Result<Self, String> {
        let scope = Scope::host_private(INSTANCE).map_err(|e| format!("oauth_as store: {e:?}"))?;
        Ok(Self {
            store,
            scope,
            ring: ring.into(),
            resealed: AtomicBool::new(false),
            documents: super::cimd::Documents::default(),
        })
    }

    fn open_cell(&self, schema: &str, id: &str, raw: &[u8]) -> Result<SecureVec, StorageError> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| StorageError::new("oauth_as store: sealed cell is not utf-8"))?;
        self.ring
            .open([INSTANCE, schema, id, "cell"], text)
            .ok_or_else(|| StorageError::new("oauth_as store: sealed cell failed authentication"))
    }

    fn seal_plain(
        &self,
        schema: &str,
        id: &str,
        mut plain: Vec<u8>,
    ) -> Result<Vec<u8>, StorageError> {
        let out = self
            .ring
            .seal([INSTANCE, schema, id, "cell"], &plain)
            .map(String::into_bytes)
            .map_err(|e| StorageError::new(format!("oauth_as store: seal failed: {e}")));
        plain.fill(0);
        out
    }

    fn encode_sealed<T: Serialize>(
        &self,
        schema: &str,
        id: &str,
        what: &str,
        value: &T,
    ) -> Result<Vec<u8>, StorageError> {
        let plain = encode(what, value)?;
        self.seal_plain(schema, id, plain)
    }

    fn push_guarded(
        rows: &mut Vec<Row>,
        schema: String,
        id: &str,
        raw: Option<Vec<u8>>,
        value: Vec<u8>,
    ) {
        rows.push(Row::Guard(schema.clone(), id.to_owned(), raw));
        rows.push(Row::Put(schema, id.to_owned(), value));
    }

    fn open_live_sealed(
        &self,
        schema: &str,
        id: &str,
        raw: Option<&[u8]>,
    ) -> Result<Option<SecureVec>, StorageError> {
        let Some(live) = raw.map(body).transpose()?.flatten() else {
            return Ok(None);
        };
        self.open_cell(schema, id, live).map(Some)
    }

    fn live_of_sealed<T: DeserializeOwned>(
        &self,
        schema: &str,
        id: &str,
        what: &str,
        raw: Option<&[u8]>,
    ) -> Result<Option<T>, StorageError> {
        let Some(plain) = self.open_live_sealed(schema, id, raw)? else {
            return Ok(None);
        };
        decode(what, plain.as_slice()).map(Some)
    }

    async fn read(&self, schema: &str, id: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let value = Box::pin(self.store.get(&self.scope, schema, id.as_bytes()))
            .await
            .map_err(|e| fail("read record", e))?;
        Ok(value.map(|v| v.as_slice().to_vec()))
    }

    async fn commit(&self, rows: &[Row]) -> Result<bool, StorageError> {
        let over = |schema: &str, value: &[u8]| {
            schema.ends_with(".atomic.v1") && value.len() > MAX_CELL_BYTES
        };
        let oversized = rows.iter().any(|row| match row {
            Row::Guard(schema, _, Some(value)) | Row::Put(schema, _, value) => over(schema, value),
            _ => false,
        });
        if oversized {
            return Err(err("logical cell exceeds byte budget"));
        }
        let ops: Vec<Op<'_>> = rows
            .iter()
            .map(|row| match row {
                Row::Guard(s, k, None) => Op::Absent {
                    scope: &self.scope,
                    schema: s,
                    key: k.as_bytes(),
                },
                Row::Guard(s, k, Some(v)) => Op::Exact {
                    scope: &self.scope,
                    schema: s,
                    key: k.as_bytes(),
                    value: v,
                },
                Row::Put(s, k, v) => Op::Put {
                    scope: &self.scope,
                    schema: s,
                    key: k.as_bytes(),
                    value: v,
                },
                Row::Delete(s, k) => Op::Delete {
                    scope: &self.scope,
                    schema: s,
                    key: k.as_bytes(),
                },
            })
            .collect();
        match Box::pin(self.store.commit(&ops)).await {
            Ok(Outcome::Applied) => Ok(true),
            Ok(Outcome::Conflict) => Ok(false),
            Err(e) => Err(fail("conditional record", e)),
        }
    }

    async fn cell<T: DeserializeOwned>(
        &self,
        name: &str,
        id: &str,
    ) -> Result<(Option<Vec<u8>>, Option<Cell<T>>), StorageError> {
        let schema = atomic(name);
        let raw = self.read(&schema, id).await?;
        let cell = self.live_of_sealed(&schema, id, name, raw.as_deref())?;
        Ok((raw, cell))
    }

    async fn read_cell<T: DeserializeOwned + Default>(
        &self,
        name: &str,
        id: &str,
    ) -> Result<T, StorageError> {
        Ok(self
            .cell::<T>(name, id)
            .await?
            .1
            .map_or_else(T::default, |c| c.b))
    }

    /// Compare-and-swap on a non-bucket cell `name`/`id` (one async state machine per cell type `T`,
    /// never monomorphized per caller closure or return type).
    async fn cas_cell<T>(
        &self,
        name: &str,
        id: &str,
        family: Option<&str>,
        now: u64,
        f: &mut (dyn FnMut(&mut T, u64) -> Result<SwapAction, StorageError> + Send),
    ) -> Result<bool, StorageError>
    where
        T: Serialize + DeserializeOwned + Default + Send + 'static,
    {
        let family_id = family.map(digest);
        for attempt in 0..SWAP_ATTEMPTS {
            let mut rows = Vec::new();
            if let Some(family_id) = &family_id {
                let (raw, bar) = self.cell::<FamilyBar>("family", family_id).await?;
                if bar.is_some_and(|c| c.b.times.is_some()) {
                    return Ok(false);
                }
                rows.push(Row::Guard(atomic("family"), family_id.clone(), raw));
            }
            let (raw, cell) = self.cell::<T>(name, id).await?;
            let (v, at, epoch, mut value) = match cell {
                Some(c) => (c.v, c.at, c.e, c.b),
                None => (0, 0, String::new(), T::default()),
            };
            let retire = match f(&mut value, at)? {
                SwapAction::Keep => return Ok(true),
                SwapAction::Write => false,
                SwapAction::Retire(changed) => {
                    if v != 0 && now.saturating_sub(at) > RETIRE_AFTER_SECS {
                        true
                    } else if changed && v != 0 {
                        false
                    } else {
                        return Ok(true);
                    }
                }
            };
            let next = v
                .checked_add(1)
                .ok_or_else(|| err("cell version exhausted"))?;
            let epoch = if v == 0 { nonce()? } else { epoch };
            let schema = atomic(name);
            let cell = Cell {
                v: next,
                b: &value,
                at: now,
                id: id.to_owned(),
                e: epoch,
            };
            let written = if retire {
                tombstone()?
            } else {
                self.encode_sealed(&schema, id, name, &cell)?
            };
            Self::push_guarded(&mut rows, schema, id, raw, written);
            if self.commit(&rows).await? {
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(20)))).await;
        }
        Err(StorageError::new(format!(
            "oauth_as store: {name}: no version won in {SWAP_ATTEMPTS} attempts"
        )))
    }

    async fn cas<T, R>(
        &self,
        name: &str,
        id: &str,
        family: Option<&str>,
        now: u64,
        mut f: impl FnMut(&mut T, u64) -> Result<Swap<R>, StorageError> + Send,
    ) -> Result<Option<R>, StorageError>
    where
        T: Serialize + DeserializeOwned + Default + Send + 'static,
        R: Send,
    {
        let mut answer = None;
        let applied = self
            .cas_cell::<T>(
                name,
                id,
                family,
                now,
                &mut |value, at| match f(value, at)? {
                    Swap::Keep(r) => {
                        answer = Some(r);
                        Ok(SwapAction::Keep)
                    }
                    Swap::Write(r) => {
                        answer = Some(r);
                        Ok(SwapAction::Write)
                    }
                    Swap::Retire(r, changed) => {
                        answer = Some(r);
                        Ok(SwapAction::Retire(changed))
                    }
                },
            )
            .await?;
        Ok(if applied { answer } else { None })
    }

    /// Non-generic compare-and-swap on a `Bucket` cell, writing bucket indexes and optional family
    /// barrier guards atomically. Sharing one concrete async state machine avoids monomorphizing
    /// the CAS loop, retry backoff, and index maintenance across every caller closure and return type.
    async fn cas_bucket(
        &self,
        client_id: &str,
        family: Option<&str>,
        now: u64,
        f: &mut (dyn FnMut(&mut Bucket, u64) -> Result<SwapAction, StorageError> + Send),
    ) -> Result<bool, StorageError> {
        let id = digest(client_id);
        let family_id = family.map(digest);
        for attempt in 0..SWAP_ATTEMPTS {
            let mut rows = Vec::new();
            if let Some(family_id) = &family_id {
                let (raw, bar) = self.cell::<FamilyBar>("family", family_id).await?;
                if bar.is_some_and(|c| c.b.times.is_some()) {
                    return Ok(false);
                }
                rows.push(Row::Guard(atomic("family"), family_id.clone(), raw));
            }
            let (raw, cell) = self.cell::<Bucket>("bucket", &id).await?;
            let (v, at, epoch, mut value) = match cell {
                Some(c) => (c.v, c.at, c.e, c.b),
                None => (0, 0, String::new(), Bucket::default()),
            };
            let before = Indexes::of(&value);
            if value.id != client_id {
                client_id.clone_into(&mut value.id);
            }
            let retire = match f(&mut value, at)? {
                SwapAction::Keep => return Ok(true),
                SwapAction::Write => false,
                SwapAction::Retire(changed) => {
                    if v != 0 && now.saturating_sub(at) > RETIRE_AFTER_SECS {
                        true
                    } else if changed && v != 0 {
                        false
                    } else {
                        return Ok(true);
                    }
                }
            };
            let next = v
                .checked_add(1)
                .ok_or_else(|| err("cell version exhausted"))?;
            let epoch = if v == 0 { nonce()? } else { epoch };
            let schema = atomic("bucket");
            for (row_id, record) in take_spent(&mut value) {
                let spent = kind(SPENT_REFRESH);
                let sealed = self.encode_sealed(&spent, &row_id, SPENT_REFRESH, &record)?;
                rows.push(Row::Put(spent, row_id.clone(), sealed));
                rows.push(Row::Delete(ix_atomic("rt"), row_id));
            }
            let cell = Cell {
                v: next,
                b: &value,
                at: now,
                id: id.clone(),
                e: epoch,
            };
            let written = if retire {
                tombstone()?
            } else {
                self.encode_sealed(&schema, &id, "bucket", &cell)?
            };
            Self::push_guarded(&mut rows, schema, &id, raw, written);
            self.indexes(&mut rows, &value, &before, now).await?;
            if self.commit(&rows).await? {
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(20)))).await;
        }
        Err(StorageError::new(format!(
            "oauth_as store: bucket: no version won in {SWAP_ATTEMPTS} attempts"
        )))
    }

    async fn indexes(
        &self,
        rows: &mut Vec<Row>,
        bucket: &Bucket,
        before: &Indexes,
        now: u64,
    ) -> Result<(), StorageError> {
        // A row a record already had stands as long as its bucket holds the record, so only new ones are written.
        for (ix, id) in index_keys(bucket).difference(&before.keys) {
            let schema = ix_atomic(ix);
            let row = IndexRow {
                client: bucket.id.clone(),
                key: id.clone(),
                at: now,
            };
            let sealed = self.encode_sealed(&schema, id, "index", &row)?;
            rows.push(Row::Put(schema, id.clone(), sealed));
        }
        let subjects: BTreeMap<String, ()> = bucket
            .consents
            .values()
            .map(|c| (digest(&c.subject), ()))
            .collect();
        let subj_schema = atomic(SUBJECTS);
        for (id, ()) in subjects {
            let (raw, cell) = self.cell::<SubjectIndex>(SUBJECTS, &id).await?;
            let mut cell = cell.map_or_else(|| Cell::fresh(SubjectIndex::default()), Ok)?;
            // Every client the subject consented to shares this row, so it is written only when it changes.
            if !cell.b.touch(&bucket.id, now) {
                continue;
            }
            cell.next("subject index", &id, now)?;
            let sealed = self.encode_sealed(&subj_schema, &id, SUBJECTS, &cell)?;
            Self::push_guarded(rows, subj_schema.clone(), &id, raw, sealed);
        }
        let codes = user_codes(bucket);
        let released: BTreeMap<String, String> = before
            .codes
            .iter()
            .filter(|(id, _)| !codes.contains_key(*id))
            .map(|(id, owner)| (id.clone(), owner.clone()))
            .collect();
        let held = codes.into_iter().map(|(id, owner)| (id, owner, true));
        let freed = released.into_iter().map(|(id, owner)| (id, owner, false));
        for (id, owner, hold) in freed.chain(held) {
            let (raw, cell) = self.cell::<Option<String>>("uc", &id).await?;
            let mut cell = match cell {
                Some(cell) => cell,
                None if !hold => continue,
                None => Cell::fresh(None)?,
            };
            let value = if hold {
                if cell.b.as_deref().is_some_and(|held| held != owner) {
                    return Err(taken());
                }
                cell.b = Some(owner);
                None
            } else if cell.b.as_deref() != Some(owner.as_str()) {
                continue;
            } else if now.saturating_sub(cell.at) > RETIRE_AFTER_SECS {
                Some(tombstone()?)
            } else {
                cell.b = None;
                None
            };
            let uc_schema = atomic("uc");
            let value = match value {
                Some(retired) => retired,
                None => {
                    cell.next("user-code index", &id, now)?;
                    self.encode_sealed(&uc_schema, &id, "uc", &cell)?
                }
            };
            Self::push_guarded(rows, uc_schema, &id, raw, value);
        }
        Ok(())
    }

    async fn bucket(&self, client_id: &str) -> Result<Bucket, StorageError> {
        self.read_cell::<Bucket>("bucket", &digest(client_id)).await
    }

    async fn update<R: Send>(
        &self,
        client_id: &str,
        family: Option<&str>,
        now: u64,
        mut f: impl FnMut(&mut Bucket, u64) -> Result<Swap<R>, StorageError> + Send,
    ) -> Result<Option<R>, StorageError> {
        let mut answer = None;
        let applied = self
            .cas_bucket(client_id, family, now, &mut |b, at| match f(b, at)? {
                Swap::Keep(r) => {
                    answer = Some(r);
                    Ok(SwapAction::Keep)
                }
                Swap::Write(r) => {
                    answer = Some(r);
                    Ok(SwapAction::Write)
                }
                Swap::Retire(r, changed) => {
                    answer = Some(r);
                    Ok(SwapAction::Retire(changed))
                }
            })
            .await?;
        Ok(if applied { answer } else { None })
    }

    async fn update_bucket_now(
        &self,
        client_id: &str,
        f: &mut (dyn FnMut(&mut Bucket, u64) -> Result<SwapAction, StorageError> + Send),
    ) -> Result<(), StorageError> {
        let now = self.now().await?;
        if self.cas_bucket(client_id, None, now, f).await? {
            Ok(())
        } else {
            Err(StorageError::new("oauth_as store: unexpected family guard"))
        }
    }

    async fn update_now<R: Send>(
        &self,
        client_id: &str,
        mut f: impl FnMut(&mut Bucket, u64) -> Result<Swap<R>, StorageError> + Send,
    ) -> Result<R, StorageError> {
        let mut answer = None;
        self.update_bucket_now(client_id, &mut |b, at| match f(b, at)? {
            Swap::Keep(r) => {
                answer = Some(r);
                Ok(SwapAction::Keep)
            }
            Swap::Write(r) => {
                answer = Some(r);
                Ok(SwapAction::Write)
            }
            Swap::Retire(r, changed) => {
                answer = Some(r);
                Ok(SwapAction::Retire(changed))
            }
        })
        .await?;
        answer.ok_or_else(|| StorageError::new("oauth_as store: missing swap answer"))
    }

    async fn index(&self, ix: &str, key: &str, client: &str, now: u64) -> Result<(), StorageError> {
        let id = digest(key);
        let row = IndexRow {
            client: client.to_owned(),
            key: id.clone(),
            at: now,
        };
        let schema = ix_atomic(ix);
        for _ in 0..SWAP_ATTEMPTS {
            let raw = self.read(&schema, &id).await?;
            raw.as_deref().map(body).transpose()?;
            let sealed = self.encode_sealed(&schema, &id, "index", &row)?;
            let rows = [
                Row::Guard(schema.clone(), id.clone(), raw),
                Row::Put(schema.clone(), id.clone(), sealed),
            ];
            if self.commit(&rows).await? {
                return Ok(());
            }
        }
        Err(err("index repeatedly conflicted"))
    }

    async fn client_of(&self, ix: &str, key: &str) -> Result<Option<String>, StorageError> {
        let schema = ix_atomic(ix);
        let id = digest(key);
        let raw = self.read(&schema, &id).await?;
        Ok(self
            .live_of_sealed::<IndexRow>(&schema, &id, ix, raw.as_deref())?
            .map(|r| r.client))
    }

    async fn lookup<R>(
        &self,
        ix: &str,
        key: &str,
        pick: impl FnOnce(Bucket) -> Option<R>,
    ) -> Result<Option<R>, StorageError> {
        match self.client_of(ix, key).await? {
            Some(client) => Ok(pick(self.bucket(&client).await?)),
            None => Ok(None),
        }
    }

    /// Looks up an issued access token together with the store's observed UTC seconds (0 extra `M_CLOCK` calls).
    pub(super) async fn token_at(
        &self,
        tok: &str,
    ) -> Result<(u64, Option<Arc<IssuedToken>>), StorageError> {
        let schema = ix_atomic("tok");
        let id = digest(tok);
        let (now_s, raw) = Box::pin(self.store.get_at(&self.scope, &schema, id.as_bytes()))
            .await
            .map_err(|e| fail("read record", e))?;
        let Some(client) = self
            .live_of_sealed::<IndexRow>(&schema, &id, "tok", raw.as_deref())?
            .map(|r| r.client)
        else {
            return Ok((now_s, None));
        };
        Ok((
            now_s,
            self.bucket(&client).await?.tokens.remove(&id).map(Arc::new),
        ))
    }

    async fn take<R: Send>(
        &self,
        ix: &str,
        key: &str,
        mut pick: impl FnMut(&mut Bucket) -> Option<R> + Send,
    ) -> Result<Option<R>, StorageError> {
        let Some(client) = self.client_of(ix, key).await? else {
            return Ok(None);
        };
        self.update_now(&client, |b, _| {
            let t = pick(b);
            Ok(Swap::when(t.is_some(), t))
        })
        .await
    }

    async fn index_subject(
        &self,
        subject: &str,
        client: &str,
        now: u64,
    ) -> Result<(), StorageError> {
        self.cas::<SubjectIndex, ()>(SUBJECTS, &digest(subject), None, now, |ix, _| {
            Ok(Swap::when(ix.touch(client, now), ()))
        })
        .await
        .map(drop)
    }

    async fn family_barred(&self, family: Option<&str>) -> Result<bool, StorageError> {
        let Some(f) = family else { return Ok(false) };
        let bar = self.read_cell::<FamilyBar>("family", &digest(f)).await?;
        Ok(bar.times.is_some())
    }

    busbar_engine::impl_one! {
        /// The spent refresh record kept in its own row for `rt`, with the row as read; `None` once its family, its
        /// client or its consent was revoked.
        async fn spent_refresh(&self, rt: &str) -> Result<Option<(Vec<u8>, RefreshTokenRecord)>, StorageError> { let (schema, id) = (kind(SPENT_REFRESH), digest(rt)); let Some(raw) = self.read(&schema, &id).await? else { return Ok(None); }; let plain = self.open_cell(&schema, &id, &raw)?; let record: RefreshTokenRecord = decode(SPENT_REFRESH, plain.as_slice())?; if self.family_barred(Some(&record.family_id)).await? { return Ok(None); } let bucket = self.bucket(record.client_id.as_str()).await?; let barred = bucket.barred(record.subject.as_deref(), record.grant_established_at); Ok((!barred).then_some((raw, record))) }
    }

    /// Records a family revocation barrier and removes the family's credentials from its client bucket atomically.
    async fn revoke_family(
        &self,
        family: &str,
        window: RevocationWindow,
    ) -> Result<u64, StorageError> {
        let id = digest(family);
        let now = self.now().await?;
        for attempt in 0..SWAP_ATTEMPTS {
            let (raw, cell) = self.cell::<FamilyBar>("family", &id).await?;
            let mut cell = cell.map_or_else(|| Cell::fresh(FamilyBar::default()), Ok)?;
            cell.next("family", &id, now)?;
            cell.b.id.clone_from(&id);
            Times::merge(&mut cell.b.times, window);
            let (fam_s, ix_s, bkt_s) = (atomic("family"), atomic("ix.fam"), atomic("bucket"));
            let mut rows = Vec::new();
            let fam_val = self.encode_sealed(&fam_s, &id, "family", &cell)?;
            Self::push_guarded(&mut rows, fam_s, &id, raw, fam_val);
            let index = self.read(&ix_s, &id).await?;
            let owner: Option<IndexRow> =
                self.live_of_sealed(&ix_s, &id, "ix.fam", index.as_deref())?;
            rows.push(Row::Guard(ix_s, id.clone(), index));
            let mut removed = 0;
            if let Some(owner) = owner {
                let bucket_id = digest(&owner.client);
                let (bucket_raw, bucket) = self.cell::<Bucket>("bucket", &bucket_id).await?;
                rows.push(Row::Guard(bkt_s.clone(), bucket_id.clone(), bucket_raw));
                if let Some(mut bucket) = bucket {
                    let indexed = Indexes::of(&bucket.b);
                    bucket.b.id.clone_from(&owner.client);
                    let before = bucket.b.tokens.len() + bucket.b.refresh.len();
                    bucket
                        .b
                        .tokens
                        .retain(|_, t| t.family_id.as_deref() != Some(family));
                    bucket.b.refresh.retain(|_, r| r.family_id != family);
                    removed = count(before - bucket.b.tokens.len() - bucket.b.refresh.len());
                    if removed != 0 {
                        bucket.next("bucket", &bucket_id, now)?;
                        let sealed = self.encode_sealed(&bkt_s, &bucket_id, "bucket", &bucket)?;
                        rows.push(Row::Put(bkt_s.clone(), bucket_id.clone(), sealed));
                        self.indexes(&mut rows, &bucket.b, &indexed, now).await?;
                    }
                }
            }
            if self.commit(&rows).await? {
                return Ok(removed);
            }
            tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(20)))).await;
        }
        Err(err("family revocation repeatedly conflicted"))
    }

    async fn put<T: Serialize + Sync>(
        &self,
        name: &str,
        id: &str,
        row: &T,
    ) -> Result<(), StorageError> {
        let schema = kind(name);
        let sealed = self.encode_sealed(&schema, id, name, row)?;
        let rows = [Row::Put(schema, id.to_owned(), sealed)];
        self.commit(&rows).await.map(drop)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        name: &str,
        id: &str,
    ) -> Result<Option<T>, StorageError> {
        let schema = kind(name);
        let Some(raw) = self.read(&schema, id).await? else {
            return Ok(None);
        };
        let plain = self.open_cell(&schema, id, &raw)?;
        decode(name, plain.as_slice()).map(Some)
    }

    /// One-time claim of `token` under `name` until `until`, committed atomically with `effect`.
    async fn claim(
        &self,
        name: &str,
        token: &str,
        until: u64,
        effect: &[Op<'_>],
    ) -> Result<bool, StorageError> {
        let claimed = Box::pin(
            self.store
                .redeem(INSTANCE, &kind(name), token, until, effect),
        )
        .await;
        Ok(claimed.map_err(|e| fail("redeem", e))? == Claim::Claimed)
    }

    async fn now(&self) -> Result<u64, StorageError> {
        Box::pin(self.store.now())
            .await
            .map_err(|e| fail("the store's clock", e))
    }

    pub(super) async fn clock(&self) -> Result<SystemTime, StorageError> {
        Ok(UNIX_EPOCH + Duration::from_secs(self.now().await?))
    }

    pub(super) async fn open_session(
        &self,
        id: &str,
        subject: &str,
        ttl: Duration,
    ) -> Result<(), StorageError> {
        let key = digest(id);
        let row = SessionRow {
            subject: subject.to_owned(),
            until: self.now().await? + ttl.as_secs(),
            id: key.clone(),
        };
        self.put("session", &key, &row).await
    }

    pub(super) async fn session_subject(&self, id: &str) -> Result<Option<String>, StorageError> {
        let now = self.now().await?;
        Ok(self
            .get::<SessionRow>("session", &digest(id))
            .await?
            .filter(|row| row.until > now)
            .map(|row| row.subject))
    }

    /// Stores a one-time consent answer for a live session.
    pub(super) async fn stake(
        &self,
        id: &str,
        key: &[u8; 32],
        approve: bool,
        ttl: Duration,
    ) -> Result<(), StorageError> {
        if self.session_subject(id).await?.is_none() {
            return Ok(());
        }
        let row_id = format!("{}:{}", digest(id), codec::hex_lower(key));
        let row = StakeRow {
            approve,
            until: self.now().await? + ttl.as_secs(),
            id: row_id.clone(),
            nonce: nonce()?,
        };
        self.put("stake", &row_id, &row).await
    }

    /// Atomically consumes and returns the staked consent answer for `id` and `key`, if present.
    pub(super) async fn spend(
        &self,
        id: &str,
        key: &[u8; 32],
    ) -> Result<Option<bool>, StorageError> {
        let row_id = format!("{}:{}", digest(id), codec::hex_lower(key));
        let now = self.now().await?;
        let Some(row) = self
            .get::<StakeRow>("stake", &row_id)
            .await?
            .filter(|r| r.until > now)
        else {
            return Ok(None);
        };
        let token = if row.nonce.is_empty() {
            row_id
        } else {
            format!("{row_id}:{}", row.nonce)
        };
        Ok(self
            .claim("spent", &token, row.until, &[])
            .await?
            .then_some(row.approve))
    }

    /// Reads a pending pushed authorization request without spending it (RFC 9126 s4).
    pub(super) async fn pushed(
        &self,
        uri: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, StorageError> {
        // The library's own clock judges a pushed request's expiry, so this read does too.
        let now = SystemTime::now();
        let live = |p: &PushedAuthorizationRequest| p.expires_at > now && !p.is_spent();
        self.lookup("par", uri, |mut b| b.pushed.remove(uri).filter(live))
            .await
    }

    /// Records that the consent page has shown this PAR handle; returns `true` if already shown.
    pub(super) async fn mark_pushed_shown(
        &self,
        uri: &str,
        until: SystemTime,
    ) -> Result<bool, StorageError> {
        let token = digest(uri);
        let fresh = self.claim("shown", &token, secs_of(until), &[]);
        Ok(!fresh.await?)
    }

    /// Deletes, with its tokens and codes, every stored client only `issuer.clients` can have written that `keep`
    /// no longer lists; dynamically registered and metadata-document clients are left alone.
    pub(super) async fn prune_provisioned(&self, keep: &[Client]) -> Result<(), StorageError> {
        let (schema, recorded_at) = (atomic("bucket"), self.clock().await?);
        let until = recorded_at + Duration::from_secs(super::MAX_REFRESH_TTL);
        let mut after: Option<Vec<u8>> = None;
        loop {
            let scan = self.store.scan(&self.scope, &schema, b"", after.as_deref());
            let page = Box::pin(scan).await.map_err(|e| fail("scan clients", e))?;
            for (key, value) in page.rows {
                let id = String::from_utf8_lossy(&key);
                let cell = self.live_of_sealed(&schema, &id, "bucket", Some(value.as_slice()));
                let client = cell.ok().flatten().and_then(|c: Cell<Bucket>| c.b.client);
                let configured = |c: &Client| {
                    c.registration.is_none()
                        && matches!(c.auth, ClientAuth::ConfidentialAssertion { .. })
                        && !keep.iter().any(|k| k.client_id == c.client_id)
                };
                if let Some(gone) = client.filter(configured) {
                    let window = RevocationWindow { recorded_at, until };
                    self.delete_client(&gone.client_id, window).await?;
                }
            }
            let Some(next) = page.next else {
                return Ok(());
            };
            after = Some(next);
        }
    }

    busbar_engine::impl_one! {
        /// Sweeps expired buckets, idle dynamic clients, barriers, claims, sessions, stakes, and orphan indexes.
        async fn sweep(&self, now: SystemTime) -> Result<u64, StorageError> { let mut removed = 0u64;
        // Whether some row is, or may be, still sealed under an earlier at-rest key.
        let mut stale = false; let warn = |line: String| super::say("WARN", &line); for name in ["replay", "spent", "shown"] { if let Err(e) = Box::pin(self.store.sweep_claims(INSTANCE, &kind(name))).await { warn(format!("oauth_as: lapsed {name} claims were not reclaimed this tick: {e:?}")); } } let tables = ["bucket", "family", "replay", "session", "stake", SPENT_REFRESH, "uc", SUBJECTS, "ix.tok", "ix.rt", "ix.code", "ix.par", "ix.dev", "ix.cons", "ix.fam"]; for name in tables { let index = name.strip_prefix("ix.").filter(|_| name != SUBJECTS); let schema = if matches!(name, "replay" | "session" | "stake" | SPENT_REFRESH) { kind(name) } else { atomic(name) }; let mut after: Option<Vec<u8>> = None; loop { let scan = self.store.scan(&self.scope, &schema, b"", after.as_deref()); let page = match Box::pin(scan).await { Ok(page) => page, Err(e) => { warn(format!("oauth_as: the {name} rows were not swept this tick: {e:?}")); stale = true; break; } };
        // Index rows past their grace period, by the client they name: a bucket is read once per page.
        let mut indexed: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new(); for (key, value) in page.rows { let Ok(key_str) = std::str::from_utf8(&key) else { super::say("WARN", &format!("oauth_as: non-utf8 {name} key skipped")); continue; }; let raw = value.as_slice().to_vec(); if self.ring.stale(&raw) { stale = true; if let Err(e) = Box::pin(self.reseal(&schema, key_str, raw)).await { warn(format!("oauth_as: a {name} row was not sealed under the current key this tick: {e}")); } continue; } let swept = if index.is_some() { let lapsed = self.lapsed_index(&schema, key_str, &raw, secs_of(now)); Box::pin(lapsed).await.map(|client| { if let Some(client) = client { let rows = indexed.entry(client).or_default(); rows.push((key_str.to_owned(), raw)); } 0 }) } else { Box::pin(self.sweep_row(name, &schema, key_str, raw, now)).await }; match swept { Ok(n) => removed += n, Err(e) => warn(format!("oauth_as: a lapsed {name} row was not reclaimed this tick: {e}")), } } for (client, rows) in indexed { let ix = index.unwrap_or_default(); let swept = self.sweep_orphans(ix, &schema, &client, &rows); if let Err(e) = Box::pin(swept).await { warn(format!("oauth_as: lapsed {name} rows were not reclaimed this tick: {e}")); } } let Some(next) = page.next else { break }; after = Some(next); } } let rotating = !self.ring.earlier.is_empty(); if rotating && !stale && !self.resealed.swap(true, Ordering::Relaxed) { super::say("INFO", "every record the issuer keeps is sealed under the current auth.signing_key; it no longer needs auth.signing_keys_verify_only"); } Ok(removed) }
    }

    /// Seals a row kept under an earlier at-rest key with the current one, unless it changed meanwhile.
    async fn reseal(&self, schema: &str, key: &str, raw: Vec<u8>) -> Result<(), StorageError> {
        let plain = self.open_cell(schema, key, &raw)?;
        let sealed = self.seal_plain(schema, key, plain.as_slice().to_vec())?;
        let mut rows = Vec::new();
        Self::push_guarded(&mut rows, schema.to_owned(), key, Some(raw), sealed);
        self.commit(&rows).await.map(drop)
    }

    busbar_engine::impl_one! {
        /// The client an index row past its grace period names. A row an earlier build retired is deleted here.
        async fn lapsed_index(&self, schema: &str, key: &str, raw: &[u8], now: u64) -> Result<Option<String>, StorageError> { let Some(live) = body(raw)? else { let rows = [Row::Guard(schema.to_owned(), key.to_owned(), Some(raw.to_vec())), Row::Delete(schema.to_owned(), key.to_owned())]; return self.commit(&rows).await.map(|_| None); }; let plain = self.open_cell(schema, key, live)?; let row: IndexRow = decode("index", plain.as_slice())?; let lapsed = !row.key.is_empty() && now.saturating_sub(row.at) > INDEX_GRACE_SECS; Ok(lapsed.then_some(row.client)) }
        /// Deletes those of `client`'s index `rows` (id, value as read) whose record its bucket no longer holds. The ids
        /// are digests of random values, so no later record takes a deleted one.
        async fn sweep_orphans(&self, ix: &str, schema: &str, client: &str, rows: &[(String, Vec<u8>)]) -> Result<(), StorageError> { let bucket_id = digest(client); let (bucket_raw, bucket) = self.cell::<Bucket>("bucket", &bucket_id).await?; let keys = bucket.map(|c| index_keys(&c.b)).unwrap_or_default(); let held: BTreeSet<&str> = keys.iter().filter(|(name, _)| *name == ix).map(|(_, id)| id.as_str()).collect(); let orphans: Vec<_> = rows.iter().filter(|(id, _)| !held.contains(id.as_str())).collect(); for batch in orphans.chunks(ORPHANS_PER_COMMIT) { let mut ops = vec![Row::Guard(atomic("bucket"), bucket_id.clone(), bucket_raw.clone())]; for (id, raw) in batch { ops.push(Row::Guard(schema.to_owned(), id.clone(), Some(raw.clone()))); ops.push(Row::Delete(schema.to_owned(), id.clone())); } self.commit(&ops).await?; } Ok(()) }
    }

    async fn sweep_row(
        &self,
        name: &str,
        schema: &str,
        key: &str,
        raw: Vec<u8>,
        now: SystemTime,
    ) -> Result<u64, StorageError> {
        let now_s = secs_of(now);
        if matches!(name, "replay" | "session" | "stake") {
            use busbar_plugin_sdk::json;
            let plain = self.open_cell(schema, key, &raw)?;
            let row = json::parse_value(plain.as_slice()).map_err(|e| {
                StorageError::new(format!("oauth_as store: {name} did not decode: {e}"))
            })?;
            let until = row
                .get("until")
                .and_then(json::Value::as_u64)
                .unwrap_or(u64::MAX);
            let id = row
                .get("id")
                .and_then(json::Value::as_str)
                .unwrap_or_default();
            if until > now_s || id.is_empty() {
                return Ok(0);
            }
            let rows = [
                Row::Guard(schema.to_owned(), id.to_owned(), Some(raw)),
                Row::Delete(schema.to_owned(), id.to_owned()),
            ];
            return Ok(u64::from(self.commit(&rows).await? && name == "replay"));
        }
        if name == SPENT_REFRESH {
            let plain = self.open_cell(schema, key, &raw)?;
            let record: RefreshTokenRecord = decode(name, plain.as_slice())?;
            if record.expires_at.is_none_or(|exp| now < exp) {
                return Ok(0);
            }
            let rows = [
                Row::Guard(schema.to_owned(), key.to_owned(), Some(raw)),
                Row::Delete(schema.to_owned(), key.to_owned()),
            ];
            return self.commit(&rows).await.map(u64::from);
        }
        let Some(live) = body(&raw)? else {
            return Ok(0);
        };
        let plain = self.open_cell(schema, key, live)?;
        let live = plain.as_slice();
        match name {
            "bucket" => {
                let mut cell = decode::<Cell<Bucket>>(name, live)?;
                let acts = match settle(&mut cell.b, cell.at, now) {
                    Swap::Keep(_) => false,
                    Swap::Write(_) => true,
                    Swap::Retire(_, changed) => {
                        changed || now_s.saturating_sub(cell.at) > RETIRE_AFTER_SECS
                    }
                };
                if cell.b.id.is_empty() || !acts {
                    return Ok(0);
                }
                Ok(self
                    .update(&cell.b.id, None, now_s, |b, at| Ok(settle(b, at, now)))
                    .await?
                    .unwrap_or(0))
            }
            "family" => {
                let cell = decode::<Cell<FamilyBar>>(name, live)?;
                if cell.b.id.is_empty() || cell.b.times.is_some_and(|t| now < t.until) {
                    return Ok(0);
                }
                Ok(self
                    .cas::<FamilyBar, u64>(name, &cell.b.id, None, now_s, |bar, _| {
                        Ok(match bar.times {
                            Some(t) if now >= t.until => {
                                bar.times = None;
                                Swap::Retire(1, true)
                            }
                            Some(_) => Swap::Keep(0),
                            None => Swap::Retire(0, false),
                        })
                    })
                    .await?
                    .unwrap_or(0))
            }
            "uc" => {
                let cell = decode::<Cell<Option<String>>>(name, live)?;
                if cell.id.is_empty() {
                    return Ok(0);
                }
                // A user code whose device grant was never stored is freed once no writer can still be storing it.
                if let Some(dc) = cell.b.as_deref() {
                    let young = now_s.saturating_sub(cell.at) <= INDEX_GRACE_SECS;
                    let grant = self.lookup("dev", dc, |mut b| b.devices.remove(dc));
                    if young || grant.await?.is_some() {
                        return Ok(0);
                    }
                }
                self.cas::<Option<String>, ()>(name, &cell.id, None, now_s, |held, at| {
                    Ok(if held.is_none() {
                        Swap::Retire((), false)
                    } else if *held == cell.b && at == cell.at {
                        *held = None;
                        Swap::Write(())
                    } else {
                        Swap::Keep(())
                    })
                })
                .await
                .map(|_| 0)
            }
            SUBJECTS => {
                let cell = decode::<Cell<SubjectIndex>>(name, live)?;
                if cell.id.is_empty() {
                    return Ok(0);
                }
                self.sweep_subject(&cell, raw, now_s).await.map(|()| 0)
            }
            _ => Ok(0),
        }
    }

    async fn sweep_subject(
        &self,
        cell: &Cell<SubjectIndex>,
        raw: Vec<u8>,
        now: u64,
    ) -> Result<(), StorageError> {
        let mut next = SubjectIndex::default();
        let mut rows = vec![Row::Guard(atomic(SUBJECTS), cell.id.clone(), Some(raw))];
        let mut changed = false;
        for (client, indexed) in &cell.b.clients {
            let bucket_id = digest(client);
            let (bucket_raw, bucket) = self.cell::<Bucket>("bucket", &bucket_id).await?;
            let held = bucket
                .is_some_and(|b| b.b.consents.values().any(|c| digest(&c.subject) == cell.id));
            if held || now.saturating_sub(indexed.at) <= INDEX_GRACE_SECS {
                next.clients.insert(client.clone(), *indexed);
                continue;
            }
            changed = true;
            rows.push(Row::Guard(atomic("bucket"), bucket_id, bucket_raw));
        }
        let retire = next.clients.is_empty() && now.saturating_sub(cell.at) > RETIRE_AFTER_SECS;
        if !changed && !retire {
            return Ok(());
        }
        let subj_schema = atomic(SUBJECTS);
        let value = if retire {
            tombstone()?
        } else {
            let next = Cell {
                v: cell.v.saturating_add(1),
                b: next,
                at: now,
                id: cell.id.clone(),
                e: cell.e.clone(),
            };
            self.encode_sealed(&subj_schema, &cell.id, SUBJECTS, &next)?
        };
        rows.push(Row::Put(subj_schema, cell.id.clone(), value));
        self.commit(&rows).await.map(drop)
    }

    async fn consents_of(&self, subject: &str) -> Result<Vec<Arc<ConsentRecord>>, StorageError> {
        let ix = self
            .read_cell::<SubjectIndex>(SUBJECTS, &digest(subject))
            .await?;
        let mut out = Vec::new();
        for client in ix.clients.into_keys() {
            out.extend(
                self.bucket(&client)
                    .await?
                    .consents
                    .into_values()
                    .filter(|c| c.subject.as_ref() == subject)
                    .map(Arc::new),
            );
        }
        Ok(out)
    }

    async fn put_indexed<R: Send>(
        &self,
        ix: &str,
        key: &str,
        client: &str,
        f: impl FnMut(&mut Bucket, u64) -> Result<Swap<R>, StorageError> + Send,
    ) -> Result<R, StorageError> {
        let now = self.now().await?;
        self.index(ix, key, client, now).await?;
        self.update_now(client, f).await
    }

    /// Writes a credential with its index rows, failing if its client, consent, or family is barred.
    async fn guarded<I>(
        &self,
        (client, ix, key, family, subject, established): (
            &str,
            &str,
            &str,
            Option<&str>,
            Option<&str>,
            SystemTime,
        ),
        insert: impl Fn(&mut Bucket) -> I + Send + Sync,
        remove: impl Fn(&mut Bucket) -> bool + Send + Sync,
    ) -> Result<WriteOutcome, StorageError> {
        let now = self.now().await?;
        if let Some(f) = family {
            self.index("fam", f, client, now).await?;
        }
        self.index(ix, key, client, now).await?;
        let applied = self
            .update(client, family, now, |b, _| {
                if b.barred(subject, established) {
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
        if self.family_barred(family).await? {
            self.update_now(client, |b, _| Ok(Swap::when(remove(b), ())))
                .await?;
            return Ok(WriteOutcome::RefusedRevoked);
        }
        Ok(WriteOutcome::Applied)
    }
}

/// Purges expired records from `b` and retires idle dynamic and metadata-document clients after
/// [`REGISTERED_CLIENT_IDLE`].
pub(super) fn lapse(b: &mut Bucket, at: u64, now: SystemTime) -> Swap<u64> {
    fn gone<V>(map: &mut Map<V>, mut live: impl FnMut(&V) -> bool) -> u64 {
        let before = map.len();
        map.retain(|_, v| live(v));
        count(before - map.len())
    }
    let mut n = gone(&mut b.devices, |g| now < g.expires_at);
    n += gone(&mut b.codes, |c| now < c.expires_at);
    n += gone(&mut b.pushed, |p| now < p.expires_at);
    n += gone(&mut b.tokens, |t| now < t.expires_at);
    n += gone(&mut b.refresh, |r| r.expires_at.is_none_or(|exp| now < exp));
    if b.client_barrier.is_some_and(|t| now >= t.until) {
        b.client_barrier = None;
        n += 1;
    }
    let barriers = b.consent_barriers.len();
    b.consent_barriers.retain(|_, t| now < t.until);
    n += count(barriers - b.consent_barriers.len());
    // A public client under an `https` id came from a metadata document, which is fetched again on its next use.
    let of_document = |c: &Client| {
        matches!(c.auth, ClientAuth::Public) && c.client_id.as_str().starts_with("https://")
    };
    if b.client
        .as_ref()
        .is_some_and(|c| c.registration.is_some() || of_document(c))
        && b.idle()
        && secs_of(now).saturating_sub(at) > REGISTERED_CLIENT_IDLE.as_secs()
    {
        b.client = None;
        n += 1;
    }
    if b.holds_nothing() {
        Swap::Retire(n, n > 0)
    } else {
        Swap::when(n != 0, n)
    }
}

/// [`lapse`], which also writes a bucket still holding spent refresh records so that they move to their own rows.
fn settle(b: &mut Bucket, at: u64, now: SystemTime) -> Swap<u64> {
    let spent = |r: &RefreshTokenRecord| r.state == RefreshTokenState::Spent;
    match lapse(b, at, now) {
        Swap::Keep(n) if b.refresh.values().any(spent) => Swap::Write(n),
        lapsed => lapsed,
    }
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn empty_identity(what: &str) -> StorageError {
    StorageError::new(format!(
        "a revocation needs a non-empty {what}; the empty string does not name an identity a barrier can be \
         recorded for"
    ))
}

impl Storage for Kept {
    async fn get_client(&self, client_id: &ClientId) -> Result<Option<Arc<Client>>, StorageError> {
        if let Some(client) = self.documents.client(client_id.as_str()) {
            return Ok(Some(client));
        }
        Ok(self.bucket(client_id.as_str()).await?.client.map(Arc::new))
    }

    async fn put_client(&self, client: Client) -> Result<(), StorageError> {
        let id = client.client_id.as_str().to_owned();
        self.update_now(&id, |b, _| {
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
        let id = updated.client_id.as_str().to_owned();
        self.update_now(&id, |b, _| {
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
            return Err(empty_identity("client_id"));
        }
        self.update_now(client_id.as_str(), |b, _| {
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
        .await
    }

    async fn put_device_grant(&self, grant: DeviceGrant) -> Result<(), StorageError> {
        let (now, device) = (self.now().await?, grant.device_code.clone());
        self.cas::<Option<String>, ()>(
            "uc",
            &digest(&normalize_user_code(&grant.user_code)),
            None,
            now,
            |held, _| match held.as_deref() {
                Some(owner) if owner != device => Err(taken()),
                Some(_) => Ok(Swap::Keep(())),
                None => {
                    *held = Some(device.clone());
                    Ok(Swap::Write(()))
                }
            },
        )
        .await?;
        let client = grant.client_id.as_str().to_owned();
        self.put_indexed("dev", &grant.device_code, &client, |b, _| {
            b.devices.insert(grant.device_code.clone(), grant.clone());
            Ok(Swap::Write(()))
        })
        .await
    }

    async fn get_device_grant(&self, code: &str) -> Result<Option<DeviceGrant>, StorageError> {
        self.lookup("dev", code, |mut b| b.devices.remove(code))
            .await
    }

    async fn find_device_grant_by_user_code(
        &self,
        code: &str,
    ) -> Result<Option<DeviceGrant>, StorageError> {
        let uc = digest(code);
        let Some(dc) = self.read_cell::<Option<String>>("uc", &uc).await? else {
            return Ok(None);
        };
        self.get_device_grant(&dc).await
    }

    async fn take_device_grant(&self, code: &str) -> Result<Option<DeviceGrant>, StorageError> {
        self.take("dev", code, |b| b.devices.remove(code)).await
    }

    async fn compare_and_swap_device_grant(
        &self,
        expected: &DeviceGrantState,
        updated: DeviceGrant,
    ) -> Result<bool, StorageError> {
        let Some(client) = self.client_of("dev", &updated.device_code).await? else {
            return Ok(false);
        };
        let is_expected = |b: &Bucket| {
            b.devices
                .get(&updated.device_code)
                .is_some_and(|c| c.state == *expected)
        };
        if !is_expected(&self.bucket(&client).await?) {
            return Ok(false);
        }
        let uc = digest(&normalize_user_code(&updated.user_code));
        let held = self.read_cell::<Option<String>>("uc", &uc).await?;
        if held.is_some_and(|o| o != updated.device_code) {
            return Err(taken());
        }
        self.update_now(&client, |b, _| {
            if !is_expected(b) {
                return Ok(Swap::Keep(false));
            }
            b.devices
                .insert(updated.device_code.clone(), updated.clone());
            Ok(Swap::Write(true))
        })
        .await
    }

    async fn put_authorization_code(
        &self,
        record: AuthorizationCodeRecord,
    ) -> Result<(), StorageError> {
        let client = record.client_id.as_str().to_owned();
        let k = digest(&record.code);
        self.put_indexed("code", &record.code, &client, |b, _| {
            b.codes.insert(k.clone(), record.clone());
            Ok(Swap::Write(()))
        })
        .await
    }

    async fn compare_and_swap_authorization_code(
        &self,
        expected: &AuthorizationCodeState,
        updated: AuthorizationCodeRecord,
    ) -> Result<bool, StorageError> {
        let Some(client) = self.client_of("code", &updated.code).await? else {
            return Ok(false);
        };
        let k = digest(&updated.code);
        self.update_now(&client, |b, _| {
            if !b.codes.get(&k).is_some_and(|c| c.state == *expected) {
                return Ok(Swap::Keep(false));
            }
            b.codes.insert(k.clone(), updated.clone());
            Ok(Swap::Write(true))
        })
        .await
    }

    async fn take_authorization_code(
        &self,
        code: &str,
    ) -> Result<Option<AuthorizationCodeRecord>, StorageError> {
        let k = digest(code);
        self.take("code", code, |b| b.codes.remove(&k)).await
    }

    async fn put_pushed_authorization_request(
        &self,
        r: PushedAuthorizationRequest,
    ) -> Result<WriteOutcome, StorageError> {
        let client = r.client_id.as_str().to_owned();
        self.put_indexed("par", &r.request_uri, &client, |b, _| {
            if b.barred(None, r.pushed_at) {
                return Ok(Swap::Keep(WriteOutcome::RefusedRevoked));
            }
            b.pushed.insert(r.request_uri.clone(), r.clone());
            Ok(Swap::Write(WriteOutcome::Applied))
        })
        .await
    }

    async fn take_pushed_authorization_request(
        &self,
        uri: &str,
    ) -> Result<Option<PushedAuthorizationRequest>, StorageError> {
        self.take("par", uri, |b| b.pushed.remove(uri)).await
    }

    async fn put_token(&self, token: IssuedToken) -> Result<WriteOutcome, StorageError> {
        let k = digest(&token.access_token);
        let meta = (
            token.client_id.as_str(),
            "tok",
            token.access_token.as_str(),
            token.family_id.as_deref(),
            token.subject.as_deref(),
            token.grant_established_at,
        );
        self.guarded(
            meta,
            |b| b.tokens.insert(k.clone(), token.clone()),
            |b| b.tokens.remove(&k).is_some(),
        )
        .await
    }

    async fn get_token(&self, tok: &str) -> Result<Option<Arc<IssuedToken>>, StorageError> {
        let k = digest(tok);
        self.lookup("tok", tok, |mut b| b.tokens.remove(&k).map(Arc::new))
            .await
    }

    async fn delete_token(&self, tok: &str) -> Result<(), StorageError> {
        let k = digest(tok);
        self.take("tok", tok, |b| b.tokens.remove(&k))
            .await
            .map(drop)
    }

    async fn put_refresh_token(&self, r: RefreshTokenRecord) -> Result<WriteOutcome, StorageError> {
        let k = digest(&r.refresh_token);
        let meta = (
            r.client_id.as_str(),
            "rt",
            r.refresh_token.as_str(),
            Some(r.family_id.as_str()),
            r.subject.as_deref(),
            r.grant_established_at,
        );
        self.guarded(
            meta,
            |b| b.refresh.insert(k.clone(), r.clone()),
            |b| b.refresh.remove(&k).is_some(),
        )
        .await
    }

    busbar_engine::impl_one! {
        async fn get_refresh_token(&self, rt: &str) -> Result<Option<Arc<RefreshTokenRecord>>, StorageError> { let k = digest(rt); let held = self.lookup("rt", rt, |mut b| b.refresh.remove(&k)).await?; if let Some(record) = held { return Ok(Some(Arc::new(record))); } let spent = self.spent_refresh(rt).await?; Ok(spent.map(|(_, record)| Arc::new(record))) }
    }

    async fn rotate_refresh_token(
        &self,
        expected: &RefreshTokenRecord,
        spent: &RefreshTokenRecord,
        access: &IssuedToken,
        next: Option<&RefreshTokenRecord>,
    ) -> Result<bool, StorageError> {
        let now = self.now().await?;
        let client = expected.client_id.as_str();
        if self.family_barred(Some(&expected.family_id)).await? {
            return Ok(false);
        }
        for (tag, k) in [("tok", access.access_token.as_str())]
            .into_iter()
            .chain(access.family_id.as_deref().map(|f| ("fam", f)))
            .chain(next.into_iter().flat_map(|n| {
                [
                    ("rt", n.refresh_token.as_str()),
                    ("fam", n.family_id.as_str()),
                ]
            }))
        {
            self.index(tag, k, client, now).await?;
        }
        let (ek, sk, ak, nk) = (
            digest(&expected.refresh_token),
            digest(&spent.refresh_token),
            digest(&access.access_token),
            next.map(|n| digest(&n.refresh_token)),
        );
        let rotated = self
            .update(client, Some(&expected.family_id), now, |b, _| {
                if b.refresh.get(&ek) != Some(expected)
                    || b.barred(expected.subject.as_deref(), expected.grant_established_at)
                {
                    return Ok(Swap::Keep(false));
                }
                b.refresh.insert(sk.clone(), spent.clone());
                b.tokens.insert(ak.clone(), access.clone());
                if let (Some(n), Some(nk)) = (next, nk.as_ref()) {
                    b.refresh.insert(nk.clone(), n.clone());
                }
                Ok(Swap::Write(true))
            })
            .await?
            .unwrap_or(false);
        if rotated && self.family_barred(Some(&expected.family_id)).await? {
            self.update_now(client, |b, _| {
                b.tokens.remove(&ak);
                if let Some(nk) = nk.as_ref() {
                    b.refresh.remove(nk);
                }
                Ok(Swap::Write(()))
            })
            .await?;
            return Ok(false);
        }
        Ok(rotated)
    }

    busbar_engine::impl_one! {
        async fn take_refresh_token(&self, rt: &str) -> Result<Option<RefreshTokenRecord>, StorageError> { let k = digest(rt); let held = self.take("rt", rt, |b| b.refresh.remove(&k)).await?; if held.is_some() { return Ok(held); }
        // A conflict is read again: another node may only have sealed the row under a newer key.
        for _ in 0..SWAP_ATTEMPTS { let Some((raw, record)) = self.spent_refresh(rt).await? else { return Ok(None); }; let schema = kind(SPENT_REFRESH); let rows = [Row::Guard(schema.clone(), k.clone(), Some(raw)), Row::Delete(schema, k.clone())]; if self.commit(&rows).await? { return Ok(Some(record)); } } Err(err("spent refresh token repeatedly conflicted")) }
    }

    async fn revoke_token_family(
        &self,
        family_id: &str,
        window: RevocationWindow,
    ) -> Result<u64, StorageError> {
        if family_id.is_empty() {
            return Err(empty_identity("family_id"));
        }
        self.revoke_family(family_id, window).await
    }

    async fn put_consent(&self, r: ConsentRecord) -> Result<(), StorageError> {
        let (now, client) = (self.now().await?, r.client_id.as_str().to_owned());
        self.index_subject(&r.subject, &client, now).await?;
        self.put_indexed("cons", &r.consent_id, &client, |b, _| {
            b.consents.insert(r.consent_id.to_string(), r.clone());
            Ok(Swap::Write(()))
        })
        .await
    }

    async fn compare_and_swap_consent(
        &self,
        expected: Option<&ConsentRecord>,
        updated: ConsentRecord,
    ) -> Result<bool, StorageError> {
        let (now, client) = (self.now().await?, updated.client_id.as_str().to_owned());
        self.index_subject(&updated.subject, &client, now).await?;
        self.put_indexed("cons", &updated.consent_id, &client, |b, _| {
            let cur = b
                .consents
                .values()
                .find(|c| c.client_id == updated.client_id && c.subject == updated.subject);
            if cur != expected {
                return Ok(Swap::Keep(false));
            }
            b.consents
                .insert(updated.consent_id.to_string(), updated.clone());
            Ok(Swap::Write(true))
        })
        .await
    }

    async fn get_consent(&self, id: &str) -> Result<Option<Arc<ConsentRecord>>, StorageError> {
        self.lookup("cons", id, |mut b| b.consents.remove(id).map(Arc::new))
            .await
    }

    async fn find_consent(
        &self,
        cid: &ClientId,
        sub: &str,
    ) -> Result<Option<Arc<ConsentRecord>>, StorageError> {
        Ok(self
            .bucket(cid.as_str())
            .await?
            .consents
            .into_values()
            .find(|c| &c.client_id == cid && c.subject.as_ref() == sub)
            .map(Arc::new))
    }

    async fn consents_for_subject(
        &self,
        subject: &str,
    ) -> Result<Vec<Arc<ConsentRecord>>, StorageError> {
        self.consents_of(subject).await
    }

    async fn revoke_consent(
        &self,
        consent_id: &str,
        window: RevocationWindow,
    ) -> Result<u64, StorageError> {
        let Some(client) = self.client_of("cons", consent_id).await? else {
            return Ok(0);
        };
        self.update_now(&client, |b, _| {
            let Some(peek) = b.consents.get(consent_id) else {
                return Ok(Swap::Keep(0));
            };
            if peek.client_id.as_str().is_empty() || peek.subject.is_empty() {
                return Err(empty_identity("client_id and subject"));
            }
            let Some(consent) = b.consents.remove(consent_id) else {
                return Ok(Swap::Keep(0));
            };
            let cid = consent.client_id;
            let subject = consent.subject.into_string();
            let mut slot = b.consent_barriers.get(&subject).copied();
            Times::merge(&mut slot, window);
            let before = b.records();
            let of_grant = |client: &ClientId, s: Option<&str>| *client == cid && s == Some(subject.as_str());
            b.tokens
                .retain(|_, t| !of_grant(&t.client_id, t.subject.as_deref()));
            b.refresh
                .retain(|_, r| !of_grant(&r.client_id, r.subject.as_deref()));
            b.codes
                .retain(|_, c| !of_grant(&c.client_id, Some(c.subject.as_str())));
            b.devices.retain(|_, d| {
                !(d.client_id == cid
                    && matches!(&d.state, DeviceGrantState::Approved { subject: s } if *s == subject))
            });
            if let Some(t) = slot {
                b.consent_barriers.insert(subject, t);
            }
            Ok(Swap::Write(count(before - b.records())))
        })
        .await
    }

    async fn claim_replay_id(
        &self,
        id: &str,
        expires_at: SystemTime,
    ) -> Result<bool, StorageError> {
        let key = digest(id);
        let until = secs_of(expires_at);
        let schema = kind("replay");
        // Commit the replay row atomically with the one-time claim so only the winning caller writes it.
        let replay = ReplayRow {
            id: key.clone(),
            until,
        };
        let row = self.encode_sealed(&schema, &key, "replay", &replay)?;
        let effect = [Op::Put {
            scope: &self.scope,
            schema: &schema,
            key: key.as_bytes(),
            value: &row,
        }];
        self.claim("replay", &key, until, &effect).await
    }

    async fn sweep_expired(&self, now: SystemTime) -> Result<u64, StorageError> {
        self.sweep(now).await
    }
}
