// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer library's store in the core store, in rc1's layout (busbar-core-oauth2 `shared.rs` and `sweep.rs`): the
//! host-private scope `oauth-as`, each kind under `\u{1}oauth_as\u{1}<kind>`, an authoritative cell under
//! `<kind>.atomic.v1`. Everything one client holds is ONE versioned cell (`bucket`, keyed by SHA-256 of its client
//! id) swapped whole under a guard over the bytes read; a credential is found through its index row (`ix.tok`,
//! `ix.rt`, `ix.code`, `ix.par`, `ix.dev`, `ix.cons`, `ix.fam`: the client it was minted for), a subject's consents
//! through `ix.subj`, a device's user code through `uc`, a token family's barrier through `family`. A cell retired
//! is `-` and a fresh 32-digit nonce. Beside them: the consent sessions (`session`), the staked answers (`stake`) and
//! the replay ids (`replay`), and the one-time claims (`spent`, `shown`, `replay`) in rc1's claim rows
//! ([`CoreStore::redeem`]), each won once and with its effect. Every time is the store's clock. The sweep retires
//! what lapsed, and a dynamically registered client idle for a day (rc1's `REGISTERED_CLIENT_IDLE`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use busbar_engine::atrest::Sealer;
use busbar_engine::store::{Claim, CoreStore, Op, Outcome, Scope};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::secure::SecureVec;
use oauth_as::authorization::{AuthorizationCodeRecord, AuthorizationCodeState};
use oauth_as::client::{Client, ClientId};
use oauth_as::consent::ConsentRecord;
use oauth_as::device::{normalize_user_code, DeviceGrant, DeviceGrantState};
use oauth_as::par::PushedAuthorizationRequest;
use oauth_as::store::{RevocationWindow, Storage, StorageError, WriteOutcome};
use oauth_as::token::{IssuedToken, RefreshTokenRecord};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// The issuer's scope (rc1 `Carried::over`).
const INSTANCE: &str = "oauth-as";
/// rc1's stored-name label.
const LABEL: &str = "\u{1}oauth_as\u{1}";
/// A cell idle this long after its last version may be retired (rc1's version claim plus clock skew).
const RETIRE_AFTER_SECS: u64 = 120 + 30;
/// An index row younger than this is never swept.
const INDEX_GRACE_SECS: u64 = 600;
/// The most attempts of one swap.
const SWAP_ATTEMPTS: u32 = 64;
/// rc1's logical cell budget.
const MAX_CELL_BYTES: usize = 16 * 1024 * 1024;
/// A dynamically registered client holding nothing this long is deleted (rc1's `REGISTERED_CLIENT_IDLE`).
pub(super) const REGISTERED_CLIENT_IDLE: Duration = Duration::from_secs(24 * 60 * 60);

const SUBJECTS: &str = "ix.subj";

pub(super) fn kind(name: &str) -> String {
    format!("{LABEL}{name}")
}

pub(super) fn atomic(name: &str) -> String {
    format!("{LABEL}{name}.atomic.v1")
}

fn ix_atomic(ix: &str) -> String {
    format!("{LABEL}ix.{ix}.atomic.v1")
}

fn fail(what: &str, f: impl std::fmt::Debug) -> StorageError {
    StorageError::new(format!("oauth_as store: {what}: {f:?}"))
}

/// rc1's `digest`: SHA-256, 64 lowercase hex digits.
pub(super) fn digest(value: &str) -> String {
    codec::hex_lower(&busbar_crypto::sha256(value.as_bytes()))
}

fn nonce() -> Result<String, StorageError> {
    busbar_crypto::random::<16>()
        .map(|bytes| codec::hex_lower(&bytes))
        .map_err(|_| StorageError::new("oauth_as store: the system's random source gave nothing"))
}

/// A retired cell: `-` and a fresh nonce.
pub(super) fn tombstone() -> Result<Vec<u8>, StorageError> {
    Ok(format!("-{}", nonce()?).into_bytes())
}

/// A live cell's body, `None` for a retired one; anything else is not a cell this store wrote.
pub(super) fn body(value: &[u8]) -> Result<Option<&[u8]>, StorageError> {
    match value.split_first() {
        Some((b'-', nonce)) if nonce.len() == 32 => Ok(None),
        Some((b'-', _)) | None => Err(StorageError::new(
            "oauth_as store: invalid authoritative record",
        )),
        _ => Ok(Some(value)),
    }
}

fn encode<T: Serialize>(what: &str, value: &T) -> Result<Vec<u8>, StorageError> {
    busbar_plugin_sdk::json::to_vec(value)
        .map_err(|e| StorageError::new(format!("oauth_as store: {what} did not encode: {e}")))
}

fn decode<T: DeserializeOwned>(what: &str, body: &[u8]) -> Result<T, StorageError> {
    busbar_plugin_sdk::json::parse_foreign(body)
        .map_err(|e| StorageError::new(format!("oauth_as store: {what} did not decode: {e}")))
}

fn secs_of(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A revocation barrier's two instants.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Times {
    recorded_at: SystemTime,
    until: SystemTime,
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

    fn covers(self, established: SystemTime) -> bool {
        established <= self.recorded_at
    }
}

/// A map of records, each under its own id (rc1's `Records`: a JSON object keyed by id).
type Map<R> = BTreeMap<String, R>;

/// EVERYTHING ONE CLIENT HOLDS, swapped whole (rc1's `Bucket`, the same fields in the same order).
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

    fn records(&self) -> usize {
        self.tokens.len() + self.refresh.len() + self.codes.len() + self.devices.len()
    }

    fn idle(&self) -> bool {
        self.records() == 0 && self.pushed.is_empty() && self.consents.is_empty()
    }

    fn holds_nothing(&self) -> bool {
        self.client.is_none()
            && self.client_barrier.is_none()
            && self.consent_barriers.is_empty()
            && self.idle()
    }

    /// Whether this bucket holds the credential whose digest is `key` under index `ix`.
    fn holds(&self, ix: &str, key: &str) -> bool {
        let is = |value: &str| digest(value) == key;
        match ix {
            "tok" => self.tokens.contains_key(key),
            "rt" => self.refresh.contains_key(key),
            "code" => self.codes.contains_key(key),
            "par" => self.pushed.keys().any(|k| is(k.as_str())),
            "dev" => self.devices.keys().any(|k| is(k.as_str())),
            "cons" => self.consents.keys().any(|k| is(k.as_str())),
            _ => {
                self.tokens
                    .values()
                    .any(|t| t.family_id.as_deref().is_some_and(is))
                    || self.refresh.values().any(|r| is(&r.family_id))
            }
        }
    }
}

/// The versioned envelope a cell is kept in (rc1's `Cell`: version, body, when, its own id, its epoch).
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
    /// A cell's first version-to-be, under a fresh epoch.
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

    /// This cell made its next version, written now under `id`; `what` names it when its versions are spent.
    fn next(&mut self, what: &str, id: &str, now: u64) -> Result<(), StorageError> {
        let spent = || StorageError::new(format!("oauth_as store: {what} version exhausted"));
        self.v = self.v.checked_add(1).ok_or_else(spent)?;
        self.at = now;
        id.clone_into(&mut self.id);
        Ok(())
    }
}

/// What a swap's closure decides: write the cell, keep it, or (when it holds nothing) retire it.
pub(super) enum Swap<R> {
    Write(R),
    Keep(R),
    Retire(R, bool),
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

/// One credential's index row: the client it was minted for, the credential's digest, when.
#[derive(Serialize, Deserialize)]
struct IndexRow {
    client: String,
    key: String,
    at: u64,
}

/// A subject's index: every client the subject consented to.
#[derive(Default, Serialize, Deserialize)]
struct SubjectIndex {
    #[serde(default)]
    clients: BTreeMap<String, Indexed>,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
struct Indexed {
    at: u64,
}

/// A token family's barrier.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct FamilyBar {
    id: String,
    times: Option<Times>,
}

/// A consent session, a staked answer, a claimed replay id: rows the sweep deletes by their `until`.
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

/// One row of a commit: a guard (`Some(None)` absent, `Some(Some(bytes))` exact) or a write.
enum Row {
    Guard(String, String, Option<Vec<u8>>),
    Put(String, String, Vec<u8>),
    Delete(String, String),
}

/// The issuer library's storage over the core store, sealing every cell body at rest.
pub(super) struct Kept {
    store: Arc<CoreStore>,
    scope: Scope,
    sealer: Sealer,
}

impl Kept {
    pub(super) fn sealed(store: Arc<CoreStore>, sealer: Sealer) -> Result<Self, String> {
        let scope = Scope::host_private(INSTANCE).map_err(|e| format!("oauth_as store: {e:?}"))?;
        Ok(Self {
            store,
            scope,
            sealer,
        })
    }

    fn open_cell(&self, schema: &str, id: &str, raw: &[u8]) -> Result<SecureVec, StorageError> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| StorageError::new("oauth_as store: sealed cell is not utf-8"))?;
        self.sealer
            .open_credential([INSTANCE, schema, id, "cell"], text)
            .ok_or_else(|| StorageError::new("oauth_as store: sealed cell failed authentication"))
    }

    fn encode_sealed<T: Serialize>(
        &self,
        schema: &str,
        id: &str,
        what: &str,
        value: &T,
    ) -> Result<Vec<u8>, StorageError> {
        let mut plain = encode(what, value)?;
        let out = self
            .sealer
            .seal_credential([INSTANCE, schema, id, "cell"], &plain)
            .map(String::into_bytes)
            .map_err(|e| StorageError::new(format!("oauth_as store: seal failed: {e}")));
        plain.fill(0);
        out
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

    fn live_of_sealed<T: DeserializeOwned>(
        &self,
        schema: &str,
        id: &str,
        what: &str,
        raw: Option<&[u8]>,
    ) -> Result<Option<T>, StorageError> {
        let Some(live) = raw.map(body).transpose()?.flatten() else {
            return Ok(None);
        };
        let plain = self.open_cell(schema, id, live)?;
        decode(what, plain.as_slice()).map(Some)
    }

    async fn read(&self, schema: &str, id: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let value = Box::pin(self.store.get(&self.scope, schema, id.as_bytes()))
            .await
            .map_err(|e| fail("read record", e))?;
        Ok(value.map(|v| v.as_slice().to_vec()))
    }

    /// One atomic commit of `rows`: whether it applied (a guard that did not hold is a conflict).
    async fn commit(&self, rows: &[Row]) -> Result<bool, StorageError> {
        let over = |schema: &str, value: &[u8]| {
            schema.ends_with(".atomic.v1") && value.len() > MAX_CELL_BYTES
        };
        let oversized = rows.iter().any(|row| match row {
            Row::Guard(schema, _, Some(value)) | Row::Put(schema, _, value) => over(schema, value),
            _ => false,
        });
        if oversized {
            return Err(StorageError::new(
                "oauth_as store: logical cell exceeds byte budget",
            ));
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

    /// The authoritative cell `name`/`id` as read, and its live body decoded.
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

    /// One cell's compare-and-swap (rc1's `cas_cell_guarded`): `f` decides over the live body; a written bucket
    /// carries its indexes; a family guard (when named) refuses a barred family.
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
        let family_id = family.map(digest);
        for attempt in 0..SWAP_ATTEMPTS {
            let mut rows = Vec::new();
            if let Some(family_id) = &family_id {
                let (raw, bar) = self.cell::<FamilyBar>("family", family_id).await?;
                if bar.is_some_and(|c| c.b.times.is_some()) {
                    return Ok(None);
                }
                rows.push(Row::Guard(atomic("family"), family_id.clone(), raw));
            }
            let (raw, cell) = self.cell::<T>(name, id).await?;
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
            Self::push_guarded(&mut rows, schema.clone(), id, raw.clone(), written);
            if let Some(bucket) = (&value as &dyn std::any::Any).downcast_ref::<Bucket>() {
                let prev: Option<Cell<Bucket>> =
                    self.live_of_sealed(&schema, id, name, raw.as_deref())?;
                self.indexes(&mut rows, bucket, prev.map(|c| c.b), now)
                    .await?;
            }
            if self.commit(&rows).await? {
                return Ok(Some(answer));
            }
            tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(20)))).await;
        }
        Err(StorageError::new(format!(
            "oauth_as store: {name}: no version won in {SWAP_ATTEMPTS} attempts"
        )))
    }

    /// A bucket's write carries its index rows, its subjects' index cells and its user codes (rc1's
    /// `bucket_indexes`): each index row rewritten, each subject cell refreshed, a released user code cleared.
    async fn indexes(
        &self,
        rows: &mut Vec<Row>,
        bucket: &Bucket,
        previous: Option<Bucket>,
        now: u64,
    ) -> Result<(), StorageError> {
        let mut indexes = BTreeMap::new();
        for (ix, k) in bucket
            .tokens
            .keys()
            .map(|k| ("tok", k.clone()))
            .chain(bucket.refresh.keys().map(|k| ("rt", k.clone())))
            .chain(bucket.codes.keys().map(|k| ("code", k.clone())))
            .chain(bucket.pushed.keys().map(|k| ("par", digest(k))))
            .chain(bucket.devices.keys().map(|k| ("dev", digest(k))))
            .chain(bucket.consents.keys().map(|k| ("cons", digest(k))))
            .chain(
                bucket
                    .tokens
                    .values()
                    .filter_map(|t| t.family_id.as_deref())
                    .chain(bucket.refresh.values().map(|r| r.family_id.as_str()))
                    .map(|f| ("fam", digest(f))),
            )
        {
            indexes.insert((ix, k), ());
        }
        for ((ix, id), ()) in indexes {
            let schema = ix_atomic(ix);
            let row = IndexRow {
                client: bucket.id.clone(),
                key: id.clone(),
                at: now,
            };
            let sealed = self.encode_sealed(&schema, &id, "index", &row)?;
            rows.push(Row::Put(schema, id, sealed));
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
            cell.next("subject index", &id, now)?;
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
            let sealed = self.encode_sealed(&subj_schema, &id, SUBJECTS, &cell)?;
            Self::push_guarded(rows, subj_schema.clone(), &id, raw, sealed);
        }
        let code_of = |d: &DeviceGrant| {
            (
                digest(&normalize_user_code(&d.user_code)),
                d.device_code.clone(),
            )
        };
        let codes: BTreeMap<String, String> = bucket.devices.values().map(code_of).collect();
        let released: BTreeMap<String, String> = previous
            .iter()
            .flat_map(|p| p.devices.values().map(code_of))
            .filter(|(id, _)| !codes.contains_key(id))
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
                    return Err(StorageError::new(
                        "user code is already indexed for a different device_code",
                    ));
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
        self.cas(
            "bucket",
            &digest(client_id),
            family,
            now,
            |b: &mut Bucket, at| {
                if b.id != client_id {
                    client_id.clone_into(&mut b.id);
                }
                f(b, at)
            },
        )
        .await
    }

    async fn update_now<R: Send>(
        &self,
        client_id: &str,
        f: impl FnMut(&mut Bucket, u64) -> Result<Swap<R>, StorageError> + Send,
    ) -> Result<R, StorageError> {
        let now = self.now().await?;
        self.update(client_id, None, now, f)
            .await?
            .ok_or_else(|| StorageError::new("oauth_as store: unexpected family guard"))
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
            let rows = [
                Row::Guard(schema.clone(), id.clone(), raw),
                Row::Put(
                    schema.clone(),
                    id.clone(),
                    self.encode_sealed(&schema, &id, "index", &row)?,
                ),
            ];
            if self.commit(&rows).await? {
                return Ok(());
            }
        }
        Err(StorageError::new(
            "oauth_as store: index repeatedly conflicted",
        ))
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
            if ix
                .clients
                .get(client)
                .is_some_and(|i| now.saturating_sub(i.at) <= INDEX_GRACE_SECS / 2)
            {
                return Ok(Swap::Keep(()));
            }
            ix.clients.insert(client.to_owned(), Indexed { at: now });
            Ok(Swap::Write(()))
        })
        .await
        .map(drop)
    }

    async fn family_barred(&self, family: Option<&str>) -> Result<bool, StorageError> {
        match family {
            Some(f) => Ok(self
                .read_cell::<FamilyBar>("family", &digest(f))
                .await?
                .times
                .is_some()),
            None => Ok(false),
        }
    }

    /// rc1's `revoke_family`: the barrier recorded and the family's credentials removed from its client, at once.
    async fn revoke_family(
        &self,
        family: &str,
        window: RevocationWindow,
    ) -> Result<u64, StorageError> {
        let id = digest(family);
        let now = self.now().await?;
        for attempt in 0..SWAP_ATTEMPTS {
            let (raw, cell) = self.cell::<FamilyBar>("family", &id).await?;
            let mut cell = match cell {
                Some(cell) => cell,
                None => Cell::fresh(FamilyBar::default())?,
            };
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
                rows.push(Row::Guard(
                    bkt_s.clone(),
                    bucket_id.clone(),
                    bucket_raw.clone(),
                ));
                if let Some(mut bucket) = bucket {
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
                        let prev = self.live_of_sealed::<Cell<Bucket>>(
                            &bkt_s,
                            &bucket_id,
                            "bucket",
                            bucket_raw.as_deref(),
                        )?;
                        self.indexes(&mut rows, &bucket.b, prev.map(|c| c.b), now)
                            .await?;
                    }
                }
            }
            if self.commit(&rows).await? {
                return Ok(removed);
            }
            tokio::time::sleep(Duration::from_millis(u64::from(attempt.min(20)))).await;
        }
        Err(StorageError::new(
            "oauth_as store: family revocation repeatedly conflicted",
        ))
    }

    /// A row written whole (rc1's non-atomic `put`).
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
        match self.read(&schema, id).await? {
            Some(raw) => {
                let plain = self.open_cell(&schema, id, &raw)?;
                decode(name, plain.as_slice()).map(Some)
            }
            None => Ok(None),
        }
    }

    /// rc1's one-time claim of `token` under kind `name` until `until` (store seconds), in rc1's claim rows and
    /// written atomically with `effect`: `true` for the one caller that won it.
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

    /// The store's clock, Unix seconds (rc1 reads the issuer's times on it).
    async fn now(&self) -> Result<u64, StorageError> {
        Box::pin(self.store.now())
            .await
            .map_err(|e| fail("the store's clock", e))
    }

    /// The store's clock as an instant: what the sweep judges lapses by.
    pub(super) async fn clock(&self) -> Result<SystemTime, StorageError> {
        Ok(UNIX_EPOCH + Duration::from_secs(self.now().await?))
    }

    /// A consent session: its subject until `ttl` from now (rc1's `open_session`).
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

    /// The live session `id`'s subject.
    pub(super) async fn session_subject(&self, id: &str) -> Result<Option<String>, StorageError> {
        let now = self.now().await?;
        Ok(self
            .get::<SessionRow>("session", &digest(id))
            .await?
            .filter(|row| row.until > now)
            .map(|row| row.subject))
    }

    /// A staked answer: `digest(id):digest(key)`, for a live session only (rc1's `stake`).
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

    /// The staked answer for `id` and `key`, spent once (its `spent` claim names its own nonce): `None` for none.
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

    /// A PENDING pushed request, read without spending it (rc1's `pushed`): live, and not the spent marker oauth-as
    /// leaves under a used handle. Anything else has nothing to consent to; the library refuses it (RFC 9126 s4).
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

    /// rc1's PAR revisit marker: `true` when the consent page showed this pushed request before (its `shown` claim on
    /// the handle's digest, held until the request expires).
    pub(super) async fn mark_pushed_shown(
        &self,
        uri: &str,
        until: SystemTime,
    ) -> Result<bool, StorageError> {
        let token = digest(uri);
        let fresh = self.claim("shown", &token, secs_of(until), &[]);
        Ok(!fresh.await?)
    }

    /// The sweep (rc1's `sweep_expired`): every bucket's lapsed records and a registered client idle for a day,
    /// lapsed family barriers, lapsed claims, replay, session and stake rows, released user codes, orphan index rows
    /// and subject entries. Each table is walked page by page (rc1's `next_page`); a row that does not read or does
    /// not swap, and a table whose scan fails, are said and left for the next tick. The count is what was removed.
    async fn sweep(&self, now: SystemTime) -> Result<u64, StorageError> {
        let mut removed = 0u64;
        for name in ["replay", "spent", "shown"] {
            if let Err(e) = Box::pin(self.store.sweep_claims(INSTANCE, &kind(name))).await {
                super::say(
                    "WARN",
                    &format!("oauth_as: lapsed {name} claims were not reclaimed this tick: {e:?}"),
                );
            }
        }
        let tables = [
            "bucket", "family", "replay", "session", "stake", "uc", SUBJECTS, "ix.tok", "ix.rt",
            "ix.code", "ix.par", "ix.dev", "ix.cons", "ix.fam",
        ];
        for name in tables {
            let schema = if matches!(name, "replay" | "session" | "stake") {
                kind(name)
            } else {
                atomic(name)
            };
            let mut after: Option<Vec<u8>> = None;
            loop {
                let page =
                    match Box::pin(self.store.scan(&self.scope, &schema, b"", after.as_deref()))
                        .await
                    {
                        Ok(page) => page,
                        Err(e) => {
                            super::say(
                                "WARN",
                                &format!(
                                    "oauth_as: the {name} rows were not swept this tick: {e:?}"
                                ),
                            );
                            break;
                        }
                    };
                for (key, value) in page.rows {
                    let Ok(key_str) = std::str::from_utf8(&key) else {
                        super::say("WARN", &format!("oauth_as: non-utf8 {name} key skipped"));
                        continue;
                    };
                    match self
                        .sweep_row(name, &schema, key_str, value.as_slice().to_vec(), now)
                        .await
                    {
                        Ok(n) => removed += n,
                        Err(e) => super::say(
                            "WARN",
                            &format!(
                                "oauth_as: a lapsed {name} row was not reclaimed this tick: {e}"
                            ),
                        ),
                    }
                }
                match page.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
        }
        Ok(removed)
    }

    /// One row of table `name` (stored under `schema`) judged and, when it lapsed, swept: how many records it removed.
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
            use busbar_plugin_sdk::json::{self, JsonValueTrait as _};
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
        let Some(live) = body(&raw)? else {
            return Ok(0);
        };
        let plain = self.open_cell(schema, key, live)?;
        let live = plain.as_slice();
        match name {
            "bucket" => {
                let mut cell = decode::<Cell<Bucket>>(name, live)?;
                let acts = match lapse(&mut cell.b, cell.at, now) {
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
                    .update(&cell.b.id, None, now_s, |b, at| Ok(lapse(b, at, now)))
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
                if cell.id.is_empty() || cell.b.is_some() {
                    return Ok(0);
                }
                self.cas::<Option<String>, ()>(name, &cell.id, None, now_s, |held, _| {
                    Ok(if held.is_none() {
                        Swap::Retire((), false)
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
            _ => {
                let row = decode::<IndexRow>(name, live)?;
                if row.key.is_empty() || now_s.saturating_sub(row.at) <= INDEX_GRACE_SECS {
                    return Ok(0);
                }
                let bucket_id = digest(&row.client);
                let (bucket_raw, bucket) = self.cell::<Bucket>("bucket", &bucket_id).await?;
                if bucket
                    .is_some_and(|c| c.b.holds(name.strip_prefix("ix.").unwrap_or(""), &row.key))
                {
                    return Ok(0);
                }
                let rows = [
                    Row::Guard(schema.to_owned(), row.key.clone(), Some(raw)),
                    Row::Guard(atomic("bucket"), bucket_id, bucket_raw),
                    Row::Put(schema.to_owned(), row.key, tombstone()?),
                ];
                self.commit(&rows).await.map(|_| 0)
            }
        }
    }

    /// One subject's index: each client entry past its grace whose bucket no longer holds a consent of the subject
    /// removed under a guard over that bucket; the cell retired once it names none.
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
            self.encode_sealed(
                &subj_schema,
                &cell.id,
                SUBJECTS,
                &Cell {
                    v: cell.v.saturating_add(1),
                    b: next,
                    at: now,
                    id: cell.id.clone(),
                    e: cell.e.clone(),
                },
            )?
        };
        rows.push(Row::Put(subj_schema, cell.id.clone(), value));
        self.commit(&rows).await.map(drop)
    }

    /// Every consent of `subject`, found through its subject index.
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

    /// A credential written with its index rows, refused when its client, consent or family is barred (rc1's
    /// `put_guarded`).
    async fn guarded(
        &self,
        (client, ix, key, family, subject, established): (
            &str,
            &str,
            &str,
            Option<&str>,
            Option<&str>,
            SystemTime,
        ),
        insert: impl Fn(&mut Bucket) + Send + Sync,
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

/// A bucket's lapsed records removed (rc1's `sweep_bucket`), and its registered client once it has held nothing for
/// [`REGISTERED_CLIENT_IDLE`]: how many, and whether the cell holds nothing.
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
    if b.client.as_ref().is_some_and(|c| c.registration.is_some())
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

/// A count of removed records.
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
                Some(owner) if owner != device => Err(StorageError::new(
                    "user code is already indexed for a different device_code",
                )),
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
        match self
            .read_cell::<Option<String>>("uc", &digest(code))
            .await?
        {
            Some(dc) => self.get_device_grant(&dc).await,
            None => Ok(None),
        }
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
        if self
            .read_cell::<Option<String>>("uc", &digest(&normalize_user_code(&updated.user_code)))
            .await?
            .is_some_and(|o| o != updated.device_code)
        {
            return Err(StorageError::new(
                "user code is already indexed for a different device_code",
            ));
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
            |b| {
                b.tokens.insert(k.clone(), token.clone());
            },
            |b| b.tokens.remove(&k).is_some(),
        )
        .await
    }

    async fn get_token(&self, tok: &str) -> Result<Option<Arc<IssuedToken>>, StorageError> {
        self.lookup("tok", tok, |mut b| {
            b.tokens.remove(&digest(tok)).map(Arc::new)
        })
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
            |b| {
                b.refresh.insert(k.clone(), r.clone());
            },
            |b| b.refresh.remove(&k).is_some(),
        )
        .await
    }

    async fn get_refresh_token(
        &self,
        rt: &str,
    ) -> Result<Option<Arc<RefreshTokenRecord>>, StorageError> {
        self.lookup("rt", rt, |mut b| {
            b.refresh.remove(&digest(rt)).map(Arc::new)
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

    async fn take_refresh_token(
        &self,
        rt: &str,
    ) -> Result<Option<RefreshTokenRecord>, StorageError> {
        let k = digest(rt);
        self.take("rt", rt, |b| b.refresh.remove(&k)).await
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
        // The replay row is the claim's effect: written in the same commit, by the one caller that wins.
        let row = self.encode_sealed(
            &schema,
            &key,
            "replay",
            &ReplayRow {
                id: key.clone(),
                until,
            },
        )?;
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
