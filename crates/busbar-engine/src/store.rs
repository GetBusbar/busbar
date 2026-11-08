// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record addressing, slotted exactly-once commits, single-use claims, and plugin-record custody over [`Store`].
//!
//! Record namespace: `sha256("busbar.persistence.partition/1\0" ‖ owner ‖ count ‖ u64_be_len-framed(schema, scope))[..16]`
//! with top bit set; key: `R ‖ framed(owner) ‖ framed(schema) ‖ scope ‖ record_key`.
//! Plugin records live under `busbar.hostrec1` (`busbar.plugin-records.v1`), keyed by `0 ‖ key` (instance) or
//! `1 ‖ sha256(subject) ‖ key` (caller), value `1|2 ‖ expires_at (u64 BE) ‖ payload`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use busbar_host::store::{
    AttemptId, CandidateHead, Condition, Failure, Mutation, ReadOut, ScanOut,
};
use busbar_host::store::{ScanRequest, Store, TimeGuard, Verdict, CODEC_VERSION};
use busbar_plugin_sdk::secure::SecureVec;

pub const HOST_RECORDS: [u8; 16] = *b"busbar.hostrec1\0";
pub const PLUGIN_RECORDS: &str = "busbar.plugin-records.v1";
const SLOTS: u32 = 4_096;
const PARKED_MAX: usize = SLOTS as usize / 2;
const REDRIVES: usize = 2;
const PAGE_ROWS: usize = 256;
const PAGE_BYTES: usize = (4 << 20) - 64 * 1024;

/// Store operation failure modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    Unavailable(String),
    Refused(u32),
    Corrupt,
    Invalid,
    Busy,
}

impl From<Failure> for StoreError {
    impl_one! { fn from(failure: Failure) -> Self { match failure { Failure::Unknown(why) => Self::Unavailable(why), Failure::Refused(code) => Self::Refused(code), Failure::Corrupt => Self::Corrupt } } }
}

impl_one! {
    pub(crate) fn framed(tag: u8, parts: &[&[u8]]) -> Result<Vec<u8>, StoreError> { let mut key = vec![tag]; for part in parts { key.extend_from_slice(&u32::try_from(part.len()).map_err(|_| StoreError::Invalid)?.to_be_bytes()); key.extend_from_slice(part); } Ok(key) }
}

pub(crate) fn partition(owner: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let count = u64::try_from(parts.len()).unwrap_or(u64::MAX).to_be_bytes();
    let mut fed: Vec<&[u8]> = vec![
        b"busbar.persistence.partition/1\0".as_slice(),
        owner.as_slice(),
        count.as_slice(),
    ];
    let lens: Vec<[u8; 8]> = parts
        .iter()
        .map(|p| u64::try_from(p.len()).unwrap_or(u64::MAX).to_be_bytes())
        .collect();
    for (part, len) in parts.iter().zip(&lens) {
        fed.push(len.as_slice());
        fed.push(part);
    }
    let digest = busbar_crypto::sha256_parts(&fed);
    let mut out = [0u8; 16];
    if let Some(head) = digest.get(..16) {
        out.copy_from_slice(head);
    }
    out[0] |= 0x80;
    out
}

/// Instance scope within an owner namespace (`u16 BE len ‖ instance label`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    owner: [u8; 16],
    scope: Vec<u8>,
}

impl Scope {
    impl_one! {
        fn new(owner: [u8; 16], instance: &str) -> Result<Self, StoreError> { let len = u16::try_from(instance.len()).map_err(|_| StoreError::Invalid)?; let mut scope = len.to_be_bytes().to_vec(); scope.extend_from_slice(instance.as_bytes()); Ok(Self { owner, scope }) }
        pub fn host_private(instance: &str) -> Result<Self, StoreError> { Self::new(HOST_RECORDS, instance) }
        pub fn plugin(stamp: &str, instance: &str) -> Result<Self, StoreError> { Self::host_private(&format!("{}:{stamp}/{instance}", stamp.len())) }
        fn frame(&self, schema: &str) -> Result<([u8; 16], Vec<u8>), StoreError> { let namespace = partition(&self.owner, &[schema.as_bytes(), &self.scope]); let mut prefix = framed(b'R', &[&self.owner, schema.as_bytes()])?; prefix.extend_from_slice(&self.scope); Ok((namespace, prefix)) }
        pub fn address(&self, schema: &str, key: &[u8]) -> Result<([u8; 16], Vec<u8>), StoreError> { let (namespace, mut at) = self.frame(schema)?; at.extend_from_slice(key); Ok((namespace, at)) }
    }
}

impl_one! {
    /// SHA-256 record scope for a verified caller's `ID_SUBJECT`.
    pub fn subject_scope(subject: &str) -> [u8; 32] { busbar_crypto::sha256(subject.as_bytes()) }
    /// Domain-separated SHA-256 record scope for an anonymous session `HANDLE`.
    pub fn handle_scope(handle: &[u8]) -> [u8; 32] { busbar_crypto::sha256_parts(&[b"\xffbusbar.anonymous-handle\x00".as_slice(), handle]) }
    /// Encodes a plaintext plugin-record envelope (`1 ‖ expires_at BE ‖ value`).
    pub fn envelope(expires_at: u64, value: &[u8]) -> SecureVec { pack_envelope(1, expires_at, value) }
    /// Encodes a sealed plugin-record envelope (`2 ‖ expires_at BE ‖ sealed`).
    pub fn sealed_envelope(expires_at: u64, sealed: &[u8]) -> SecureVec { pack_envelope(2, expires_at, sealed) }
    /// Encodes a claim value (`1 ‖ expires_at BE`).
    pub fn claim_value(expires_at: u64) -> Vec<u8> { let mut value = vec![1]; value.extend_from_slice(&expires_at.to_be_bytes()); value }
    fn failed(what: &str, e: &StoreError) -> busbar_host::errors::Refusal { busbar_host::errors::Refusal::new(9007, format!("{what}: {e:?}")) }
    fn host_scope(instance: &str) -> Result<Scope, String> { Scope::host_private(instance).map_err(|e| format!("scope: {e:?}")) }
}

/// Scoped plugin-record key: `0 ‖ key` (instance) or `1 ‖ caller_scope ‖ key`.
pub fn plugin_key(caller: Option<&[u8; 32]>, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(33 + key.len());
    match caller {
        None => out.push(0),
        Some(scope) => {
            out.push(1);
            out.extend_from_slice(scope);
        }
    }
    out.extend_from_slice(key);
    out
}

impl_one! { fn pack_envelope(ver: u8, expires_at: u64, body: &[u8]) -> SecureVec { let mut out = SecureVec::default(); out.extend_from_slice(&[ver]); out.extend_from_slice(&expires_at.to_be_bytes()); out.extend_from_slice(body); out } }

/// Decodes a stored plugin-record envelope into `(expires_at, sealed, body)`.
pub fn opened(raw: &[u8]) -> Option<(u64, bool, &[u8])> {
    let (&version, rest) = raw.split_first()?;
    let sealed = match version {
        1 => false,
        2 => true,
        _ => return None,
    };
    let at = rest.get(..8)?;
    let expires_at = u64::from_be_bytes(at.try_into().ok()?);
    Some((expires_at, sealed, rest.get(8..)?))
}

pub const SEALED_LABEL: &[u8] = b"busbar.records.sealed.v1";

impl_one! {
    /// Resolves raw `auth.signing_key` bytes unaltered for at-rest row sealing.
    pub fn at_rest_key(settled: &busbar_config::Settled) -> Option<SecureVec> { at_rest_key_with(settled, None) }
    /// Like [`at_rest_key`], also resolving `{ module: ... }` references through `custody` when provided.
    pub fn at_rest_key_with(settled: &busbar_config::Settled, custody: Option<&crate::secrets::SecretCustody>) -> Option<SecureVec> { let key_ref = settled.signing_key()?; let key = match &key_ref { busbar_config::Key::Env(name) => SecureVec::from(std::env::var_os(name)?.into_encoded_bytes()), busbar_config::Key::File(path) => SecureVec::from(std::fs::read(path).ok()?), busbar_config::Key::Module { .. } => custody?.resolve_key_sync(&key_ref).inspect_err(|why| crate::pipeline::warn(&format!("auth.signing_key: {why}; without it nothing is sealed at rest"))).ok()??, busbar_config::Key::Text(_) | busbar_config::Key::None => return None }; (!key.is_empty()).then_some(key) }
}

/// Encrypt-then-MAC row sealer (`iv (16) ‖ AES-256-CTR(value) ‖ HMAC-SHA256(binding ‖ iv ‖ ciphertext)`),
/// keys derived via HKDF-SHA256 from the at-rest key.
pub struct RowSeal {
    enc: SecureVec,
    mac: SecureVec,
}

crate::opaque_debug!(RowSeal => "RowSeal(..)");

impl RowSeal {
    /// The seal under `label` of `at_rest_key` (at least 32 bytes).
    pub fn new(label: &[u8], at_rest_key: &[u8]) -> Option<Self> {
        if at_rest_key.len() < 32 {
            return None;
        }
        let (mut enc, mut mac) = (SecureVec::zeroed(32), SecureVec::zeroed(32));
        busbar_crypto::hkdf_sha256(label, at_rest_key, b"enc", &mut enc).ok()?;
        busbar_crypto::hkdf_sha256(label, at_rest_key, b"mac", &mut mac).ok()?;
        Some(Self { enc, mac })
    }

    pub fn seal(&self, binding: &[u8], plain: &[u8]) -> Option<Vec<u8>> {
        let iv = busbar_crypto::random::<16>().ok()?;
        let mut out = vec![0u8; 16 + plain.len()];
        out.get_mut(..16)?.copy_from_slice(&iv);
        busbar_crypto::aes_ctr::apply(&self.enc, &iv, plain, out.get_mut(16..)?).ok()?;
        let tag = busbar_crypto::hmac_sha256_parts(&self.mac, &[binding, out.as_slice()]).ok()?;
        out.extend_from_slice(&tag);
        Some(out)
    }

    pub fn open(&self, binding: &[u8], sealed: &[u8]) -> Option<SecureVec> {
        let split = sealed.len().checked_sub(32).filter(|at| *at >= 16)?;
        let (body, tag) = sealed.split_at(split);
        busbar_crypto::hmac_sha256_parts_verify(&self.mac, &[binding, body], tag).ok()?;
        let iv: [u8; 16] = body.get(..16)?.try_into().ok()?;
        let mut plain = SecureVec::zeroed(body.len() - 16);
        busbar_crypto::aes_ctr::apply(&self.enc, &iv, body.get(16..)?, &mut plain).ok()?;
        Some(plain)
    }
}

impl_one! { pub fn framed_fields(fields: &[&[u8]]) -> Option<Vec<u8>> { let mut out = Vec::new(); for field in fields { out.extend_from_slice(&u32::try_from(field.len()).ok()?.to_be_bytes()); out.extend_from_slice(field); } Some(out) } }

/// Builds the MAC binding for a sealed plugin record from `(stamp, instance, scope, key, expires_at)`.
pub fn plugin_binding(
    stamp: &str,
    instance: &str,
    caller: Option<&[u8; 32]>,
    key: &[u8],
    expires_at: u64,
) -> Option<Vec<u8>> {
    let scope = plugin_key(caller, &[]);
    let mut out = framed_fields(&[
        b"record".as_slice(),
        stamp.as_bytes(),
        instance.as_bytes(),
        scope.as_slice(),
        key,
    ])?;
    out.extend_from_slice(&8u32.to_be_bytes());
    out.extend_from_slice(&expires_at.to_be_bytes());
    Some(out)
}

/// One operation of a commit: a condition the store judges, or a write it applies, all together or none.
#[derive(Clone, Copy, Debug)]
pub enum Op<'a> {
    /// The record must be absent.
    Absent {
        scope: &'a Scope,
        schema: &'a str,
        key: &'a [u8],
    },
    /// The record must hold exactly `value`.
    Exact {
        scope: &'a Scope,
        schema: &'a str,
        key: &'a [u8],
        value: &'a [u8],
    },
    Put {
        scope: &'a Scope,
        schema: &'a str,
        key: &'a [u8],
        value: &'a [u8],
    },
    Delete {
        scope: &'a Scope,
        schema: &'a str,
        key: &'a [u8],
    },
}

/// What a commit came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    /// A condition did not hold: nothing was applied.
    Conflict,
}

/// One page of a scan: each row's own key (the scope's prefix taken off) and value, and where the next page
/// starts.
#[derive(Debug, Default)]
pub struct Page {
    pub rows: Vec<(Vec<u8>, SecureVec)>,
    pub next: Option<Vec<u8>>,
    /// Scan generation the page was read at.
    pub generation: u64,
}

/// Core's handle to the node's store with slotted writer identity and parked claim attempts.
#[derive(Debug)]
pub struct CoreStore {
    store: Arc<Store>,
    writer: [u8; 16],
    slots: Mutex<Vec<(u32, u64)>>,
    parked: Mutex<HashMap<[u8; 32], Parked>>,
}

/// A slot taken from the free list, its sequence spent; given back when dropped.
struct Lease<'s> {
    slots: &'s Mutex<Vec<(u32, u64)>>,
    slot: u32,
    seq: u64,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut slots = crate::lock_of(self.slots);
        slots.push((self.slot, self.seq + 1));
    }
}

impl CoreStore {
    /// Core's store over `store`, with a fresh writer identity.
    pub fn new(store: Arc<Store>) -> Result<Self, StoreError> {
        let writer = busbar_crypto::random::<16>().map_err(|_| {
            StoreError::Unavailable("no entropy for the writer identity".to_owned())
        })?;
        Ok(Self {
            store,
            writer,
            slots: Mutex::new((0..SLOTS).rev().map(|slot| (slot, 1)).collect()),
            parked: Mutex::new(HashMap::new()),
        })
    }

    impl_one! {
        pub fn store(&self) -> &Store { &self.store }
        pub(crate) fn writer(&self) -> (u64, [u8; 16]) { (1, self.writer) }
    }

    /// The store's authoritative UTC seconds (every record's clock).
    pub async fn now(&self) -> Result<u64, StoreError> {
        Ok(self.store.clock().await?.unix_seconds)
    }

    impl_one! {
        /// The records at `items` (scope, schema, key), read at one point together with the store's observed UTC seconds.
        pub async fn read_at(&self, items: &[(&Scope, &str, &[u8])]) -> Result<(u64, Vec<Option<SecureVec>>), StoreError> { let addresses = items.iter().map(|(scope, schema, key)| scope.address(schema, key)).collect::<Result<Vec<_>, _>>()?; let borrowed: Vec<([u8; 16], &[u8])> = addresses.iter().map(|(n, k)| (*n, k.as_slice())).collect(); self.read_raw_at(&borrowed).await }
        /// The values at native `addresses` (namespace, key), read at one point with the store's observed UTC seconds.
        pub(crate) async fn read_raw_at(&self, addresses: &[([u8; 16], &[u8])]) -> Result<(u64, Vec<Option<SecureVec>>), StoreError> { match self.store.read(addresses, None).await? { ReadOut::Values { observed_at, values } if values.len() == addresses.len() && observed_at.authority == self.store.info().clock_authority => Ok((observed_at.unix_seconds, values.into_iter().map(|v| v.map(|v| SecureVec::from(v.into_vec()))).collect())), _ => Err(StoreError::Corrupt) } }
        /// The records at `items` (scope, schema, key), read at one point: each value or `None`, in order.
        pub async fn read(&self, items: &[(&Scope, &str, &[u8])]) -> Result<Vec<Option<SecureVec>>, StoreError> { Ok(self.read_at(items).await?.1) }
        /// The values at native `addresses` (namespace, key), read at one point: each value or `None`, in order.
        pub(crate) async fn read_raw(&self, addresses: &[([u8; 16], &[u8])]) -> Result<Vec<Option<SecureVec>>, StoreError> { Ok(self.read_raw_at(addresses).await?.1) }
        /// The record at `key` of `schema` in `scope`, together with the store's observed UTC seconds.
        pub async fn get_at(&self, scope: &Scope, schema: &str, key: &[u8]) -> Result<(u64, Option<SecureVec>), StoreError> { let (now, mut vals) = self.read_at(&[(scope, schema, key)]).await?; Ok((now, vals.pop().ok_or(StoreError::Corrupt)?)) }
        /// The record at `key` of `schema` in `scope`.
        pub async fn get(&self, scope: &Scope, schema: &str, key: &[u8]) -> Result<Option<SecureVec>, StoreError> { Ok(self.get_at(scope, schema, key).await?.1) }
    }

    /// One page of the records of `schema` in `scope` whose key starts with `prefix`, after `after` (a key a page
    /// returned), in key order.
    pub async fn scan(
        &self,
        scope: &Scope,
        schema: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
    ) -> Result<Page, StoreError> {
        let (namespace, frame) = scope.frame(schema)?;
        let (_, wanted) = scope.address(schema, prefix)?;
        let after = after
            .map(|key| scope.address(schema, key).map(|(_, at)| at))
            .transpose()?;
        let raw = self.scan_raw(namespace, &wanted, after.as_deref()).await?;
        let own = |key: &[u8]| {
            key.strip_prefix(frame.as_slice())
                .map(<[u8]>::to_vec)
                .ok_or(StoreError::Corrupt)
        };
        Ok(Page {
            rows: raw
                .rows
                .into_iter()
                .map(|(key, value)| Ok((own(&key)?, value)))
                .collect::<Result<_, StoreError>>()?,
            next: raw.next.as_deref().map(own).transpose()?,
            generation: raw.generation,
        })
    }

    impl_one! {
    /// Scans every page of `namespace` under `prefix` at one consistent Store generation.
    pub(crate) async fn scan_all_raw(&self, namespace: [u8; 16], prefix: &[u8]) -> Result<Page, StoreError> {
        for _ in 0..8 {
            let mut all = self.scan_raw_at(namespace, prefix, None, None).await?;
            let gen0 = all.generation;
            let mut consistent = true;
            while let Some(after) = all.next.take() {
                match self.scan_raw_at(namespace, prefix, Some(&after), Some(gen0)).await {
                    Ok(page) if page.generation == gen0 => { all.rows.extend(page.rows); all.next = page.next; }
                    Ok(_) | Err(StoreError::Busy) => { consistent = false; break; }
                    Err(e) => return Err(e),
                }
            }
            if consistent { return Ok(all); }
        }
        Err(StoreError::Unavailable("store generation changed repeatedly during consistent scan".into()))
    }

    /// One page of the rows at native keys in `namespace` starting with `prefix`, after `after`.
    pub(crate) async fn scan_raw(&self, namespace: [u8; 16], prefix: &[u8], after: Option<&[u8]>) -> Result<Page, StoreError> {
        self.scan_raw_at(namespace, prefix, after, None).await
    }

    async fn scan_raw_at(&self, namespace: [u8; 16], prefix: &[u8], after: Option<&[u8]>, pin_gen: Option<u64>) -> Result<Page, StoreError> {
        let request = ScanRequest { dataset: self.store.info().dataset, namespace, prefix, after, generation: pin_gen, allow_change: pin_gen.is_none(), max_items: PAGE_ROWS, max_bytes: PAGE_BYTES };
        match self.store.scan(&request).await? {
            ScanOut::Page { rows, next, generation } => {
                let mut page = Page { rows: Vec::with_capacity(rows.len()), next, generation };
                for (key, value) in rows {
                    if !key.starts_with(prefix) { return Err(StoreError::Corrupt); }
                    page.rows.push((key, SecureVec::from(value.into_vec())));
                }
                Ok(page)
            }
            ScanOut::Stale => Err(if pin_gen.is_some() { StoreError::Busy } else { StoreError::Unavailable("the scan's generation changed".to_owned()) }),
        }
    }

    /// One atomic commit of `ops`: every condition holds and every write applies, or none does. An uncertain answer
    /// is re-driven as the identical attempt ([`CoreStore::redrive`]) up to twice before it is reported.
    pub async fn commit(&self, ops: &[Op<'_>]) -> Result<Outcome, StoreError> {
        let attempt = self.commit_attempt(ops)?;
        self.settle(&attempt).await
    }

    // Leases a writer slot/sequence and operation id so `redrive` re-sends the identical candidate after uncertain answers.
        pub fn commit_attempt(&self, ops: &[Op<'_>]) -> Result<Attempt<'_>, StoreError> { let (c, w) = rows_of(ops)?; self.attempt(c, w) }
        pub(crate) fn commit_attempt_raw(&self, conditions: Vec<([u8; 16], Vec<u8>, Option<SecureVec>)>, writes: Vec<([u8; 16], Vec<u8>, Option<SecureVec>)>) -> Result<Attempt<'_>, StoreError> { self.attempt(conditions, writes) }
    }

    /// One send of `attempt`, identical every time (the same slot, sequence, operation and rows): its decision, or
    /// `StoreError::Unavailable` when the store's answer is uncertain (send it again; never a new attempt).
    pub async fn redrive(&self, attempt: &Attempt<'_>) -> Result<Outcome, StoreError> {
        outcome_of(self.verdict(attempt).await?)
    }

    /// One send of `attempt`: the store's verdict, or `StoreError::Unavailable` when its answer is uncertain.
    async fn verdict(&self, attempt: &Attempt<'_>) -> Result<Verdict, StoreError> {
        self.verdict_of(&attempt.head, &attempt.conditions, &attempt.writes)
            .await
    }

    /// One send of the attempt `head` names with `conditions` and `writes`.
    async fn verdict_of(
        &self,
        head: &CandidateHead,
        conditions: &[Row],
        writes: &[Row],
    ) -> Result<Verdict, StoreError> {
        let predicates: Vec<Condition<'_>> = conditions
            .iter()
            .map(|(namespace, key, expected)| Condition {
                namespace: *namespace,
                key,
                expected: expected.as_ref().map(SecureVec::as_slice),
            })
            .collect();
        let mutations: Vec<Mutation<'_>> = writes
            .iter()
            .map(|(namespace, key, value)| match value {
                Some(value) => Mutation::Put {
                    namespace: *namespace,
                    key,
                    value: value.as_slice(),
                },
                None => Mutation::Delete {
                    namespace: *namespace,
                    key,
                },
            })
            .collect();
        match self.store.commit(head, &predicates, &mutations).await {
            Ok(verdict) => Ok(verdict),
            Err(Failure::Unknown(why)) => Err(StoreError::Unavailable(why)),
            Err(other) => Err(other.into()),
        }
    }

    /// `attempt` sent, and re-sent identically after an uncertain answer, up to [`REDRIVES`] times.
    async fn settle(&self, attempt: &Attempt<'_>) -> Result<Outcome, StoreError> {
        outcome_of(self.decide(attempt).await?)
    }

    /// Reclaims abandoned non-sending parked claim slots older than `PARKED_TTL` so writer slots can never wedge.
    fn reclaim_parked(&self) {
        const PARKED_TTL: std::time::Duration = std::time::Duration::from_secs(120);
        let mut reclaimed = Vec::new();
        {
            let mut parked = crate::lock_of(&self.parked);
            parked.retain(|_, p| {
                if !p.sending && p.parked_at.elapsed() >= PARKED_TTL {
                    reclaimed.push((p.head.slot, p.head.seq + 1));
                    false
                } else {
                    true
                }
            });
        }
        if !reclaimed.is_empty() {
            let mut slots = crate::lock_of(&self.slots);
            slots.extend(reclaimed);
        }
    }

    /// A retained attempt over native rows: a slot and sequence leased, an operation id minted.
    fn attempt(&self, conditions: Vec<Row>, writes: Vec<Row>) -> Result<Attempt<'_>, StoreError> {
        let mut free = crate::lock_of(&self.slots).pop();
        if free.is_none() {
            self.reclaim_parked();
            free = crate::lock_of(&self.slots).pop();
        }
        let (slot, seq) = free.ok_or(StoreError::Busy)?;
        let slots = &self.slots;
        let lease = Lease { slots, slot, seq };
        let operation = busbar_crypto::random::<16>()
            .map_err(|_| StoreError::Unavailable("no entropy for the operation".to_owned()))?;
        let head = CandidateHead {
            id: AttemptId {
                dataset: self.store.info().dataset,
                writer: self.writer,
                operation,
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: CODEC_VERSION,
            slot: lease.slot,
            seq: lease.seq,
            time: None,
        };
        Ok(Attempt {
            _lease: lease,
            head,
            conditions,
            writes,
        })
    }

    impl_one! {
        /// One atomic commit at native addresses: `conditions` (namespace, key, the value it must hold, or `None` for
        /// absent) all hold and `writes` (namespace, key, the value, or `None` to delete) all apply, or none does.
        pub(crate) async fn commit_raw(&self, conditions: &[RawRow<'_>], writes: &[RawRow<'_>]) -> Result<Outcome, StoreError> { let attempt = self.attempt(Vec::new(), Vec::new())?; let predicates: Vec<Condition<'_>> = conditions.iter().map(|(namespace, key, expected)| Condition { namespace: *namespace, key, expected: *expected }).collect(); let mutations: Vec<Mutation<'_>> = writes.iter().map(|(namespace, key, value)| match value { Some(value) => Mutation::Put { namespace: *namespace, key, value }, None => Mutation::Delete { namespace: *namespace, key } }).collect(); let mut last = StoreError::Unavailable(String::new()); for _ in 0..=REDRIVES { match self.store.commit(&attempt.head, &predicates, &mutations).await { Ok(verdict) => return outcome_of(verdict), Err(Failure::Unknown(why)) => last = StoreError::Unavailable(why), Err(other) => return Err(other.into()) } } Err(last) }
        /// Self-fenced atomic commit (`SLOT_SELF_FENCED`, `seq = 0`) for callers carrying exact preconditions and readback reconciliation.
        pub(crate) async fn commit_raw_self_fenced(&self, conditions: &[RawRef<'_>], writes: &[RawRef<'_>]) -> Result<Outcome, StoreError> { let operation = busbar_crypto::random::<16>().map_err(|_| StoreError::Unavailable("no entropy for the operation".to_owned()))?; let head = CandidateHead { id: AttemptId { dataset: self.store.info().dataset, writer: self.writer, operation, writer_epoch: 1, execution_epoch: 1 }, codec: CODEC_VERSION, slot: busbar_plugin_sdk::store::SLOT_SELF_FENCED, seq: 0, time: None }; let predicates: Vec<Condition<'_>> = conditions.iter().map(|(namespace, key, expected)| Condition { namespace: *namespace, key, expected: *expected }).collect(); let mutations: Vec<Mutation<'_>> = writes.iter().map(|(namespace, key, value)| match value { Some(value) => Mutation::Put { namespace: *namespace, key, value }, None => Mutation::Delete { namespace: *namespace, key } }).collect(); let mut last = StoreError::Unavailable(String::new()); for _ in 0..=REDRIVES { match self.store.commit(&head, &predicates, &mutations).await { Ok(verdict) => return outcome_of(verdict), Err(Failure::Unknown(why)) => last = StoreError::Unavailable(why), Err(other) => return Err(other.into()) } } Err(last) }
        /// Raw namespaces written during `Ledger::notarize` for store-transition rollback.
        pub fn notary_namespaces(node: u64) -> Vec<[u8; 16]> { let mut nss = vec![*b"busbar.prices1\0\0", *b"busbar.moneywm1\0", partition(b"busbar.audhead1\0", &[&node.to_be_bytes()]), partition(b"busbar.journal4\0", &[&node.to_be_bytes()])]; if let Ok(sc) = Scope::host_private("busbar.boot") { for sch in ["busbar.keyset.v1", crate::atrest::AT_REST_KID_SCHEMA, "busbar.node.v1"] { if let Ok((ns, _)) = sc.frame(sch) { nss.push(ns); } } } nss }
        /// Verifies `namespace` remains at `generation` using a pinned single-row scan.
        async fn verify_ns_gen(&self, namespace: [u8; 16], generation: u64) -> Result<bool, StoreError> { let request = ScanRequest { dataset: self.store.info().dataset, namespace, prefix: &[], after: None, generation: Some(generation), allow_change: false, max_items: 1, max_bytes: PAGE_BYTES }; match self.store.scan(&request).await? { ScanOut::Page { generation: g, .. } => Ok(g == generation), ScanOut::Stale => Ok(false) } }
        /// Snapshots all raw rows across `nss` at a consistent cross-namespace instant via generation re-verification.
        pub async fn snapshot_raw_ns(&self, nss: &[[u8; 16]]) -> Result<Vec<NamespaceSnapshot>, StoreError> { for _ in 0..8 { let mut out = Vec::with_capacity(nss.len()); let mut gens = Vec::with_capacity(nss.len()); for &ns in nss { let page = self.scan_all_raw(ns, &[]).await?; gens.push((ns, page.generation)); out.push((ns, page.rows.into_iter().map(|(k, v)| (k, v.as_slice().to_vec())).collect())); } let mut consistent = true; for &(ns, gen0) in &gens { if !self.verify_ns_gen(ns, gen0).await? { consistent = false; break; } } if consistent { return Ok(out); } } Err(StoreError::Unavailable("store namespaces changed repeatedly during consistent snapshot".into())) }
        /// Atomically applies `ops` while restoring snapshotted raw namespaces to `prev`, guarding unchanged rows and verifying post-commit state.
        pub async fn restore_raw_ns_ops(&self, prev: &[NamespaceSnapshot], ops: &[Op<'_>]) -> Result<Outcome, StoreError> { let nss: Vec<[u8; 16]> = prev.iter().map(|(ns, _)| *ns).collect(); let cur = self.snapshot_raw_ns(&nss).await?; let (mut conds, mut writes) = rows_of(ops)?; let op_writes_len = writes.len(); for ((ns, cur_rows), (_, prev_rows)) in cur.iter().zip(prev.iter()) { let [is, was] = [cur_rows, prev_rows].map(|rows| rows.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect::<std::collections::BTreeMap<&[u8], &[u8]>>()); for (ck, cv) in cur_rows { conds.push((*ns, ck.clone(), Some(SecureVec::from(cv.clone())))); match was.get(ck.as_slice()) { Some(pv) if *pv == cv.as_slice() => {} Some(pv) => writes.push((*ns, ck.clone(), Some(SecureVec::from(*pv)))), None => writes.push((*ns, ck.clone(), None)), } } for (pk, pv) in prev_rows { if !is.contains_key(pk.as_slice()) { conds.push((*ns, pk.clone(), None)); writes.push((*ns, pk.clone(), Some(SecureVec::from(pv.clone())))); } } } let ops_only: Vec<_> = writes[..op_writes_len].iter().map(|(ns, k, v)| (*ns, k.clone(), v.as_ref().map(|s| s.as_slice().to_vec()))).collect(); let attempt = self.attempt(conds, writes)?; let outcome = self.settle(&attempt).await?; if outcome == Outcome::Applied { let post = self.snapshot_raw_ns(&nss).await?; for ((ns, post_rows), (_, prev_rows)) in post.iter().zip(prev.iter()) { let mut exp: std::collections::BTreeMap<&[u8], &[u8]> = prev_rows.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect(); for (wns, wk, wv) in &ops_only { if wns == ns { match wv.as_deref() { Some(val) => { exp.insert(wk.as_slice(), val); } None => { exp.remove(wk.as_slice()); } } } } let got: std::collections::BTreeMap<&[u8], &[u8]> = post_rows.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect(); if got != exp { return Err(StoreError::Unavailable("concurrent write observed during raw namespace restore".into())); } } } Ok(outcome) }
    }

    /// `attempt` sent, and re-sent identically after an uncertain answer, up to [`REDRIVES`] times: its verdict.
    async fn decide(&self, attempt: &Attempt<'_>) -> Result<Verdict, StoreError> {
        let mut last = StoreError::Unavailable(String::new());
        for _ in 0..=REDRIVES {
            match self.verdict(attempt).await {
                Err(StoreError::Unavailable(why)) => last = StoreError::Unavailable(why),
                decided => return decided,
            }
        }
        Err(last)
    }

    /// Atomically redeems single-use `token` under `(owner, kind)` until `expires_at` alongside `effect`.
    ///
    /// Cancelled or uncertain attempts stay parked by logical claim digest and are redriven identically on retry.
    pub async fn redeem(
        &self,
        owner: &str,
        kind: &str,
        token: &str,
        expires_at: u64,
        effect: &[Op<'_>],
    ) -> Result<Claim, StoreError> {
        let logical = claim_logical(owner, kind, token, expires_at);
        let (namespace, key) = claim_address(owner, kind, token)?;
        let before = expires_at.checked_add(1);
        let (effect_conditions, effect_writes) = rows_of(effect)?;
        let authority = self.store.info().clock_authority;
        let within = |at: u64| before.is_none_or(|before| at < before);
        for attempt in 0..CLAIM_ATTEMPTS {
            if let Some((verdict, same_effect)) = self
                .resume(logical, &effect_conditions, &effect_writes, false)
                .await?
            {
                match claim_of(verdict, expires_at)? {
                    Some(Claim::Claimed) if !same_effect => return Ok(Claim::AlreadyClaimed),
                    Some(decided) => return Ok(decided),
                    None => continue,
                }
            }
            let (lower, previous) = if attempt == 0 {
                (None, None)
            } else {
                let time = TimeGuard {
                    not_before: None,
                    before,
                };
                let read =
                    Box::pin(self.store.read(&[(namespace, key.as_slice())], Some(time))).await?;
                let (now, previous) = match read {
                    ReadOut::TimeGuardFailed { observed_at } => {
                        if observed_at.authority != authority || within(observed_at.unix_seconds) {
                            return Err(StoreError::Corrupt);
                        }
                        return Ok(Claim::Expired);
                    }
                    ReadOut::Values {
                        observed_at,
                        mut values,
                    } => {
                        if observed_at.authority != authority
                            || !within(observed_at.unix_seconds)
                            || values.len() != 1
                        {
                            return Err(StoreError::Corrupt);
                        }
                        let previous = values.pop().flatten().map(|v| v.into_vec());
                        (observed_at.unix_seconds, previous)
                    }
                };
                let lower = match &previous {
                    Some(value) => {
                        let expiry = claim_expiry(value).ok_or(StoreError::Corrupt)?;
                        if expiry >= now {
                            return Ok(Claim::AlreadyClaimed);
                        }
                        Some(expiry.checked_add(1).ok_or(StoreError::Corrupt)?)
                    }
                    None => None,
                };
                (lower, previous)
            };
            let mut conditions = vec![(namespace, key.clone(), previous.map(SecureVec::from))];
            conditions.extend(effect_conditions.iter().cloned());
            let claimed = SecureVec::from(claim_value(expires_at));
            let mut writes = vec![(namespace, key.clone(), Some(claimed))];
            writes.extend(effect_writes.iter().cloned());
            let time = TimeGuard {
                not_before: lower,
                before,
            };
            let mine = self.park(logical, time, conditions, writes)?;
            if let Some((verdict, same_effect)) = self
                .resume(logical, &effect_conditions, &effect_writes, mine)
                .await?
            {
                match claim_of(verdict, expires_at)? {
                    Some(Claim::Claimed) if !same_effect => return Ok(Claim::AlreadyClaimed),
                    Some(decided) => return Ok(decided),
                    None => {}
                }
            }
        }
        Err(StoreError::Unavailable(
            "the claim repeatedly conflicted".to_owned(),
        ))
    }

    /// The logical claim `logical`'s attempt kept: a slot leased and an operation id minted for it. Whether this call
    /// kept it, already marked in flight for the [`CoreStore::resume`] the caller owes it; `StoreError::Busy` once
    /// [`PARKED_MAX`] claims are kept, so ordinary commits always find a slot.
    fn park(
        &self,
        logical: [u8; 32],
        time: TimeGuard,
        conditions: Vec<Row>,
        writes: Vec<Row>,
    ) -> Result<bool, StoreError> {
        if crate::lock_of(&self.parked).len() >= PARKED_MAX {
            self.reclaim_parked();
        }
        let attempt = self.attempt(conditions, writes)?;
        let Attempt {
            _lease: lease,
            mut head,
            conditions,
            writes,
        } = attempt;
        head.time = Some(time);
        let mut parked = crate::lock_of(&self.parked);
        let full = parked.len() >= PARKED_MAX;
        let std::collections::hash_map::Entry::Vacant(slot) = parked.entry(logical) else {
            return Ok(false);
        };
        if full {
            return Err(StoreError::Busy);
        }
        // The slot stays leased while the attempt is kept: it goes back when the attempt is decided.
        std::mem::forget(lease);
        slot.insert(Parked {
            head,
            conditions,
            writes,
            sending: true,
            parked_at: std::time::Instant::now(),
        });
        Ok(true)
    }

    /// The kept attempt of `logical` sent (re-sent identically after an uncertain answer, up to [`REDRIVES`] times):
    /// its verdict and whether the parked attempt carried this caller's exact effect once decided (the attempt
    /// dropped and its slot given back), `None` when none is kept, an error while it is uncertain (it stays kept) or
    /// another call is sending it (`mine`: this call's [`CoreStore::park`] marked it).
    async fn resume(
        &self,
        logical: [u8; 32],
        effect_conditions: &[Row],
        effect_writes: &[Row],
        mine: bool,
    ) -> Result<Option<(Verdict, bool)>, StoreError> {
        let kept = {
            let mut parked = crate::lock_of(&self.parked);
            match parked.get_mut(&logical) {
                None => return Ok(None),
                Some(p) if p.sending && !mine => {
                    return Err(StoreError::Unavailable("the claim is in flight".to_owned()))
                }
                Some(p) => {
                    p.sending = true;
                    let same_effect = p
                        .conditions
                        .get(1..)
                        .is_some_and(|c| rows_eq(c, effect_conditions))
                        && p.writes.get(1..).is_some_and(|w| rows_eq(w, effect_writes));
                    (p.head, p.conditions.clone(), p.writes.clone(), same_effect)
                }
            }
        };
        // Cancelled mid-send, the attempt stays kept and the next call re-sends it.
        let sending = Sending {
            parked: &self.parked,
            logical,
        };
        let (head, conditions, writes, same_effect) = kept;
        let mut last = StoreError::Unavailable(String::new());
        for _ in 0..=REDRIVES {
            match self.verdict_of(&head, &conditions, &writes).await {
                Err(StoreError::Unavailable(why)) => last = StoreError::Unavailable(why),
                // Decided (or refused with no effect): the attempt is dropped and its slot goes back.
                decided => {
                    crate::lock_of(&self.parked).remove(&logical);
                    std::mem::forget(sending);
                    let mut slots = crate::lock_of(&self.slots);
                    slots.push((head.slot, head.seq + 1));
                    return decided.map(|v| Some((v, same_effect)));
                }
            }
        }
        Err(last)
    }

    /// Deletes expired claims under `(owner, kind)` using value and clock guards; returns count deleted.
    pub async fn sweep_claims(&self, owner: &str, kind: &str) -> Result<u64, StoreError> {
        let namespace = partition(&CLAIMS, &[owner.as_bytes(), kind.as_bytes()]);
        let prefix = framed(b'C', &[&CLAIMS, owner.as_bytes(), kind.as_bytes()])?;
        let now = self.now().await?;
        let (mut after, mut removed, mut lost) = (None::<Vec<u8>>, 0, None);
        loop {
            let page = Box::pin(self.scan_raw(namespace, &prefix, after.as_deref())).await?;
            let lapsed: Vec<_> = (page.rows.into_iter())
                .filter(|(_, v)| claim_expiry(v.as_slice()).is_none_or(|expiry| expiry < now))
                .collect();
            // A batch is one round trip; one that conflicts (a peer swept or renewed a row) waits for the next sweep.
            for rows in lapsed.chunks(64) {
                let (mut held, mut gone, mut newest) = (Vec::new(), Vec::new(), 0_u64);
                for (key, value) in rows {
                    let expiry = claim_expiry(value.as_slice()).ok_or(StoreError::Corrupt)?;
                    newest = newest.max(expiry);
                    held.push((namespace, key.clone(), Some(value.clone())));
                    gone.push((namespace, key.clone(), None));
                }
                let mut attempt = self.attempt(held, gone)?;
                attempt.head.time = Some(TimeGuard {
                    not_before: newest.checked_add(1),
                    before: None,
                });
                let decided = self.decide(&attempt).await.map_err(|e| lost = Some(e));
                removed += rows.len() as u64 * u64::from(matches!(decided, Ok(Verdict::Applied)));
            }
            match page.next {
                Some(next) => after = Some(next),
                None => return lost.map_or(Ok(removed), Err),
            }
        }
    }
}

impl_one! {
    fn rows_eq(a: &[Row], b: &[Row]) -> bool { a.len() == b.len() && a.iter().zip(b).all(|((na, ka, va), (nb, kb, vb))| na == nb && ka == kb && va.as_deref() == vb.as_deref()) }
    fn outcome_of(verdict: Verdict) -> Result<Outcome, StoreError> { match verdict { Verdict::Applied => Ok(Outcome::Applied), Verdict::ConditionConflict => Ok(Outcome::Conflict), Verdict::CapacityRefused { .. } => Err(StoreError::Refused(busbar_plugin_sdk::fail::refused::R_BUDGET)), _ => Err(StoreError::Corrupt) } }
}

/// A claim attempt kept across a cancelled or uncertain send: its identity (leased slot, sequence, operation, time
/// guards) and rows, and whether a call is sending it now.
struct Parked {
    head: CandidateHead,
    conditions: Vec<Row>,
    writes: Vec<Row>,
    sending: bool,
    parked_at: std::time::Instant,
}

impl std::fmt::Debug for Parked {
    impl_one! { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Parked").field("slot", &self.head.slot).field("seq", &self.head.seq).finish() } }
}

/// A kept attempt marked in flight; dropped (decided, uncertain or cancelled), it is free to be sent again.
struct Sending<'s> {
    parked: &'s Mutex<HashMap<[u8; 32], Parked>>,
    logical: [u8; 32],
}

impl Drop for Sending<'_> {
    impl_one! { fn drop(&mut self) { if let Some(p) = crate::lock_of(self.parked).get_mut(&self.logical) { p.sending = false; } } }
}

fn claim_logical(owner: &str, kind: &str, token: &str, expires_at: u64) -> [u8; 32] {
    let lens =
        [owner, kind, token].map(|p| u64::try_from(p.len()).unwrap_or(u64::MAX).to_be_bytes());
    let expiry = expires_at.to_be_bytes();
    busbar_crypto::sha256_parts(&[
        b"busbar.claim-attempt.v1".as_slice(),
        &lens[0],
        owner.as_bytes(),
        &lens[1],
        kind.as_bytes(),
        &lens[2],
        token.as_bytes(),
        &expiry,
    ])
}

fn claim_of(verdict: Verdict, expires_at: u64) -> Result<Option<Claim>, StoreError> {
    Ok(Some(match verdict {
        Verdict::Applied => Claim::Claimed,
        Verdict::ConditionConflict => return Ok(None),
        Verdict::TimeGuardFailed { observed_at } if observed_at.unix_seconds > expires_at => {
            Claim::Expired
        }
        Verdict::TimeGuardFailed { .. } => Claim::AlreadyClaimed,
        Verdict::CapacityRefused { .. } => {
            return Err(StoreError::Refused(
                busbar_plugin_sdk::fail::refused::R_BUDGET,
            ))
        }
        _ => return Err(StoreError::Corrupt),
    }))
}

const CLAIMS: [u8; 16] = *b"busbar.claims1\0\0";
const CLAIM_ATTEMPTS: usize = 8;

/// Decided outcome of a single-use claim redemption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    Claimed,
    AlreadyClaimed,
    Expired,
}

/// Computes `(namespace, key)` for a claim under `(owner, kind, token)`.
pub fn claim_address(
    owner: &str,
    kind: &str,
    token: &str,
) -> Result<([u8; 16], Vec<u8>), StoreError> {
    let parts: [&[u8]; 4] = [&CLAIMS, owner.as_bytes(), kind.as_bytes(), token.as_bytes()];
    Ok((
        partition(&CLAIMS, &[owner.as_bytes(), kind.as_bytes()]),
        framed(b'C', &parts)?,
    ))
}

/// A claim value's expiry; `None` for anything but `1 ‖ 8 bytes`.
pub fn claim_expiry(value: &[u8]) -> Option<u64> {
    match value.split_first() {
        Some((1, expiry)) => Some(u64::from_be_bytes(expiry.try_into().ok()?)),
        _ => None,
    }
}

/// `ops` as native rows: the conditions and the writes, each value owned (wiped as it drops).
fn rows_of(ops: &[Op<'_>]) -> Result<(Vec<Row>, Vec<Row>), StoreError> {
    let (mut conditions, mut writes) = (Vec::new(), Vec::new());
    for op in ops {
        let (scope, schema, key, value, write) = match *op {
            Op::Absent { scope, schema, key } => (scope, schema, key, None, false),
            Op::Exact {
                scope,
                schema,
                key,
                value,
            } => (scope, schema, key, Some(value), false),
            Op::Put {
                scope,
                schema,
                key,
                value,
            } => (scope, schema, key, Some(value), true),
            Op::Delete { scope, schema, key } => (scope, schema, key, None, true),
        };
        let (n, k) = scope.address(schema, key)?;
        let row = (n, k, value.map(|v| SecureVec::from(v.to_vec())));
        if write {
            writes.push(row);
        } else {
            conditions.push(row);
        }
    }
    Ok((conditions, writes))
}

type NamespaceSnapshot = ([u8; 16], Vec<(Vec<u8>, Vec<u8>)>);

/// One native row of an attempt: its namespace, key and value (`None`: absent, or a delete).
type Row = ([u8; 16], Vec<u8>, Option<SecureVec>);
/// A row as a caller names it: its value borrowed (`None`: absent, or a delete).
type RawRow<'a> = ([u8; 16], Vec<u8>, Option<&'a [u8]>);
type RawRef<'a> = ([u8; 16], &'a [u8], Option<&'a [u8]>);

/// Retained slotted commit attempt for exactly-once redrives; values wipe on drop.
pub struct Attempt<'s> {
    _lease: Lease<'s>,
    head: CandidateHead,
    conditions: Vec<Row>,
    writes: Vec<Row>,
}

impl std::fmt::Debug for Attempt<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attempt")
            .field("slot", &self.head.slot)
            .field("seq", &self.head.seq)
            .finish()
    }
}

/// The linked store image `module` names: an image's stamp name, its alias, or either without its
/// `busbar-store-`/`store-` prefix.
fn store_image<'i>(
    images: &'i [busbar_host::Image],
    module: &str,
) -> Option<&'i busbar_host::Image> {
    images.iter().find(|image| {
        image.kind == busbar_plugin_sdk::ffi::KindCode::Store && image.answers_to(module)
    })
}

/// Runs `--validate` dry-run `CHECK` on the configured store plugin image.
pub fn check(
    images: &[busbar_host::Image],
    settled: &busbar_config::Settled,
) -> Result<Vec<String>, busbar_host::errors::Refusal> {
    let (module, settings) = settled.store();
    let accept = busbar_host::egress::Accept(settled.accept(&["store"]));
    store_image(images, &module).map_or(Ok(Vec::new()), |image| {
        busbar_host::store::Store::check(image, settings.as_bytes(), accept)
    })
}

const FORMAT_NAMESPACE: [u8; 16] = *b"busbar.recfmt1\0\0";
const RETIRED_FORMAT_NAMESPACE: [u8; 16] = *b"busbar.format1\0\0";
const IMPORT_NS: [u8; 16] = busbar_plugin_sdk::store::IMPORT_NS;
const FORMAT_KEY: &[u8] = b"active";
const STEP_KEY: &[u8] = b"step";
const RECORD_FORMAT: u32 = 1;

fn check_manifest(bytes: &[u8], dataset: [u8; 16]) -> Result<(), busbar_host::errors::Refusal> {
    let bad = |k: &str| {
        Err(busbar_host::errors::Refusal::new(
            9007,
            format!("Store format admission refused: {k}; core did not write a format manifest"),
        ))
    };
    let u32_at = |at: usize| {
        bytes
            .get(at..at + 4)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let u64_at = |at: usize| {
        bytes
            .get(at..at + 8)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
    };
    if bytes.len() != 80 {
        return bad("CORRUPT format manifest");
    }
    if bytes.get(..8) != Some(b"BSCFMT1\0".as_slice()) {
        return bad("UNSUPPORTED format manifest");
    }
    let Some(fmt) = u32_at(8) else {
        return bad("CORRUPT format manifest");
    };
    if ![12, 16, 20].into_iter().all(|a| u32_at(a) == Some(fmt))
        || bytes.get(76..80) != Some(&[0; 4][..])
    {
        return bad("CORRUPT format manifest");
    }
    let tail = u32_at(72).unwrap_or(u32::MAX);
    if fmt > RECORD_FORMAT || tail > RECORD_FORMAT {
        return bad(&format!(
            "NEWER record format ({fmt}); a newer busbar release wrote this store"
        ));
    }
    if tail != 0
        || bytes.get(24..40) != Some(dataset.as_slice())
        || bytes.get(48..64) == Some(&[0; 16][..])
        || u64_at(40) == Some(0)
        || u64_at(64) == Some(0)
    {
        return bad("CORRUPT format manifest");
    }
    if fmt != RECORD_FORMAT {
        return bad(&format!("UNSUPPORTED record format ({fmt})"));
    }
    Ok(())
}

async fn admit_format(store: &CoreStore) -> Result<(), busbar_host::errors::Refusal> {
    let (key, step) = (FORMAT_KEY.to_vec(), STEP_KEY.to_vec());
    for _ in 0..3 {
        let rows = store
            .read_raw(&[
                (FORMAT_NAMESPACE, FORMAT_KEY),
                (RETIRED_FORMAT_NAMESPACE, FORMAT_KEY),
                (FORMAT_NAMESPACE, STEP_KEY),
            ])
            .await
            .map_err(|e| failed("Store format admission failed", &e))?;
        if rows.get(1).and_then(Option::as_deref).is_some() {
            return Err(busbar_host::errors::Refusal::new(
                9029,
                "Store format admission refused: one of the 1.6.0 pre-release builds wrote this \
                 store; its records are not a format this release reads. Recreate the store and \
                 import the 1.5.5 data, or run the development build that wrote it; core did not \
                 stamp a format manifest",
            ));
        }
        if rows.get(2).and_then(Option::as_deref).is_some() {
            return Err(busbar_host::errors::Refusal::new(
                9025,
                "Store format migration is in progress (`busbar.recfmt1/step` present); wait for \
                 the active migrator to finish",
            ));
        }
        let imp = store.scan_raw(IMPORT_NS, b"", None).await;
        let imp = imp.map_err(|e| failed("Store 1.5.5 import check failed", &e))?;
        if !imp.rows.is_empty() {
            return Err(busbar_host::errors::Refusal::new(
                9007,
                "Store contains unimported 1.5.5 records in `busbar.import.r0`; refusing to open \
                 over a 1.5.5 dataset so keys, ledger, usage, and audit history are not silently \
                 lost; run `busbar-migrate --store <config.yaml>` to import 1.5.5 records first; \
                 core did not stamp a format manifest or consume 1.5.5 rows",
            ));
        }
        if let Some(bytes) = rows.first().and_then(Option::as_deref) {
            return check_manifest(bytes, store.store().info().dataset);
        }
        let mut b = b"BSCFMT1\0".to_vec();
        b.extend(RECORD_FORMAT.to_le_bytes().repeat(4));
        b.extend(store.store().info().dataset);
        b.extend(1u64.to_le_bytes());
        b.extend(store.writer().1);
        b.extend(1u64.to_le_bytes());
        b.extend([0u8; 8]);
        let cond = [
            (FORMAT_NAMESPACE, key.clone(), None),
            (FORMAT_NAMESPACE, step.clone(), None),
            (RETIRED_FORMAT_NAMESPACE, key.clone(), None),
        ];
        let write = [(FORMAT_NAMESPACE, key.clone(), Some(b.as_slice()))];
        match store.commit_raw(&cond, &write).await {
            Ok(Outcome::Applied) => return Ok(()),
            Ok(Outcome::Conflict) => continue,
            Err(e) => return Err(failed("Store format init failed", &e)),
        }
    }
    Err(busbar_host::errors::Refusal::new(
        9007,
        "Store format admission conflicted after retries",
    ))
}

impl_one! {
    /// Whether `store:` references a `Key::Module` secret binding while a `KindCode::Secret` plugin its custody opens (every `secrets:` entry's) is not yet admitted.
    pub fn needs_secret_bootstrap(images: &[busbar_host::Image], settled: &busbar_config::Settled) -> bool { let (module, settings) = settled.store(); let Some(img) = store_image(images, &module) else { return false; }; let needed = crate::secrets::SecretCustody::module_binding_names(img, &settings); if needed.is_empty() { return false; }; let specs = settled.secrets(); let admitted = |module: &str| crate::secrets::find_secret_image(images, module).is_some(); specs.iter().any(|s| !admitted(&s.module)) || needed.iter().any(|name| !specs.iter().any(|s| s.name == *name) && !admitted(name)) }
}

/// Opens the node's store image from `settled`'s `store:` section, passing `opening` so network store plugins can use connection NEEDs.
pub fn open_with(
    images: &[busbar_host::Image],
    settled: &busbar_config::Settled,
    opening: Option<&busbar_host::needs::Opening>,
) -> Result<Option<Arc<CoreStore>>, busbar_host::errors::Refusal> {
    let (module, settings) = settled.store();
    let Some(image) = store_image(images, &module) else {
        if settled.plugins.store.is_some() {
            let why = format!("store.module `{module}` is not an admitted store");
            return Err(busbar_host::errors::Refusal::new(9007, why));
        }
        crate::pipeline::warn("store: no `store:` is configured; nothing is kept in a store");
        return Ok(None);
    };
    let accept = busbar_host::egress::Accept(settled.accept(&["store"]));
    let recoverable = at_rest_key(settled).is_some()
        || matches!(
            settled.signing_key(),
            Some(busbar_config::Key::Module { .. })
        );
    let (bound_settings, bound_secrets, bound_trust) =
        if crate::secrets::SecretCustody::declares_bindings(image) {
            if let Some(op) = opening.filter(|_| {
                !crate::secrets::SecretCustody::module_binding_names(image, &settings).is_empty()
            }) {
                let custody = crate::secrets::SecretCustody::open(images, settled, op)?;
                custody.bind_config(image, &settings)?
            } else {
                crate::secrets::SecretCustody::bind_static(image, &settings)?
            }
        } else {
            (settings, Vec::new(), std::collections::HashMap::new())
        };
    let held = opening.map(|o| {
        o.clone()
            .reaching(settled.private_reach(&["store"]))
            .holding_all(bound_secrets)
            .trusting(bound_trust)
    });
    let store = Store::open_with(
        image,
        bound_settings.as_bytes(),
        held.as_ref(),
        accept,
        recoverable,
    )?;
    let core = Arc::new(
        CoreStore::new(store)
            .map_err(|e| busbar_host::errors::Refusal::new(9007, format!("store: {e:?}")))?,
    );
    let core_c = Arc::clone(&core);
    std::thread::spawn(move || {
        let rt = busbar_host::rt::current_thread().map_err(|e| {
            busbar_host::errors::Refusal::new(9007, format!("store runtime failed: {e}"))
        })?;
        rt.block_on(admit_format(&core_c))
    })
    .join()
    .map_err(|_| busbar_host::errors::Refusal::new(9007, "store worker panicked"))??;
    Ok(Some(core))
}

pub fn run_sync<T, F, Fut>(store: &Arc<CoreStore>, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(Arc<CoreStore>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, String>>,
{
    let store = Arc::clone(store);
    std::thread::spawn(move || {
        let rt =
            busbar_host::rt::current_thread().map_err(|e| format!("store runtime failed: {e}"))?;
        rt.block_on(f(store))
    })
    .join()
    .map_err(|_| "store worker panicked".to_owned())?
}

/// Reads the persisted principal-namespace receipt head SHA-256 from `store` on a fresh runtime thread.
pub fn read_principal_head(store: &Arc<CoreStore>) -> Result<Option<String>, String> {
    match host_get_sync(store, "busbar.principal-namespace", "receipt", b"head")? {
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| "stored principal receipt head is not valid UTF-8".to_owned()),
        None => Ok(None),
    }
}

/// Reads one host-private record asynchronously on the caller's runtime.
pub async fn host_get(
    store: &CoreStore,
    instance: &str,
    schema: &str,
    key: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    let scope = host_scope(instance)?;
    store
        .get(&scope, schema, key)
        .await
        .map(|v| v.map(|b| b.as_slice().to_vec()))
        .map_err(|e| format!("store read failed: {e:?}"))
}

/// Reads one host-private record synchronously on a fresh runtime thread.
pub fn host_get_sync(
    store: &Arc<CoreStore>,
    instance: &str,
    schema: &str,
    key: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    let (instance, schema, key) = (instance.to_owned(), schema.to_owned(), key.to_vec());
    run_sync(store, move |store| async move {
        host_get(&store, &instance, &schema, &key).await
    })
}

/// Writes one host-private record synchronously on a fresh runtime thread.
pub fn host_put_sync(
    store: &Arc<CoreStore>,
    instance: &str,
    schema: &str,
    key: &[u8],
    value: &[u8],
) -> Result<(), String> {
    let (instance, schema, key, value) = (
        instance.to_owned(),
        schema.to_owned(),
        key.to_vec(),
        value.to_vec(),
    );
    run_sync(store, move |store| async move {
        let scope = host_scope(&instance)?;
        let attempt = store
            .commit_attempt(&[op_write(&scope, &schema, &key, Some(&value))])
            .map_err(|e| format!("store commit build failed: {e:?}"))?;
        match store.redrive(&attempt).await {
            Ok(Outcome::Applied) => Ok(()),
            Ok(Outcome::Conflict) => Err("store write conflicted".to_owned()),
            Err(e) => Err(format!("store write failed: {e:?}")),
        }
    })
}

fn op_cond<'a>(scope: &'a Scope, schema: &'a str, key: &'a [u8], val: Option<&'a [u8]>) -> Op<'a> {
    match val {
        Some(value) => Op::Exact {
            scope,
            schema,
            key,
            value,
        },
        None => Op::Absent { scope, schema, key },
    }
}

fn op_write<'a>(scope: &'a Scope, schema: &'a str, key: &'a [u8], val: Option<&'a [u8]>) -> Op<'a> {
    match val {
        Some(value) => Op::Put {
            scope,
            schema,
            key,
            value,
        },
        None => Op::Delete { scope, schema, key },
    }
}

/// One host-private CAS write: `(instance, schema, key, expected, value)`.
pub type HostCasWrite<'a> = (&'a str, &'a str, &'a [u8], Option<&'a [u8]>, &'a [u8]);
/// One host-private CAS mutation: `(instance, schema, key, expected, value)` (`None` deletes).
pub type HostCasMut<'a> = (
    &'a str,
    &'a str,
    &'a [u8],
    Option<&'a [u8]>,
    Option<&'a [u8]>,
);
/// One read-only host-private CAS precondition: `(instance, schema, key, expected)`.
pub type HostCasGuard<'a> = (&'a str, &'a str, &'a [u8], Option<&'a [u8]>);

fn owned_cas(i: &str, s: &str, k: &[u8], e: Option<&[u8]>, v: Option<&[u8]>) -> OwnedCasOp {
    (
        i.to_owned(),
        s.to_owned(),
        k.to_vec(),
        e.map(<[u8]>::to_vec),
        v.map(<[u8]>::to_vec),
    )
}

/// Atomically CAS-writes one or more host-private records synchronously (`expected: None` requires absent).
pub fn host_cas_batch_sync(
    store: &Arc<CoreStore>,
    writes: &[HostCasWrite<'_>],
) -> Result<bool, String> {
    host_cas_ops_sync(
        store,
        writes
            .iter()
            .map(|&(i, s, k, e, v)| owned_cas(i, s, k, e, Some(v)))
            .collect(),
    )
}

impl_one! {
    /// Atomically CAS-writes `writes` guarded by additional read-only preconditions `guards` synchronously.
    pub fn host_cas_guarded_sync(store: &Arc<CoreStore>, guards: &[HostCasGuard<'_>], writes: &[HostCasWrite<'_>]) -> Result<bool, String> { let gs: Vec<_> = guards.iter().map(|&(i, s, k, e)| (i.to_owned(), s.to_owned(), k.to_vec(), e.map(<[u8]>::to_vec))).collect(); let ws: Vec<_> = writes.iter().map(|&(i, s, k, e, v)| owned_cas(i, s, k, e, Some(v))).collect(); run_sync(store, move |st| async move { let mut ops = Vec::with_capacity(gs.len() + ws.len() * 2); let gsc: Vec<_> = gs.iter().map(|(i, ..)| host_scope(i)).collect::<Result<_, _>>()?; let wsc: Vec<_> = ws.iter().map(|(i, ..)| host_scope(i)).collect::<Result<_, _>>()?; for (sc, (_, schema, key, exp)) in gsc.iter().zip(&gs) { ops.push(op_cond(sc, schema, key, exp.as_deref())); } for (sc, (_, schema, key, exp, val)) in wsc.iter().zip(&ws) { ops.push(op_cond(sc, schema, key, exp.as_deref())); ops.push(op_write(sc, schema, key, val.as_deref())); } Ok(st.commit(&ops).await.map_err(|e| format!("store write: {e:?}"))? == Outcome::Applied) }) }
}

type OwnedCasOp = (String, String, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

impl_one! {
    /// Creates host-private `rows` (key, value) of one instance and schema in one commit; `false`, and none, when any exists.
    pub(crate) async fn host_create_rows(store: &CoreStore, instance: &str, schema: &str, rows: &[(&[u8], &[u8])]) -> Result<bool, String> {
        let (namespace, prefix) = host_scope(instance)?.frame(schema).map_err(|e| format!("scope: {e:?}"))?; let at = |key: &[u8]| [prefix.as_slice(), key].concat();
        let absent: Vec<RawRow<'_>> = rows.iter().map(|&(key, _)| (namespace, at(key), None)).collect(); let writes: Vec<RawRow<'_>> = rows.iter().map(|&(key, value)| (namespace, at(key), Some(value))).collect();
        Ok(store.commit_raw(&absent, &writes).await.map_err(|e| format!("store write: {e:?}"))? == Outcome::Applied)
    }
}

/// Atomically applies one or more host-private CAS puts or deletes asynchronously.
pub async fn host_cas_mut_batch(
    store: &CoreStore,
    muts: &[HostCasMut<'_>],
) -> Result<bool, String> {
    let scopes: Vec<_> = muts
        .iter()
        .map(|&(i, ..)| host_scope(i))
        .collect::<Result<_, _>>()?;
    let mut ops = Vec::with_capacity(muts.len() * 2);
    for (sc, &(_, schema, key, exp, val)) in scopes.iter().zip(muts) {
        ops.push(op_cond(sc, schema, key, exp));
        ops.push(op_write(sc, schema, key, val));
    }
    Ok(store
        .commit(&ops)
        .await
        .map_err(|e| format!("store write: {e:?}"))?
        == Outcome::Applied)
}

impl_one! {
    /// Conditionally writes one host-private record asynchronously (`expected: None` requires absent).
    pub async fn host_cas(store: &CoreStore, instance: &str, schema: &str, key: &[u8], expected: Option<&[u8]>, value: &[u8]) -> Result<bool, String> { host_cas_mut_batch(store, &[(instance, schema, key, expected, Some(value))]).await }
    /// Atomically deletes a host-private record asynchronously if its current bytes equal `expected`.
    pub async fn host_del_if(store: &CoreStore, instance: &str, schema: &str, key: &[u8], expected: &[u8]) -> Result<bool, String> { host_cas_mut_batch(store, &[(instance, schema, key, Some(expected), None)]).await }
    fn host_cas_ops_sync(store: &Arc<CoreStore>, owned: Vec<OwnedCasOp>) -> Result<bool, String> { run_sync(store, move |store| async move { let muts: Vec<HostCasMut<'_>> = owned.iter().map(|(i, s, k, e, v)| (i.as_str(), s.as_str(), k.as_slice(), e.as_deref(), v.as_deref())).collect(); host_cas_mut_batch(&store, &muts).await }) }
}

/// Streams host-private records under `(instance, schema)` strictly after `start_after` asynchronously.
pub async fn host_scan_fold_after<T>(
    store: &CoreStore,
    instance: &str,
    schema: &str,
    start_after: Option<&[u8]>,
    mut state: T,
    mut visit: impl FnMut(&mut T, &[u8], &[u8]) -> Result<(), String>,
) -> Result<T, String> {
    let scope = host_scope(instance)?;
    let mut after: Option<Vec<u8>> = start_after.map(<[u8]>::to_vec);
    loop {
        let page = store
            .scan(&scope, schema, b"", after.as_deref())
            .await
            .map_err(|e| format!("store scan failed: {e:?}"))?;
        for (k, v) in page.rows {
            visit(&mut state, &k, v.as_slice())?;
        }
        let Some(next) = page.next else { break };
        after = Some(next);
    }
    Ok(state)
}

/// Streams all host-private records under `(instance, schema)` asynchronously, folding each row into `state`.
pub async fn host_scan_fold<T>(
    store: &CoreStore,
    instance: &str,
    schema: &str,
    state: T,
    visit: impl FnMut(&mut T, &[u8], &[u8]) -> Result<(), String>,
) -> Result<T, String> {
    host_scan_fold_after(store, instance, schema, None, state, visit).await
}

/// Streams all host-private records under `(instance, schema)` synchronously, folding each row into `state`.
pub fn host_scan_fold_sync<T: Send + 'static>(
    store: &Arc<CoreStore>,
    instance: &str,
    schema: &str,
    state: T,
    visit: impl FnMut(&mut T, &[u8], &[u8]) -> Result<(), String> + Send + 'static,
) -> Result<T, String> {
    let (i, s) = (instance.to_owned(), schema.to_owned());
    run_sync(store, move |st| async move {
        host_scan_fold(&st, &i, &s, state, visit).await
    })
}

/// How [`commit_principal_cas`] predicates and mutates the `("receipt", b"pending")` fence row.
pub enum PendingMode {
    /// Require the pending fence row to be absent (never clears an active pending transition).
    RequireAbsent,
    /// Match the observed pending fence bytes by CAS and delete them if present.
    ClearIfPresent(Option<Vec<u8>>),
}

/// Checks whether a principal transition pending fence marker exists in `store`, returning its bytes.
pub fn check_principal_pending(store: &Arc<CoreStore>) -> Result<Option<Vec<u8>>, String> {
    host_get_sync(store, "busbar.principal-namespace", "receipt", b"pending")
}

impl_one! {
    /// Claims one replay digest in Store asynchronously (optimistic 1-commit fast path) and batches swept expired deletes.
    pub async fn host_claim_replay(store: &CoreStore, digest: [u8; 32], now: u64, until: u64, expired: Vec<([u8; 32], u64)>) -> Result<bool, String> { let val = until.to_be_bytes(); let scope = host_scope("busbar.replay")?; let mut applied = store.commit(&[op_cond(&scope, "replay.v1", &digest, None), op_write(&scope, "replay.v1", &digest, Some(&val))]).await.map_err(|e| format!("store write: {e:?}"))? == Outcome::Applied; if !applied { let prev = host_get(store, "busbar.replay", "replay.v1", &digest).await?; if let Some(ref raw) = prev { let held = <[u8; 8]>::try_from(raw.as_slice()).map(u64::from_be_bytes).unwrap_or(u64::MAX); if held > now { return Ok(false); } } applied = store.commit(&[op_cond(&scope, "replay.v1", &digest, prev.as_deref()), op_write(&scope, "replay.v1", &digest, Some(&val))]).await.map_err(|e| format!("store write: {e:?}"))? == Outcome::Applied; } let exp_rows: Vec<([u8; 32], [u8; 8])> = expired.into_iter().filter(|(o, _)| *o != digest).take(16).map(|(o, e)| (o, e.to_be_bytes())).collect(); if !exp_rows.is_empty() { let mut ops = Vec::with_capacity(exp_rows.len() * 2); for (old, exp_bytes) in &exp_rows { ops.push(op_cond(&scope, "replay.v1", old, Some(exp_bytes.as_slice()))); ops.push(op_write(&scope, "replay.v1", old, None)); } let _ = store.commit(&ops).await; } Ok(applied) }
    /// Deletes the replay rows that lapsed five minutes ago or more, whichever node claimed them; a row renewed meanwhile keeps its batch for the next sweep.
    pub(crate) async fn sweep_replays(store: &CoreStore) -> Result<(), String> { let (scope, said) = (host_scope("busbar.replay")?, |e: StoreError| format!("{e:?}")); let now = store.now().await.map_err(said)?; let mut after: Option<Vec<u8>> = None; loop { let page = store.scan(&scope, "replay.v1", b"", after.as_deref()).await.map_err(said)?; let lapsed: Vec<_> = page.rows.iter().filter(|(_, raw)| <[u8; 8]>::try_from(raw.as_slice()).is_ok_and(|until| u64::from_be_bytes(until).saturating_add(300) <= now)).collect(); for rows in lapsed.chunks(64) { let mut ops = Vec::with_capacity(rows.len() * 2); for (key, raw) in rows { ops.push(op_cond(&scope, "replay.v1", key, Some(raw.as_slice()))); ops.push(op_write(&scope, "replay.v1", key, None)); } store.commit(&ops).await.map_err(said)?; } match page.next { Some(next) => after = Some(next), None => return Ok(()) } } }
}

/// Claims one replay digest in Store synchronously and conditionally deletes swept expired digests only if unrenewed.
pub fn host_claim_replay_sync(
    store: &Arc<CoreStore>,
    digest: [u8; 32],
    now: u64,
    until: u64,
    expired: Vec<([u8; 32], u64)>,
) -> Result<bool, String> {
    run_sync(store, move |st| async move {
        host_claim_replay(&st, digest, now, until, expired).await
    })
}

/// Atomically updates the principal-namespace receipt head with compare-and-swap against `expected_head`,
/// `pending_mode`, and an optional single-use attestation `epoch`.
pub fn commit_principal_cas(
    store: &Arc<CoreStore>,
    expected_head: Option<&str>,
    new_head: &str,
    extra: Vec<(&'static str, &'static [u8], Vec<u8>)>,
    pending_mode: PendingMode,
    consume_epoch: Option<&str>,
) -> Result<(), String> {
    let expected = expected_head.map(|s| s.as_bytes().to_vec());
    let head_bytes = new_head.as_bytes().to_vec();
    let epoch_bytes = consume_epoch.map(|s| s.as_bytes().to_vec());
    run_sync(store, move |store| async move {
        let scope = Scope::host_private("busbar.principal-namespace")
            .map_err(|e| format!("principal scope: {e:?}"))?;
        let mut ops = Vec::with_capacity(6 + extra.len());
        ops.push(op_cond(&scope, "receipt", b"head", expected.as_deref()));
        match &pending_mode {
            PendingMode::RequireAbsent | PendingMode::ClearIfPresent(None) => {
                ops.push(op_cond(&scope, "receipt", b"pending", None));
            }
            PendingMode::ClearIfPresent(Some(prev)) => {
                ops.push(op_cond(&scope, "receipt", b"pending", Some(prev)));
                ops.push(op_write(&scope, "receipt", b"pending", None));
            }
        }
        if let Some(ref ep) = epoch_bytes {
            ops.push(op_cond(&scope, "epoch", ep, None));
            ops.push(op_write(&scope, "epoch", ep, Some(&head_bytes)));
        }
        ops.push(op_write(&scope, "receipt", b"head", Some(&head_bytes)));
        for (schema, key, value) in &extra {
            ops.push(op_write(&scope, schema, key, Some(value)));
        }
        match store.commit(&ops).await {
            Ok(Outcome::Applied) => Ok(()),
            Ok(Outcome::Conflict) => Err(
                "principal transition store conflict: predecessor state changed or attestation epoch already consumed"
                    .to_owned(),
            ),
            Err(e) => Err(format!("store commit failed: {e:?}")),
        }
    })
}

const MAX_RECORD_KEY: usize = 1024;
const MAX_RECORD_VALUE: usize = 64 * 1024;
const MAX_RECORD_OPS: usize = busbar_plugin_sdk::records::commit::MAX_OPS as usize;
const MAX_RECORD_TTL: u64 = 30 * 24 * 3600;
const RECORD_RETRIES: usize = 3;
const LIST_PAGES: usize = 64;

pub use busbar_plugin_sdk::host_side::needs::NeedErr as RecordsDenied;

/// One operation in a plugin-records CAS commit (`caller` scopes to the verified subject; `sealed` uses [`RowSeal`]).
#[derive(Clone, Copy, Debug)]
pub enum RecOp<'a> {
    Absent {
        key: &'a [u8],
        caller: bool,
    },
    Present {
        key: &'a [u8],
        caller: bool,
    },
    Equals {
        key: &'a [u8],
        value: &'a [u8],
        caller: bool,
    },
    Put {
        key: &'a [u8],
        value: &'a [u8],
        ttl_s: u64,
        caller: bool,
        sealed: bool,
    },
    Del {
        key: &'a [u8],
        caller: bool,
    },
}

impl RecOp<'_> {
    fn parts(&self) -> (&[u8], &[u8], bool) {
        match *self {
            Self::Absent { key, caller }
            | Self::Present { key, caller }
            | Self::Del { key, caller } => (key, &[], caller),
            Self::Equals { key, value, caller }
            | Self::Put {
                key, value, caller, ..
            } => (key, value, caller),
        }
    }

    fn predicate(&self) -> bool {
        matches!(
            self,
            Self::Absent { .. } | Self::Present { .. } | Self::Equals { .. }
        )
    }
}

/// Result of a plugin-records CAS commit (`Conflict(idx)` names the first failed precondition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecOutcome {
    Applied,
    Conflict(u32),
}

/// Host-private plugin record storage with TTL clamping, [`RowSeal`] encryption, and CAS commits.
pub struct PluginRecords {
    store: Arc<CoreStore>,
    seal: Option<RowSeal>,
}

crate::opaque_debug!(PluginRecords => "PluginRecords");

fn unavailable<T>(_: T) -> RecordsDenied {
    RecordsDenied::Unavailable
}

pub(crate) fn sized(key: &[u8], value: &[u8]) -> Result<(), RecordsDenied> {
    if key.len() > MAX_RECORD_KEY || value.len() > MAX_RECORD_VALUE {
        return Err(RecordsDenied::Limit);
    }
    Ok(())
}

/// The live record `(sealed, body)` of a stored value at `now`; bytes no owner wrote are a store fault.
fn live(raw: Option<&[u8]>, now: u64) -> Result<Option<(bool, &[u8])>, RecordsDenied> {
    let Some(raw) = raw else { return Ok(None) };
    let (expires_at, sealed, body) = opened(raw).ok_or(RecordsDenied::Unavailable)?;
    Ok((expires_at == 0 || now < expires_at).then_some((sealed, body)))
}

pub(crate) fn expiry(now: u64, ttl_s: u64) -> u64 {
    if ttl_s == 0 {
        0
    } else {
        now.saturating_add(ttl_s.min(MAX_RECORD_TTL))
    }
}

/// One batched `PluginRecords::get_many` item: `(caller, key, sealed)`.
pub type RecordRead<'a> = (Option<&'a [u8; 32]>, &'a [u8], bool);

impl PluginRecords {
    pub fn new(store: Arc<CoreStore>, at_rest_key: Option<&[u8]>) -> Self {
        let seal = at_rest_key.and_then(|key| RowSeal::new(SEALED_LABEL, key));
        Self { store, seal }
    }

    impl_one! {
        /// The live record at `key` (in `caller`'s scope, or the instance's own); `sealed` reads a sealed one.
        pub async fn get(&self, who: (&str, &str), caller: Option<&[u8; 32]>, key: &[u8], sealed: bool) -> Result<Option<SecureVec>, RecordsDenied> { self.get_many(who, &[(caller, key, sealed)]).await?.pop().ok_or(RecordsDenied::Unavailable) }
        /// The expiry and value of every row in `caller`'s scope, expired ones too, with no page limit.
        pub(crate) async fn all(&self, (stamp, name): (&str, &str), caller: &[u8; 32]) -> Result<Vec<(u64, Vec<u8>)>, RecordsDenied> { let scope = Scope::plugin(stamp, name).map_err(unavailable)?; let (at, mut after, mut out) = (plugin_key(Some(caller), &[]), None::<Vec<u8>>, Vec::new()); loop { let page = self.store.scan(&scope, PLUGIN_RECORDS, &at, after.as_deref()).await.map_err(unavailable)?; out.extend(page.rows.iter().filter_map(|(_, raw)| opened(raw.as_slice())).map(|(until, _, value)| (until, value.to_vec()))); match page.next { Some(next) => after = Some(next), None => return Ok(out) } } }
        /// Deletes a few of `rows` that lapsed by `now` (what one commit holds), unless rewritten meanwhile, so they stop standing before the live ones.
        async fn drop_lapsed(&self, scope: &Scope, rows: &[(Vec<u8>, SecureVec)], now: Option<u64>) { let Some(now) = now else { return }; let (mut ops, mut room) = (Vec::new(), self.store.store().commit_out() / 2); for (key, raw) in rows.iter().filter(|(_, raw)| opened(raw.as_slice()).is_some_and(|(until, _, _)| until != 0 && until <= now)).take(16) { let Some(left) = room.checked_sub(raw.as_slice().len() + 2 * key.len()) else { break }; room = left; ops.push(op_cond(scope, PLUGIN_RECORDS, key, Some(raw.as_slice()))); ops.push(op_write(scope, PLUGIN_RECORDS, key, None)); } if !ops.is_empty() { let _ = self.store.commit(&ops).await; } }
        /// One commit of `ops` alone (see `commit_beside`).
        pub async fn commit(&self, who: (&str, &str), caller: Option<&[u8; 32]>, ops: &[RecOp<'_>]) -> Result<RecOutcome, RecordsDenied> { self.commit_beside(who, caller, ops, &[]).await }
        /// Reads multiple live records in one batched `M_READ`, reusing its `observed_at` for TTL checks.
        pub async fn get_many(&self, (stamp, name): (&str, &str), items: &[RecordRead<'_>]) -> Result<Vec<Option<SecureVec>>, RecordsDenied> { if items.is_empty() { return Ok(Vec::new()); } let mut pkeys = Vec::with_capacity(items.len()); for &(caller, key, sealed) in items { sized(key, &[])?; if sealed && self.seal.is_none() { return Err(RecordsDenied::Denied); } pkeys.push(plugin_key(caller, key)); } let scope = Scope::plugin(stamp, name).map_err(unavailable)?; let reads: Vec<(&Scope, &str, &[u8])> = pkeys.iter().map(|k| (&scope, PLUGIN_RECORDS, k.as_slice())).collect(); let (now, raws) = self.store.read_at(&reads).await.map_err(unavailable)?; let mut out = Vec::with_capacity(items.len()); for (raw, &(caller, key, sealed)) in raws.into_iter().zip(items) { let Some((was_sealed, body)) = live(raw.as_deref(), now)? else { out.push(None); continue; }; if was_sealed != sealed { return Err(RecordsDenied::Invalid); } let val = if sealed { let seal = self.seal.as_ref().ok_or(RecordsDenied::Denied)?; let expires_at = opened(raw.as_deref().unwrap_or_default()).map_or(0, |(a, _, _)| a); let binding = plugin_binding(stamp, name, caller, key, expires_at).ok_or(RecordsDenied::Limit)?; seal.open(&binding, body).ok_or(RecordsDenied::Unavailable)? } else { SecureVec::from(body) }; out.push(Some(val)); } Ok(out) }
    }

    /// Lists live plaintext records under `prefix` in key order (errors `Invalid` on sealed rows).
    pub async fn list(
        &self,
        (stamp, name): (&str, &str),
        caller: Option<&[u8; 32]>,
        prefix: &[u8],
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, SecureVec)>, RecordsDenied> {
        sized(prefix, &[])?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut hits = Vec::new();
        if limit == 0 {
            return Ok(hits);
        }
        let scope = Scope::plugin(stamp, name).map_err(unavailable)?;
        let at = plugin_key(caller, prefix);
        let skip = at.len() - prefix.len();
        let mut after: Option<Vec<u8>> = None;
        let mut now_cache: Option<u64> = None;
        for _ in 0..LIST_PAGES {
            let page = self
                .store
                .scan(&scope, PLUGIN_RECORDS, &at, after.as_deref())
                .await
                .map_err(unavailable)?;
            for (stored, raw) in &page.rows {
                let (expires_at, was_sealed, value) =
                    opened(raw.as_slice()).ok_or(RecordsDenied::Unavailable)?;
                if expires_at != 0 {
                    let now = match now_cache {
                        Some(t) => t,
                        None => {
                            let t = self.store.now().await.map_err(unavailable)?;
                            now_cache = Some(t);
                            t
                        }
                    };
                    if now >= expires_at {
                        continue;
                    }
                }
                if was_sealed {
                    return Err(RecordsDenied::Invalid);
                }
                let own = stored.get(skip..).ok_or(RecordsDenied::Unavailable)?;
                hits.push((own.to_vec(), value.into()));
                if hits.len() == limit {
                    return Ok(hits);
                }
            }
            self.drop_lapsed(&scope, &page.rows, now_cache).await;
            match page.next {
                Some(next) => after = Some(next),
                None => return Ok(hits),
            }
        }
        Err(RecordsDenied::Limit)
    }

    /// A PUT (unconditional) or a DELETE.
    pub async fn write(
        &self,
        who: (&str, &str),
        caller: Option<&[u8; 32]>,
        key: &[u8],
        value: Option<(&[u8], u64, bool)>,
    ) -> Result<(), RecordsDenied> {
        let has_caller = caller.is_some();
        let op = match value {
            Some((value, ttl_s, sealed)) => RecOp::Put {
                key,
                value,
                ttl_s,
                caller: has_caller,
                sealed,
            },
            None => RecOp::Del {
                key,
                caller: has_caller,
            },
        };
        match self.commit(who, caller, &[op]).await? {
            RecOutcome::Applied => Ok(()),
            RecOutcome::Conflict(_) => Err(RecordsDenied::Unavailable),
        }
    }

    /// A CLAIM: `value` written at `key` only when no live record is there; whether it won.
    pub async fn claim(
        &self,
        who: (&str, &str),
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
        sealed: bool,
    ) -> Result<bool, RecordsDenied> {
        if sealed && self.seal.is_none() {
            return Err(RecordsDenied::Denied);
        }
        let ops = [
            RecOp::Absent { key, caller: false },
            RecOp::Put {
                key,
                value,
                ttl_s,
                caller: false,
                sealed,
            },
        ];
        Ok(self.commit(who, None, &ops).await? == RecOutcome::Applied)
    }

    /// Evaluates predicates against one read at store clock and CAS-applies writes atomically (with conflict retry),
    /// the rows of `beside` with them: each a `plugin_key` and its envelope, or `None` to delete it.
    pub(crate) async fn commit_beside(
        &self,
        (stamp, name): (&str, &str),
        caller: Option<&[u8; 32]>,
        ops: &[RecOp<'_>],
        beside: &[(Vec<u8>, Option<SecureVec>)],
    ) -> Result<RecOutcome, RecordsDenied> {
        if ops.is_empty() || ops.len() > MAX_RECORD_OPS {
            return Err(RecordsDenied::Invalid);
        }
        let mut keys: Vec<Vec<u8>> = Vec::with_capacity(ops.len());
        for op in ops {
            let (key, value, in_caller) = op.parts();
            sized(key, value)?;
            let scope = match (in_caller, caller) {
                (true, None) => return Err(RecordsDenied::Invalid),
                (true, Some(scope)) => Some(scope),
                (false, _) => None,
            };
            keys.push(plugin_key(scope, key));
        }
        for (i, op) in ops.iter().enumerate() {
            let dup = keys
                .iter()
                .take(i)
                .zip(ops)
                .any(|(k, o)| !o.predicate() && *k == keys[i]);
            if !op.predicate() && dup {
                return Err(RecordsDenied::Invalid);
            }
        }
        let scope = Scope::plugin(stamp, name).map_err(unavailable)?;
        let mut seen: Vec<&[u8]> = Vec::new();
        for (op, key) in ops.iter().zip(&keys) {
            if op.predicate() && !seen.contains(&key.as_slice()) {
                seen.push(key);
            }
        }
        let writes = ops.iter().any(|op| !op.predicate());
        for _ in 0..=RECORD_RETRIES {
            let reads: Vec<(&Scope, &str, &[u8])> =
                seen.iter().map(|k| (&scope, PLUGIN_RECORDS, *k)).collect();
            let (now, observed) = if reads.is_empty() {
                let needs_clock = ops
                    .iter()
                    .any(|op| matches!(op, RecOp::Put { ttl_s, .. } if *ttl_s > 0));
                let now = if needs_clock {
                    self.store.now().await.map_err(unavailable)?
                } else {
                    0
                };
                (now, Vec::new())
            } else {
                self.store.read_at(&reads).await.map_err(unavailable)?
            };
            for (i, (op, key)) in ops.iter().zip(&keys).enumerate() {
                if !op.predicate() {
                    continue;
                }
                let at = seen.iter().position(|k| *k == key.as_slice()).unwrap_or(0);
                let raw = observed.get(at).and_then(Option::as_deref);
                let record = live(raw, now)?;
                let holds = match *op {
                    RecOp::Absent { .. } => record.is_none(),
                    RecOp::Present { .. } => record.is_some(),
                    RecOp::Equals { value, .. } => match record {
                        Some((true, _)) => return Err(RecordsDenied::Invalid),
                        Some((false, held)) => held == value,
                        None => false,
                    },
                    _ => true,
                };
                if !holds {
                    return Ok(RecOutcome::Conflict(u32::try_from(i).unwrap_or(u32::MAX)));
                }
            }
            if !writes {
                return Ok(RecOutcome::Applied);
            }
            let mut stored: Vec<Option<SecureVec>> = Vec::with_capacity(ops.len());
            for op in ops {
                stored.push(match *op {
                    RecOp::Put {
                        key: own,
                        value,
                        ttl_s,
                        caller: in_caller,
                        sealed,
                    } => {
                        let expires_at = expiry(now, ttl_s);
                        Some(if sealed {
                            let seal = self.seal.as_ref().ok_or(RecordsDenied::Denied)?;
                            let scope = if in_caller { caller } else { None };
                            let binding = plugin_binding(stamp, name, scope, own, expires_at)
                                .ok_or(RecordsDenied::Limit)?;
                            let body = seal
                                .seal(&binding, value)
                                .ok_or(RecordsDenied::Unavailable)?;
                            sealed_envelope(expires_at, &body)
                        } else {
                            envelope(expires_at, value)
                        })
                    }
                    _ => None,
                });
            }
            let mut native: Vec<Op<'_>> = Vec::with_capacity(seen.len() + ops.len());
            for (key, raw) in seen.iter().zip(&observed) {
                native.push(op_cond(&scope, PLUGIN_RECORDS, key, raw.as_deref()));
            }
            for ((op, key), value) in ops.iter().zip(&keys).zip(&stored) {
                match (op, value) {
                    (RecOp::Put { .. }, Some(value)) => {
                        native.push(op_write(&scope, PLUGIN_RECORDS, key, Some(value)));
                    }
                    (RecOp::Del { .. }, _) => {
                        native.push(op_write(&scope, PLUGIN_RECORDS, key, None));
                    }
                    _ => {}
                }
            }
            for (key, value) in beside {
                native.push(op_write(&scope, PLUGIN_RECORDS, key, value.as_deref()));
            }
            if self.store.commit(&native).await.map_err(unavailable)? == Outcome::Applied {
                return Ok(RecOutcome::Applied);
            }
        }
        // Writers kept changing what this commit judged: it applied nothing.
        Err(RecordsDenied::Unavailable)
    }
}

/// The ops of a COMMIT's nested records (the SDK's reader), in order; `Err` for any the reader refuses.
pub fn commit_ops(raw: &[u8]) -> Result<Vec<RecOp<'_>>, RecordsDenied> {
    use busbar_plugin_sdk::host_side::codec::plane::walk::{read_commit_ops, CommitOpRead as R};
    let mut ops = Vec::new();
    read_commit_ops(raw, MAX_RECORD_KEY, &mut |op| {
        ops.push(match op {
            R::Absent { key, caller } => RecOp::Absent { key, caller },
            R::Present { key, caller } => RecOp::Present { key, caller },
            R::Equals { key, value, caller } => RecOp::Equals { key, value, caller },
            R::Put {
                key,
                value,
                ttl_s,
                caller,
            } => RecOp::Put {
                key,
                value,
                ttl_s,
                caller,
                sealed: false,
            },
            R::Del { key, caller } => RecOp::Del { key, caller },
        });
    })
    .map_err(|_| RecordsDenied::Invalid)?;
    Ok(ops)
}

use busbar_host::needs::{Answer, Records as NeedRecords};

impl NeedRecords for PluginRecords {
    fn get<'a>(
        &'a self,
        p: &'a str,
        n: &'a str,
        k: &'a [u8],
        s: bool,
    ) -> Answer<'a, Option<SecureVec>> {
        Box::pin(Self::get(self, (p, n), None, k, s))
    }

    fn put<'a>(
        &'a self,
        p: &'a str,
        n: &'a str,
        k: &'a [u8],
        v: &'a [u8],
        ttl: u64,
        s: bool,
    ) -> Answer<'a, ()> {
        Box::pin(self.write((p, n), None, k, Some((v, ttl, s))))
    }

    fn delete<'a>(&'a self, p: &'a str, n: &'a str, k: &'a [u8]) -> Answer<'a, ()> {
        Box::pin(self.write((p, n), None, k, None))
    }

    fn claim<'a>(
        &'a self,
        p: &'a str,
        n: &'a str,
        k: &'a [u8],
        v: &'a [u8],
        ttl: u64,
        s: bool,
    ) -> Answer<'a, bool> {
        Box::pin(Self::claim(self, (p, n), k, v, ttl, s))
    }

    fn list<'a>(
        &'a self,
        p: &'a str,
        n: &'a str,
        pref: &'a [u8],
        lim: u32,
    ) -> Answer<'a, Vec<(Vec<u8>, SecureVec)>> {
        Box::pin(Self::list(self, (p, n), None, pref, lim))
    }

    fn commit<'a>(&'a self, p: &'a str, n: &'a str, raw: &'a [u8]) -> Answer<'a, (bool, u32)> {
        Box::pin(async move {
            let ops = commit_ops(raw)?;
            Ok(match Self::commit(self, (p, n), None, &ops).await? {
                RecOutcome::Applied => (true, 0),
                RecOutcome::Conflict(failed) => (false, failed),
            })
        })
    }
}

/// Boot-opened client transport, store, NEEDs `Opening` bundle, and optional directory `HoldSet`.
pub type Opened = (
    (
        std::borrow::Cow<'static, str>,
        Arc<busbar_host::kinds::Transport>,
    ),
    Option<Arc<CoreStore>>,
    busbar_host::needs::Opening,
    Option<Arc<crate::directory::HoldSet>>,
);

/// Opens the boot client transport, store, and shared NEEDs [`busbar_host::needs::Opening`] before plugins open.
pub fn opening(
    images: &[busbar_host::Image],
    settled: &busbar_config::Settled,
) -> Result<Opened, busbar_host::errors::Refusal> {
    opening_with(images, settled, None)
}

/// Like [`opening`], reusing `preopened` store when provided (e.g., `initialize-fresh-and-serve`).
pub fn opening_with(
    images: &[busbar_host::Image],
    settled: &busbar_config::Settled,
    preopened: Option<Arc<CoreStore>>,
) -> Result<Opened, busbar_host::errors::Refusal> {
    let image = busbar_host::carriers::supplier(images, "listen")?;
    let transport = Arc::new(busbar_host::kinds::Transport::open(image, "listen")?);
    let outbound = Arc::new(settled.outbound.clone());
    let bootstrap =
        busbar_host::needs::Opening::new(Arc::clone(&transport), Arc::clone(&outbound), None);
    let store = match preopened {
        Some(existing) => Some(existing),
        None => open_with(images, settled, Some(&bootstrap))?,
    };
    let records = store.as_ref().map(|store| {
        let key = at_rest_key(settled);
        Arc::new(PluginRecords::new(Arc::clone(store), key.as_deref()))
            as Arc<dyn busbar_host::needs::Records>
    });
    let mut opening = busbar_host::needs::Opening::new(Arc::clone(&transport), outbound, records);
    let mut holds_out = None;
    let prov = settled.provisioning();
    if let Some(store) = store.as_ref() {
        let persisted = crate::directory::hydrate_holds(store).map_err(|why| {
            busbar_host::errors::Refusal::new(
                9007,
                format!("directory holds hydration failed: {why}"),
            )
        })?;
        let holds = Arc::new(crate::directory::HoldSet::default());
        if !persisted.is_empty() {
            holds.replace(persisted);
        }
        holds_out = Some(Arc::clone(&holds));
        if !prov.is_empty() {
            let policies = prov
                .into_iter()
                .map(|p| {
                    (
                        p.instance.into_boxed_str(),
                        crate::directory::ProvisioningPolicy {
                            max_subjects: p.max_subjects,
                            max_groups: p.max_groups,
                            guard_max_deprovisions: p.guard_max_deprovisions,
                            guard_window_s: p.guard_window_s,
                        },
                    )
                })
                .collect();
            let dir = Arc::new(crate::directory::EngineDirectory::new(
                Arc::clone(store),
                policies,
                holds,
            ));
            opening = opening.directing(Some(dir));
        }
    }
    Ok(((image.alias.clone(), transport), store, opening, holds_out))
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod store_tests;
