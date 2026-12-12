// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's IAM Provisioning Directory (IF §12.29) behind DIRECTORY NEEDs, plus CA-5 `HoldSet`.
//!
//! Each provisioned identity provider owns a host-private partition (`busbar.dir.v1`) keyed by
//! `S‖id` (subject), `G‖id` (group), `I‖kind‖name_len‖name‖value` (unique index),
//! `M‖gid_len‖gid‖mid` (group membership), `C‖kind` (total count), `A` (active subjects),
//! `N‖gid` (group member count), and `W` (mass-deprovision guard window).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use busbar_host::needs::{Answer, Directory};
use busbar_plugin_sdk::host_side::needs::{DirNeed, NeedErr, NeedOut};
use busbar_plugin_sdk::host_side::Caller;
use busbar_plugin_sdk::need::dir;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer as _};

use crate::store::{CoreStore, Op, Outcome, Scope, StoreError};

const DIR_SCHEMA: &str = "busbar.dir.v1";
const MAX_ATTEMPTS: usize = 4;
const DEFAULT_MAX_SUBJECTS: u64 = 100_000;
const DEFAULT_MAX_GROUPS: u64 = 10_000;

/// Per-instance provisioning policy parsed from `identity-providers.<name>.provisioning`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisioningPolicy {
    pub max_subjects: u64,
    pub max_groups: u64,
    pub guard_max_deprovisions: u64,
    pub guard_window_s: u64,
}

impl Default for ProvisioningPolicy {
    fn default() -> Self {
        Self {
            max_subjects: DEFAULT_MAX_SUBJECTS,
            max_groups: DEFAULT_MAX_GROUPS,
            guard_max_deprovisions: 0,
            guard_window_s: 3600,
        }
    }
}

/// Lock-free hot-path CA-5 hold set: 1 Acquire atomic load when empty.
#[derive(Debug, Default)]
pub struct HoldSet {
    len: AtomicU32,
    set: ArcSwap<HashSet<Box<str>>>,
    write: Mutex<()>,
}

impl HoldSet {
    /// Returns `true` when `(provider, subject)` is currently held/deprovisioned.
    pub fn holds(&self, provider: &str, subject: &str) -> bool {
        self.len.load(Ordering::Acquire) != 0
            && self.set.load().contains(&*format!("{provider}\0{subject}"))
    }

    fn write_with(&self, f: impl FnOnce(&mut HashSet<Box<str>>) -> bool) {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = (**self.set.load()).clone();
        if f(&mut next) {
            let count = u32::try_from(next.len()).unwrap_or(u32::MAX);
            self.set.store(Arc::new(next));
            self.len.store(count, Ordering::Release);
        }
    }

    /// Replaces the entire hold set atomically.
    pub fn replace(&self, items: HashSet<Box<str>>) {
        let _g = self.write.lock().unwrap_or_else(PoisonError::into_inner);
        let count = u32::try_from(items.len()).unwrap_or(u32::MAX);
        self.set.store(Arc::new(items));
        self.len.store(count, Ordering::Release);
    }

    /// Inserts `(provider, subject)` into the hold set.
    pub fn hold(&self, provider: &str, subject: &str) {
        self.write_with(|s| s.insert(format!("{provider}\0{subject}").into()));
    }

    /// Releases `(provider, subject)` from the hold set.
    pub fn release(&self, provider: &str, subject: &str) {
        if self.len.load(Ordering::Acquire) != 0 {
            self.write_with(|s| s.remove(&*format!("{provider}\0{subject}")));
        }
    }
}

/// Host-side IAM Provisioning Directory backed by `CoreStore`.
pub struct EngineDirectory {
    store: Arc<CoreStore>,
    policies: HashMap<Box<str>, ProvisioningPolicy>,
    holds: Arc<HoldSet>,
}

struct CreateArgs<'a> {
    kind: u32,
    state: u32,
    document: &'a [u8],
    indexes: Records<'a>,
}

struct ApplyArgs<'a> {
    kind: u32,
    id: &'a str,
    expected_version: u64,
    apply: u32,
    state: u32,
    document: &'a [u8],
    indexes: Records<'a>,
    members: Records<'a>,
}

impl EngineDirectory {
    pub fn new(
        store: Arc<CoreStore>,
        policies: HashMap<Box<str>, ProvisioningPolicy>,
        holds: Arc<HoldSet>,
    ) -> Self {
        Self {
            store,
            policies,
            holds,
        }
    }

    pub fn holds(&self) -> &Arc<HoldSet> {
        &self.holds
    }

    fn policy_for(&self, instance: &str) -> Option<&ProvisioningPolicy> {
        self.policies.get(instance)
    }
}

impl Directory for EngineDirectory {
    fn apply<'a, 'b>(
        &'a self,
        cx: &'a Caller<'_>,
        need: DirNeed<'a>,
        res: &'a mut NeedOut<'b>,
    ) -> Answer<'a, ()> {
        let plugin = cx.plugin.to_owned();
        let name = cx.name.to_owned();
        Box::pin(async move { self.run(&plugin, &name, need, res).await })
    }
}

fn dir_scope(plugin: &str, name: &str) -> Result<Scope, NeedErr> {
    let digest = busbar_crypto::sha256_parts(&[
        b"busbar.dir.v1\0".as_slice(),
        plugin.as_bytes(),
        b"\0".as_slice(),
        name.as_bytes(),
    ]);
    let mut label = String::with_capacity(32);
    for b in digest.get(..16).unwrap_or_default() {
        use std::fmt::Write as _;
        let _ = write!(label, "{b:02x}");
    }
    Scope::host_private(&label).map_err(|_| NeedErr::Invalid)
}

fn facts_bytes(state: u32, more: u32, active: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&state.to_ne_bytes());
    out[4..8].copy_from_slice(&more.to_ne_bytes());
    out[8..16].copy_from_slice(&active.to_ne_bytes());
    out
}

fn map_store_err(err: StoreError) -> NeedErr {
    match err {
        StoreError::Unavailable(_) | StoreError::Busy => NeedErr::Unavailable,
        StoreError::Refused(_) | StoreError::Corrupt | StoreError::Invalid => NeedErr::Invalid,
    }
}

fn entity_key(kind: u32, id: &str) -> Option<Vec<u8>> {
    let tag = match kind {
        dir::SUBJECT => b'S',
        dir::GROUP => b'G',
        _ => return None,
    };
    let mut out = Vec::with_capacity(1 + id.len());
    out.push(tag);
    out.extend_from_slice(id.as_bytes());
    Some(out)
}

fn index_key(kind: u32, name: &str, value: &[u8]) -> Option<Vec<u8>> {
    let k = u8::try_from(kind).ok()?;
    let nlen = u16::try_from(name.len()).ok()?;
    let mut out = Vec::with_capacity(4 + name.len() + value.len());
    out.push(b'I');
    out.push(k);
    out.extend_from_slice(&nlen.to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(value);
    Some(out)
}

fn member_key(gid: &str, mid: &str) -> Option<Vec<u8>> {
    let glen = u16::try_from(gid.len()).ok()?;
    let mut out = Vec::with_capacity(3 + gid.len() + mid.len());
    out.push(b'M');
    out.extend_from_slice(&glen.to_be_bytes());
    out.extend_from_slice(gid.as_bytes());
    out.extend_from_slice(mid.as_bytes());
    Some(out)
}

fn count_key(kind: u32) -> [u8; 2] {
    [b'C', u8::try_from(kind).unwrap_or(0)]
}

fn active_key() -> [u8; 1] {
    *b"A"
}

fn read_u64(raw: Option<&[u8]>) -> u64 {
    raw.and_then(|b| b.get(..8))
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map_or(0, u64::from_be_bytes)
}

struct Entry {
    version: u64,
    state: u32,
    indexes: Vec<(String, Vec<u8>)>,
    document: Vec<u8>,
}

fn encode_entry(entry: &Entry) -> Option<Vec<u8>> {
    let count = u32::try_from(entry.indexes.len()).ok()?;
    let mut out = Vec::with_capacity(16 + entry.document.len());
    out.extend_from_slice(&entry.version.to_be_bytes());
    out.extend_from_slice(&entry.state.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for (name, value) in &entry.indexes {
        let nlen = u32::try_from(name.len()).ok()?;
        let vlen = u32::try_from(value.len()).ok()?;
        out.extend_from_slice(&nlen.to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&vlen.to_be_bytes());
        out.extend_from_slice(value);
    }
    out.extend_from_slice(&entry.document);
    Some(out)
}

fn decode_entry(raw: &[u8]) -> Option<Entry> {
    let version = u64::from_be_bytes(raw.get(0..8)?.try_into().ok()?);
    let state = u32::from_be_bytes(raw.get(8..12)?.try_into().ok()?);
    let count = usize::try_from(u32::from_be_bytes(raw.get(12..16)?.try_into().ok()?)).ok()?;
    let mut at = 16usize;
    let mut indexes = Vec::with_capacity(count.min(dir::MAX_INDEXES as usize));
    for _ in 0..count {
        let nlen =
            usize::try_from(u32::from_be_bytes(raw.get(at..at + 4)?.try_into().ok()?)).ok()?;
        at += 4;
        let name = std::str::from_utf8(raw.get(at..at + nlen)?)
            .ok()?
            .to_owned();
        at += nlen;
        let vlen =
            usize::try_from(u32::from_be_bytes(raw.get(at..at + 4)?.try_into().ok()?)).ok()?;
        at += 4;
        let value = raw.get(at..at + vlen)?.to_vec();
        at += vlen;
        indexes.push((name, value));
    }
    let document = raw.get(at..)?.to_vec();
    Some(Entry {
        version,
        state,
        indexes,
        document,
    })
}

fn parse_indexes(records: Records<'_>) -> Result<Vec<(String, Vec<u8>)>, NeedErr> {
    let mut out = Vec::new();
    for rec in records.flatten() {
        if rec.tag == g::PAIR {
            let (name, value) = rec.pair().map_err(|_| NeedErr::Invalid)?;
            out.push((name.to_owned(), value.to_vec()));
        }
    }
    Ok(out)
}

fn write_domain(res: &mut NeedOut<'_>, code: u32, b: u64, facts: [u8; 16]) -> Result<(), NeedErr> {
    res.set(u64::from(code), b);
    res.put1(&facts)
}

fn mint_id() -> Result<String, NeedErr> {
    let bytes = busbar_crypto::random::<16>().map_err(|_| NeedErr::Unavailable)?;
    let mut id = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(id, "{b:02x}");
    }
    Ok(id)
}

impl EngineDirectory {
    async fn run(
        &self,
        plugin: &str,
        instance: &str,
        need: DirNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let Some(policy) = self.policy_for(instance) else {
            return Err(NeedErr::Denied);
        };
        let scope = dir_scope(plugin, instance)?;
        match need {
            DirNeed::Get { kind, id } => self.op_get(&scope, kind, id, res).await,
            DirNeed::Lookup { kind, index, value } => {
                self.op_lookup(&scope, kind, index, value, res).await
            }
            DirNeed::Scan {
                kind,
                scope: group_scope,
                after,
                limit,
            } => {
                self.op_scan(&scope, kind, group_scope, after, limit, res)
                    .await
            }
            DirNeed::Count {
                kind,
                scope: group_scope,
            } => self.op_count(&scope, kind, group_scope, res).await,
            DirNeed::Create {
                kind,
                state,
                pull: _,
                document,
                indexes,
            } => {
                self.op_create(
                    &scope,
                    instance,
                    policy,
                    CreateArgs {
                        kind,
                        state,
                        document,
                        indexes,
                    },
                    res,
                )
                .await
            }
            DirNeed::Apply {
                kind,
                id,
                expected_version,
                apply,
                state,
                document,
                indexes,
                members,
            } => {
                self.op_apply(
                    &scope,
                    instance,
                    ApplyArgs {
                        kind,
                        id,
                        expected_version,
                        apply,
                        state,
                        document,
                        indexes,
                        members,
                    },
                    res,
                )
                .await
            }
            DirNeed::Delete {
                kind,
                id,
                expected_version,
            } => {
                self.op_delete(&scope, instance, kind, id, expected_version, res)
                    .await
            }
        }
    }

    async fn op_get(
        &self,
        scope: &Scope,
        kind: u32,
        id: &str,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let key = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let Some(raw) = self
            .store
            .get(scope, DIR_SCHEMA, &key)
            .await
            .map_err(map_store_err)?
        else {
            return write_domain(res, dir::NOT_FOUND, 0, facts_bytes(0, 0, 0));
        };
        let entry = decode_entry(raw.as_slice()).ok_or(NeedErr::Invalid)?;
        res.set(u64::from(dir::OK), entry.version);
        res.put0(&entry.document)?;
        res.put1(&facts_bytes(entry.state, 0, 0))
    }

    async fn op_lookup(
        &self,
        scope: &Scope,
        kind: u32,
        index: &str,
        value: &[u8],
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let ikey = index_key(kind, index, value).ok_or(NeedErr::Invalid)?;
        let Some(id_bytes) = self
            .store
            .get(scope, DIR_SCHEMA, &ikey)
            .await
            .map_err(map_store_err)?
        else {
            return write_domain(res, dir::NOT_FOUND, 0, facts_bytes(0, 0, 0));
        };
        let id = std::str::from_utf8(id_bytes.as_slice()).map_err(|_| NeedErr::Invalid)?;
        let ekey = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let version = self
            .store
            .get(scope, DIR_SCHEMA, &ekey)
            .await
            .map_err(map_store_err)?
            .and_then(|raw| decode_entry(raw.as_slice()))
            .map_or(0, |e| e.version);
        res.set(u64::from(dir::OK), version);
        res.put0(id.as_bytes())?;
        res.put1(&facts_bytes(0, 0, 0))
    }

    async fn op_scan(
        &self,
        scope: &Scope,
        kind: u32,
        group_scope: &str,
        after: &str,
        limit: u32,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let cap = usize::try_from(limit.min(dir::MAX_SCAN)).unwrap_or(0);
        let (prefix, start_after) = match kind {
            dir::SUBJECT => {
                let p = vec![b'S'];
                let a = (!after.is_empty())
                    .then(|| entity_key(kind, after))
                    .flatten();
                (p, a)
            }
            dir::GROUP => {
                let p = vec![b'G'];
                let a = (!after.is_empty())
                    .then(|| entity_key(kind, after))
                    .flatten();
                (p, a)
            }
            dir::MEMBER => {
                let glen = u16::try_from(group_scope.len()).map_err(|_| NeedErr::Invalid)?;
                let mut p = Vec::with_capacity(3 + group_scope.len());
                p.push(b'M');
                p.extend_from_slice(&glen.to_be_bytes());
                p.extend_from_slice(group_scope.as_bytes());
                let a = (!after.is_empty())
                    .then(|| member_key(group_scope, after))
                    .flatten();
                (p, a)
            }
            _ => return Err(NeedErr::Invalid),
        };
        let page = self
            .store
            .scan(scope, DIR_SCHEMA, &prefix, start_after.as_deref())
            .await
            .map_err(map_store_err)?;
        let more = u32::from(page.rows.len() > cap || page.next.is_some());
        let mut reply = Reply::new();
        let mut written = 0u64;
        for (key, raw) in page.rows.into_iter().take(cap) {
            let Some(id_bytes) = key.strip_prefix(prefix.as_slice()) else {
                continue;
            };
            let id = std::str::from_utf8(id_bytes).map_err(|_| NeedErr::Invalid)?;
            reply.put_text(dir::ID, id).map_err(|_| NeedErr::Limit)?;
            if kind != dir::MEMBER {
                if let Some(entry) = decode_entry(raw.as_slice()) {
                    reply
                        .put(dir::DOC, &entry.document)
                        .map_err(|_| NeedErr::Limit)?;
                }
            }
            written += 1;
        }
        res.set(u64::from(dir::OK), written);
        res.put0(reply.as_bytes())?;
        res.put1(&facts_bytes(0, more, 0))
    }

    async fn op_count(
        &self,
        scope: &Scope,
        kind: u32,
        group_scope: &str,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let (total, active) = match kind {
            dir::SUBJECT => {
                let c = self
                    .store
                    .get(scope, DIR_SCHEMA, &count_key(kind))
                    .await
                    .map_err(map_store_err)?;
                let a = self
                    .store
                    .get(scope, DIR_SCHEMA, &active_key())
                    .await
                    .map_err(map_store_err)?;
                (read_u64(c.as_deref()), read_u64(a.as_deref()))
            }
            dir::GROUP => {
                let c = self
                    .store
                    .get(scope, DIR_SCHEMA, &count_key(kind))
                    .await
                    .map_err(map_store_err)?;
                (read_u64(c.as_deref()), 0)
            }
            dir::MEMBER => {
                let mut nkey = Vec::with_capacity(1 + group_scope.len());
                nkey.push(b'N');
                nkey.extend_from_slice(group_scope.as_bytes());
                let c = self
                    .store
                    .get(scope, DIR_SCHEMA, &nkey)
                    .await
                    .map_err(map_store_err)?;
                (read_u64(c.as_deref()), 0)
            }
            _ => return Err(NeedErr::Invalid),
        };
        res.set(u64::from(dir::OK), total);
        res.put1(&facts_bytes(0, 0, active))
    }

    async fn op_create(
        &self,
        scope: &Scope,
        instance: &str,
        policy: &ProvisioningPolicy,
        args: CreateArgs<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let CreateArgs {
            kind,
            state,
            document,
            indexes,
        } = args;
        let idxs = parse_indexes(indexes)?;
        let cap = match kind {
            dir::SUBJECT => policy.max_subjects,
            dir::GROUP => policy.max_groups,
            _ => return Err(NeedErr::Invalid),
        };
        let state = if kind == dir::SUBJECT && state == 0 {
            dir::STATE_ACTIVE
        } else {
            state
        };
        let id = mint_id()?;
        let ekey = entity_key(kind, &id).ok_or(NeedErr::Invalid)?;
        let entry = Entry {
            version: 1,
            state,
            indexes: idxs.clone(),
            document: document.to_vec(),
        };
        let encoded = encode_entry(&entry).ok_or(NeedErr::Invalid)?;
        let ckey = count_key(kind);
        let akey = active_key();
        for _ in 0..MAX_ATTEMPTS {
            let cur_count_raw = self
                .store
                .get(scope, DIR_SCHEMA, &ckey)
                .await
                .map_err(map_store_err)?;
            let cur_count = read_u64(cur_count_raw.as_deref());
            if cur_count >= cap {
                return write_domain(res, dir::TOO_MANY, 0, facts_bytes(0, 0, 0));
            }
            let mut ikeys = Vec::with_capacity(idxs.len());
            for (pos, (name, value)) in idxs.iter().enumerate() {
                let ikey = index_key(kind, name, value).ok_or(NeedErr::Invalid)?;
                if self
                    .store
                    .get(scope, DIR_SCHEMA, &ikey)
                    .await
                    .map_err(map_store_err)?
                    .is_some()
                {
                    let code = u64::from(dir::CONFLICT) | ((pos as u64) << 32);
                    res.set(code, 0);
                    return res.put1(&facts_bytes(0, 0, 0));
                }
                ikeys.push(ikey);
            }
            let cur_active_raw = if kind == dir::SUBJECT && state == dir::STATE_ACTIVE {
                self.store
                    .get(scope, DIR_SCHEMA, &akey)
                    .await
                    .map_err(map_store_err)?
            } else {
                None
            };
            let next_count = (cur_count + 1).to_be_bytes();
            let next_active = (read_u64(cur_active_raw.as_deref()) + 1).to_be_bytes();
            let mut ops: Vec<Op<'_>> = Vec::with_capacity(4 + ikeys.len() * 2);
            ops.push(Op::Absent {
                scope,
                schema: DIR_SCHEMA,
                key: &ekey,
            });
            ops.push(match cur_count_raw.as_deref() {
                Some(raw) => Op::Exact {
                    scope,
                    schema: DIR_SCHEMA,
                    key: &ckey,
                    value: raw,
                },
                None => Op::Absent {
                    scope,
                    schema: DIR_SCHEMA,
                    key: &ckey,
                },
            });
            for ikey in &ikeys {
                ops.push(Op::Absent {
                    scope,
                    schema: DIR_SCHEMA,
                    key: ikey,
                });
            }
            ops.push(Op::Put {
                scope,
                schema: DIR_SCHEMA,
                key: &ekey,
                value: &encoded,
            });
            ops.push(Op::Put {
                scope,
                schema: DIR_SCHEMA,
                key: &ckey,
                value: &next_count,
            });
            for ikey in &ikeys {
                ops.push(Op::Put {
                    scope,
                    schema: DIR_SCHEMA,
                    key: ikey,
                    value: id.as_bytes(),
                });
            }
            if kind == dir::SUBJECT && state == dir::STATE_ACTIVE {
                ops.push(match cur_active_raw.as_deref() {
                    Some(raw) => Op::Exact {
                        scope,
                        schema: DIR_SCHEMA,
                        key: &akey,
                        value: raw,
                    },
                    None => Op::Absent {
                        scope,
                        schema: DIR_SCHEMA,
                        key: &akey,
                    },
                });
                ops.push(Op::Put {
                    scope,
                    schema: DIR_SCHEMA,
                    key: &akey,
                    value: &next_active,
                });
            }
            if self.store.commit(&ops).await.map_err(map_store_err)? == Outcome::Applied {
                if kind == dir::SUBJECT && state == dir::STATE_INACTIVE {
                    self.holds.hold(instance, &id);
                }
                res.set(u64::from(dir::OK), 1);
                res.put0(id.as_bytes())?;
                return res.put1(&facts_bytes(state, 0, 0));
            }
        }
        Err(NeedErr::Unavailable)
    }

    async fn op_apply(
        &self,
        scope: &Scope,
        instance: &str,
        args: ApplyArgs<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let ApplyArgs {
            kind,
            id,
            expected_version,
            apply,
            state,
            document,
            indexes,
            members,
        } = args;
        let ekey = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let new_idxs = if apply & dir::APPLY_INDEXES != 0 {
            Some(parse_indexes(indexes)?)
        } else {
            None
        };
        let mut adds: Vec<String> = Vec::new();
        let mut removes: Vec<String> = Vec::new();
        let mut replaces: Vec<String> = Vec::new();
        for rec in members.flatten() {
            match rec.tag {
                dir::DM_ADD => {
                    if let Ok(m) = rec.text() {
                        adds.push(m.to_owned());
                    }
                }
                dir::DM_REMOVE => {
                    if let Ok(m) = rec.text() {
                        removes.push(m.to_owned());
                    }
                }
                dir::DM_REPLACE => {
                    if let Ok(m) = rec.text() {
                        replaces.push(m.to_owned());
                    }
                }
                _ => {}
            }
        }
        let akey = active_key();
        for _ in 0..MAX_ATTEMPTS {
            let Some(cur_raw) = self
                .store
                .get(scope, DIR_SCHEMA, &ekey)
                .await
                .map_err(map_store_err)?
            else {
                return write_domain(res, dir::NOT_FOUND, 0, facts_bytes(0, 0, 0));
            };
            let cur = decode_entry(cur_raw.as_slice()).ok_or(NeedErr::Invalid)?;
            if expected_version != 0 && cur.version != expected_version {
                return write_domain(
                    res,
                    dir::PRECONDITION,
                    cur.version,
                    facts_bytes(cur.state, 0, 0),
                );
            }
            let next_state = if apply & dir::APPLY_STATE != 0 {
                state
            } else {
                cur.state
            };
            let next_entry = Entry {
                version: cur.version + 1,
                state: next_state,
                indexes: new_idxs.clone().unwrap_or_else(|| cur.indexes.clone()),
                document: if apply & dir::APPLY_DOCUMENT != 0 {
                    document.to_vec()
                } else {
                    cur.document.clone()
                },
            };
            let encoded = encode_entry(&next_entry).ok_or(NeedErr::Invalid)?;
            let mut old_ikeys = Vec::new();
            let mut add_ikeys = Vec::new();
            if let Some(target_idxs) = &new_idxs {
                for (name, val) in &cur.indexes {
                    if !target_idxs.iter().any(|(n, v)| n == name && v == val) {
                        old_ikeys.push(index_key(kind, name, val).ok_or(NeedErr::Invalid)?);
                    }
                }
                for (pos, (name, val)) in target_idxs.iter().enumerate() {
                    if !cur.indexes.iter().any(|(n, v)| n == name && v == val) {
                        let ikey = index_key(kind, name, val).ok_or(NeedErr::Invalid)?;
                        if self
                            .store
                            .get(scope, DIR_SCHEMA, &ikey)
                            .await
                            .map_err(map_store_err)?
                            .is_some()
                        {
                            let code = u64::from(dir::CONFLICT) | ((pos as u64) << 32);
                            res.set(code, cur.version);
                            return res.put1(&facts_bytes(cur.state, 0, 0));
                        }
                        add_ikeys.push(ikey);
                    }
                }
            }
            let mut m_dels = Vec::new();
            let mut m_puts = Vec::new();
            if kind == dir::GROUP {
                if apply & dir::APPLY_REPLACE_MEMBERS != 0 {
                    let glen = u16::try_from(id.len()).map_err(|_| NeedErr::Invalid)?;
                    let mut mp = Vec::with_capacity(3 + id.len());
                    mp.push(b'M');
                    mp.extend_from_slice(&glen.to_be_bytes());
                    mp.extend_from_slice(id.as_bytes());
                    let existing = self
                        .store
                        .scan(scope, DIR_SCHEMA, &mp, None)
                        .await
                        .map_err(map_store_err)?;
                    for (k, _) in existing.rows {
                        m_dels.push(k);
                    }
                    for m in &replaces {
                        m_puts.push(member_key(id, m).ok_or(NeedErr::Invalid)?);
                    }
                } else {
                    for m in &removes {
                        m_dels.push(member_key(id, m).ok_or(NeedErr::Invalid)?);
                    }
                    for m in &adds {
                        m_puts.push(member_key(id, m).ok_or(NeedErr::Invalid)?);
                    }
                }
            }
            let active_delta: i64 = if kind == dir::SUBJECT && cur.state != next_state {
                if next_state == dir::STATE_ACTIVE {
                    1
                } else if cur.state == dir::STATE_ACTIVE {
                    -1
                } else {
                    0
                }
            } else {
                0
            };
            let cur_active_raw = if active_delta != 0 {
                self.store
                    .get(scope, DIR_SCHEMA, &akey)
                    .await
                    .map_err(map_store_err)?
            } else {
                None
            };
            let next_active_val = if active_delta > 0 {
                read_u64(cur_active_raw.as_deref()).saturating_add(1)
            } else {
                read_u64(cur_active_raw.as_deref()).saturating_sub(1)
            };
            let next_active = next_active_val.to_be_bytes();
            let mut ops: Vec<Op<'_>> = Vec::with_capacity(
                4 + old_ikeys.len() + add_ikeys.len() * 2 + m_dels.len() + m_puts.len(),
            );
            ops.push(Op::Exact {
                scope,
                schema: DIR_SCHEMA,
                key: &ekey,
                value: cur_raw.as_slice(),
            });
            for ikey in &add_ikeys {
                ops.push(Op::Absent {
                    scope,
                    schema: DIR_SCHEMA,
                    key: ikey,
                });
            }
            ops.push(Op::Put {
                scope,
                schema: DIR_SCHEMA,
                key: &ekey,
                value: &encoded,
            });
            for ikey in &old_ikeys {
                ops.push(Op::Delete {
                    scope,
                    schema: DIR_SCHEMA,
                    key: ikey,
                });
            }
            for ikey in &add_ikeys {
                ops.push(Op::Put {
                    scope,
                    schema: DIR_SCHEMA,
                    key: ikey,
                    value: id.as_bytes(),
                });
            }
            for mk in &m_dels {
                ops.push(Op::Delete {
                    scope,
                    schema: DIR_SCHEMA,
                    key: mk,
                });
            }
            for mk in &m_puts {
                ops.push(Op::Put {
                    scope,
                    schema: DIR_SCHEMA,
                    key: mk,
                    value: b"1",
                });
            }
            if active_delta != 0 {
                ops.push(match cur_active_raw.as_deref() {
                    Some(raw) => Op::Exact {
                        scope,
                        schema: DIR_SCHEMA,
                        key: &akey,
                        value: raw,
                    },
                    None => Op::Absent {
                        scope,
                        schema: DIR_SCHEMA,
                        key: &akey,
                    },
                });
                ops.push(Op::Put {
                    scope,
                    schema: DIR_SCHEMA,
                    key: &akey,
                    value: &next_active,
                });
            }
            if self.store.commit(&ops).await.map_err(map_store_err)? == Outcome::Applied {
                if kind == dir::SUBJECT {
                    if next_state == dir::STATE_INACTIVE {
                        self.holds.hold(instance, id);
                    } else if next_state == dir::STATE_ACTIVE {
                        self.holds.release(instance, id);
                    }
                }
                return write_domain(
                    res,
                    dir::OK,
                    next_entry.version,
                    facts_bytes(next_state, 0, 0),
                );
            }
        }
        Err(NeedErr::Unavailable)
    }

    async fn op_delete(
        &self,
        scope: &Scope,
        instance: &str,
        kind: u32,
        id: &str,
        expected_version: u64,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let ekey = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let ckey = count_key(kind);
        let akey = active_key();
        for _ in 0..MAX_ATTEMPTS {
            let Some(cur_raw) = self
                .store
                .get(scope, DIR_SCHEMA, &ekey)
                .await
                .map_err(map_store_err)?
            else {
                return write_domain(res, dir::NOT_FOUND, 0, facts_bytes(0, 0, 0));
            };
            let cur = decode_entry(cur_raw.as_slice()).ok_or(NeedErr::Invalid)?;
            if expected_version != 0 && cur.version != expected_version {
                return write_domain(
                    res,
                    dir::PRECONDITION,
                    cur.version,
                    facts_bytes(cur.state, 0, 0),
                );
            }
            let cur_count_raw = self
                .store
                .get(scope, DIR_SCHEMA, &ckey)
                .await
                .map_err(map_store_err)?;
            let next_count = read_u64(cur_count_raw.as_deref())
                .saturating_sub(1)
                .to_be_bytes();
            let was_active = kind == dir::SUBJECT && cur.state == dir::STATE_ACTIVE;
            let cur_active_raw = if was_active {
                self.store
                    .get(scope, DIR_SCHEMA, &akey)
                    .await
                    .map_err(map_store_err)?
            } else {
                None
            };
            let next_active = read_u64(cur_active_raw.as_deref())
                .saturating_sub(1)
                .to_be_bytes();
            let mut ikeys = Vec::with_capacity(cur.indexes.len());
            for (name, val) in &cur.indexes {
                ikeys.push(index_key(kind, name, val).ok_or(NeedErr::Invalid)?);
            }
            let mut ops: Vec<Op<'_>> = Vec::with_capacity(6 + ikeys.len());
            ops.push(Op::Exact {
                scope,
                schema: DIR_SCHEMA,
                key: &ekey,
                value: cur_raw.as_slice(),
            });
            ops.push(Op::Delete {
                scope,
                schema: DIR_SCHEMA,
                key: &ekey,
            });
            for ikey in &ikeys {
                ops.push(Op::Delete {
                    scope,
                    schema: DIR_SCHEMA,
                    key: ikey,
                });
            }
            if let Some(raw) = cur_count_raw.as_deref() {
                ops.push(Op::Exact {
                    scope,
                    schema: DIR_SCHEMA,
                    key: &ckey,
                    value: raw,
                });
                ops.push(Op::Put {
                    scope,
                    schema: DIR_SCHEMA,
                    key: &ckey,
                    value: &next_count,
                });
            }
            if was_active {
                if let Some(raw) = cur_active_raw.as_deref() {
                    ops.push(Op::Exact {
                        scope,
                        schema: DIR_SCHEMA,
                        key: &akey,
                        value: raw,
                    });
                    ops.push(Op::Put {
                        scope,
                        schema: DIR_SCHEMA,
                        key: &akey,
                        value: &next_active,
                    });
                }
            }
            if self.store.commit(&ops).await.map_err(map_store_err)? == Outcome::Applied {
                if kind == dir::SUBJECT {
                    self.holds.hold(instance, id);
                }
                return write_domain(res, dir::OK, 0, facts_bytes(0, 0, 0));
            }
        }
        Err(NeedErr::Unavailable)
    }
}
