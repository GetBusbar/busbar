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
    async fn get(
        &self,
        scope: &Scope,
        key: &[u8],
    ) -> Result<Option<busbar_plugin_sdk::secure::SecureVec>, NeedErr> {
        self.store
            .get(scope, DIR_SCHEMA, key)
            .await
            .map_err(map_store_err)
    }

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
                    &scope, instance, policy, kind, state, document, indexes, res,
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
                    policy,
                    kind,
                    id,
                    expected_version,
                    apply,
                    state,
                    document,
                    indexes,
                    members,
                    res,
                )
                .await
            }
            DirNeed::Delete {
                kind,
                id,
                expected_version,
            } => {
                self.op_delete(&scope, instance, policy, kind, id, expected_version, res)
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
        let Some(raw) = self.get(scope, &key).await? else {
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
        let Some(id_bytes) = self.get(scope, &ikey).await? else {
            return write_domain(res, dir::NOT_FOUND, 0, facts_bytes(0, 0, 0));
        };
        let id = std::str::from_utf8(id_bytes.as_slice()).map_err(|_| NeedErr::Invalid)?;
        let ekey = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let version = self
            .get(scope, &ekey)
            .await?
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
            dir::SUBJECT => (
                read_u64(self.get(scope, &count_key(kind)).await?.as_deref()),
                read_u64(self.get(scope, &active_key()).await?.as_deref()),
            ),
            dir::GROUP => (
                read_u64(self.get(scope, &count_key(kind)).await?.as_deref()),
                0,
            ),
            dir::MEMBER => {
                let mut nkey = Vec::with_capacity(1 + group_scope.len());
                nkey.push(b'N');
                nkey.extend_from_slice(group_scope.as_bytes());
                (read_u64(self.get(scope, &nkey).await?.as_deref()), 0)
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
        kind: u32,
        state: u32,
        document: &[u8],
        indexes: Records<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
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
            let cur_count_raw = self.get(scope, &ckey).await?;
            let cur_count = read_u64(cur_count_raw.as_deref());
            if cur_count >= cap {
                return write_domain(res, dir::TOO_MANY, 0, facts_bytes(0, 0, 0));
            }
            let mut ikeys = Vec::with_capacity(idxs.len());
            for (pos, (name, value)) in idxs.iter().enumerate() {
                let ikey = index_key(kind, name, value).ok_or(NeedErr::Invalid)?;
                if self.get(scope, &ikey).await?.is_some() {
                    let code = u64::from(dir::CONFLICT) | ((pos as u64) << 32);
                    res.set(code, 0);
                    return res.put1(&facts_bytes(0, 0, 0));
                }
                ikeys.push(ikey);
            }
            let cur_active_raw = if kind == dir::SUBJECT && state == dir::STATE_ACTIVE {
                self.get(scope, &akey).await?
            } else {
                None
            };
            let next_count = (cur_count + 1).to_be_bytes();
            let next_active = (read_u64(cur_active_raw.as_deref()) + 1).to_be_bytes();
            let mut ops: Vec<Op<'_>> = Vec::with_capacity(4 + ikeys.len() * 2);
            ops.push(op_absent(scope, &ekey));
            ops.push(op_cas(scope, &ckey, cur_count_raw.as_deref()));
            ops.extend(ikeys.iter().map(|k| op_absent(scope, k)));
            ops.push(op_put(scope, &ekey, &encoded));
            ops.push(op_put(scope, &ckey, &next_count));
            ops.extend(ikeys.iter().map(|k| op_put(scope, k, id.as_bytes())));
            if kind == dir::SUBJECT && state == dir::STATE_ACTIVE {
                ops.push(op_cas(scope, &akey, cur_active_raw.as_deref()));
                ops.push(op_put(scope, &akey, &next_active));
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
        policy: &ProvisioningPolicy,
        kind: u32,
        id: &str,
        expected_version: u64,
        apply: u32,
        state: u32,
        document: &[u8],
        indexes: Records<'_>,
        members: Records<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let ekey = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let new_idxs = (apply & dir::APPLY_INDEXES != 0)
            .then(|| parse_indexes(indexes))
            .transpose()?;
        let (mut adds, mut removes, mut replaces) = (Vec::new(), Vec::new(), Vec::new());
        for rec in members.flatten() {
            let Ok(m) = rec.text() else { continue };
            match rec.tag {
                dir::DM_ADD => adds.push(m.to_owned()),
                dir::DM_REMOVE => removes.push(m.to_owned()),
                dir::DM_REPLACE => replaces.push(m.to_owned()),
                _ => {}
            }
        }
        let akey = active_key();
        for _ in 0..MAX_ATTEMPTS {
            let Some(cur_raw) = self.get(scope, &ekey).await? else {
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
                        if self.get(scope, &ikey).await?.is_some() {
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
                    let mut after: Option<Vec<u8>> = None;
                    loop {
                        let page = self
                            .store
                            .scan(scope, DIR_SCHEMA, &mp, after.as_deref())
                            .await
                            .map_err(map_store_err)?;
                        m_dels.extend(page.rows.into_iter().map(|(k, _)| k));
                        let Some(next) = page.next else { break };
                        after = Some(next);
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
            let guard = match self.plan_guard(scope, policy, active_delta < 0).await? {
                Ok(g) => g,
                Err(()) => {
                    return write_domain(
                        res,
                        dir::GUARD,
                        cur.version,
                        facts_bytes(cur.state, 0, 0),
                    );
                }
            };
            let cur_active_raw = if active_delta != 0 {
                self.get(scope, &akey).await?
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
            ops.push(op_exact(scope, &ekey, cur_raw.as_slice()));
            ops.extend(add_ikeys.iter().map(|k| op_absent(scope, k)));
            ops.push(op_put(scope, &ekey, &encoded));
            ops.extend(old_ikeys.iter().map(|k| op_del(scope, k)));
            ops.extend(add_ikeys.iter().map(|k| op_put(scope, k, id.as_bytes())));
            ops.extend(m_dels.iter().map(|k| op_del(scope, k)));
            ops.extend(m_puts.iter().map(|k| op_put(scope, k, b"1")));
            if active_delta != 0 {
                ops.push(op_cas(scope, &akey, cur_active_raw.as_deref()));
                ops.push(op_put(scope, &akey, &next_active));
            }
            push_guard(&mut ops, scope, guard.as_ref());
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
        policy: &ProvisioningPolicy,
        kind: u32,
        id: &str,
        expected_version: u64,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let ekey = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let ckey = count_key(kind);
        let akey = active_key();
        for _ in 0..MAX_ATTEMPTS {
            let Some(cur_raw) = self.get(scope, &ekey).await? else {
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
            let cur_count_raw = self.get(scope, &ckey).await?;
            let next_count = read_u64(cur_count_raw.as_deref())
                .saturating_sub(1)
                .to_be_bytes();
            let was_active = kind == dir::SUBJECT && cur.state == dir::STATE_ACTIVE;
            let guard = match self.plan_guard(scope, policy, was_active).await? {
                Ok(g) => g,
                Err(()) => {
                    return write_domain(
                        res,
                        dir::GUARD,
                        cur.version,
                        facts_bytes(cur.state, 0, 0),
                    );
                }
            };
            let cur_active_raw = if was_active {
                self.get(scope, &akey).await?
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
            ops.push(op_exact(scope, &ekey, cur_raw.as_slice()));
            ops.push(op_del(scope, &ekey));
            ops.extend(ikeys.iter().map(|k| op_del(scope, k)));
            if let Some(raw) = cur_count_raw.as_deref() {
                ops.push(op_exact(scope, &ckey, raw));
                ops.push(op_put(scope, &ckey, &next_count));
            }
            if was_active {
                if let Some(raw) = cur_active_raw.as_deref() {
                    ops.push(op_exact(scope, &akey, raw));
                    ops.push(op_put(scope, &akey, &next_active));
                }
            }
            push_guard(&mut ops, scope, guard.as_ref());
            if self.store.commit(&ops).await.map_err(map_store_err)? == Outcome::Applied {
                if kind == dir::SUBJECT {
                    self.holds.hold(instance, id);
                }
                return write_domain(res, dir::OK, 0, facts_bytes(0, 0, 0));
            }
        }
        Err(NeedErr::Unavailable)
    }

    async fn plan_guard(
        &self,
        scope: &Scope,
        policy: &ProvisioningPolicy,
        deprovisioning: bool,
    ) -> Result<Result<Option<GuardPlan>, ()>, NeedErr> {
        if !deprovisioning || policy.guard_max_deprovisions == 0 {
            return Ok(Ok(None));
        }
        let cur = self.get(scope, b"W").await?;
        Ok(
            match guard_window_next(cur.as_deref(), crate::authn::now_s(), policy) {
                Some(nw) => Ok(Some((cur, nw))),
                None => Err(()),
            },
        )
    }
}

type GuardPlan = (Option<busbar_plugin_sdk::secure::SecureVec>, Vec<u8>);

fn op_absent<'a>(scope: &'a Scope, key: &'a [u8]) -> Op<'a> {
    Op::Absent {
        scope,
        schema: DIR_SCHEMA,
        key,
    }
}

fn op_exact<'a>(scope: &'a Scope, key: &'a [u8], value: &'a [u8]) -> Op<'a> {
    Op::Exact {
        scope,
        schema: DIR_SCHEMA,
        key,
        value,
    }
}

fn op_put<'a>(scope: &'a Scope, key: &'a [u8], value: &'a [u8]) -> Op<'a> {
    Op::Put {
        scope,
        schema: DIR_SCHEMA,
        key,
        value,
    }
}

fn op_del<'a>(scope: &'a Scope, key: &'a [u8]) -> Op<'a> {
    Op::Delete {
        scope,
        schema: DIR_SCHEMA,
        key,
    }
}

fn op_cas<'a>(scope: &'a Scope, key: &'a [u8], cur: Option<&'a [u8]>) -> Op<'a> {
    cur.map_or_else(|| op_absent(scope, key), |v| op_exact(scope, key, v))
}

fn push_guard<'a>(ops: &mut Vec<Op<'a>>, scope: &'a Scope, guard: Option<&'a GuardPlan>) {
    let Some((cur, nw)) = guard else { return };
    ops.push(op_cas(scope, b"W", cur.as_deref()));
    ops.push(op_put(scope, b"W", nw));
}

fn guard_window_next(raw: Option<&[u8]>, now: u64, policy: &ProvisioningPolicy) -> Option<Vec<u8>> {
    let cutoff = now.saturating_sub(policy.guard_window_s.max(1));
    let mut kept: Vec<u64> = raw
        .unwrap_or(&[])
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(u64::from_be_bytes)
        .filter(|&ts| ts > cutoff)
        .collect();
    if u64::try_from(kept.len()).unwrap_or(u64::MAX) >= policy.guard_max_deprovisions {
        return None;
    }
    kept.push(now);
    Some(kept.into_iter().flat_map(u64::to_be_bytes).collect())
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn mass_deprovision_guard_enforces_limit_and_expires_old_entries() {
        let policy = ProvisioningPolicy {
            guard_max_deprovisions: 2,
            guard_window_s: 60,
            ..ProvisioningPolicy::default()
        };
        let w1 = guard_window_next(None, 1000, &policy).expect("1st allowed");
        let w2 = guard_window_next(Some(&w1), 1010, &policy).expect("2nd allowed");
        assert!(
            guard_window_next(Some(&w2), 1020, &policy).is_none(),
            "3rd inside window must be refused by guard"
        );
        let w3 = guard_window_next(Some(&w2), 1061, &policy)
            .expect("allowed once 1st entry falls outside window");
        assert_eq!(w3.len(), 16, "expired entry pruned and new entry recorded");
    }
}
