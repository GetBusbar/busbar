// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IAM Provisioning Directory behind `DIRECTORY` needs and lock-free `HoldSet`.
//!
//! Each provisioned identity provider owns a host-private partition (`busbar.dir.v1`) keyed by
//! `S‖id` (subject), `G‖id` (group), `I‖kind‖name_len‖name‖value` (unique index),
//! `M‖gid_len‖gid‖mid` (group membership, counted by scan), `C‖kind` (total count),
//! `A` (active subjects), `D‖id` (deleted, no longer anyone's member), and `W` (mass-deprovision guard window).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use busbar_host::needs::{Answer, Directory};
use busbar_plugin_sdk::host_side::needs::{DirNeed, NeedErr, NeedOut};
use busbar_plugin_sdk::host_side::Caller;
use busbar_plugin_sdk::need::dir;
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer as _};

use crate::store::{CoreStore, Op, Outcome, Scope, StoreError};

const DIR_SCHEMA: &str = "busbar.dir.v1";
const HOLDS_INSTANCE: &str = "busbar.holds.v1";
const HOLDS_SCHEMA: &str = "busbar.holds.v1";
const MAX_ATTEMPTS: usize = 4;
const DEFAULT_MAX_SUBJECTS: u64 = 100_000;
const DEFAULT_MAX_GROUPS: u64 = 10_000;
const MEMBER_CHUNK: usize = 256;

/// Per-instance provisioning policy parsed from `identity-providers.<name>.provisioning`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvisioningPolicy {
    pub max_subjects: u64,
    pub max_groups: u64,
    pub guard_max_deprovisions: u64,
    pub guard_window_s: u64,
}

impl Default for ProvisioningPolicy {
    impl_one! { fn default() -> Self { Self { max_subjects: DEFAULT_MAX_SUBJECTS, max_groups: DEFAULT_MAX_GROUPS, guard_max_deprovisions: 0, guard_window_s: 3600 } } }
}

/// Lock-free hot-path hold set: single Acquire atomic load when empty.
#[derive(Debug, Default)]
pub struct HoldSet {
    len: AtomicU32,
    set: ArcSwap<HashSet<Box<str>>>,
    /// Serialises changes. While a refresh reads the store: the last change made here to each
    /// subject since it began.
    write: Mutex<Option<HashMap<Box<str>, bool>>>,
}

impl HoldSet {
    impl_one! {
        pub fn holds(&self, provider: &str, subject: &str) -> bool { self.len.load(Ordering::Acquire) != 0 && self.set.load().contains(&*format!("{provider}\0{subject}")) }
        pub fn hold(&self, provider: &str, subject: &str) { self.change(provider, subject, true); }
        pub fn release(&self, provider: &str, subject: &str) { self.change(provider, subject, false); }
        fn change(&self, provider: &str, subject: &str, held: bool) { let who: Box<str> = format!("{provider}\0{subject}").into(); let mut log = crate::lock_of(&self.write); if let Some(log) = log.as_mut() { log.insert(who.clone(), held); } let now = self.set.load_full(); if now.contains(&who) == held { return; } let mut next = (*now).clone(); if held { next.insert(who); } else { next.remove(&who); } self.put(next); }
        fn put(&self, next: HashSet<Box<str>>) { let count = u32::try_from(next.len()).unwrap_or(u32::MAX); self.set.store(Arc::new(next)); self.len.store(count, Ordering::Release); }
        pub fn replace(&self, items: HashSet<Box<str>>) { let _g = crate::lock_of(&self.write); self.put(items); }
        /// Notes every hold and release from here on, until [`Self::refreshed`] sets them over what a refresh read meanwhile.
        pub(crate) fn refreshing(&self) { *crate::lock_of(&self.write) = Some(HashMap::new()); }
        pub(crate) fn refreshed(&self, mut items: HashSet<Box<str>>) { let mut log = crate::lock_of(&self.write); for (who, held) in log.take().unwrap_or_default() { if held { items.insert(who); } else { items.remove(&who); } } self.put(items); }
    }
}

/// Host-side IAM Provisioning Directory backed by `CoreStore`.
pub struct EngineDirectory {
    store: Arc<CoreStore>,
    policies: HashMap<Box<str>, ProvisioningPolicy>,
    holds: Arc<HoldSet>,
    // Keeps each subject's hold change in the order its state was committed.
    transitions: tokio::sync::Mutex<()>,
}

impl EngineDirectory {
    impl_one! {
        pub fn new(store: Arc<CoreStore>, policies: HashMap<Box<str>, ProvisioningPolicy>, holds: Arc<HoldSet>) -> Self { Self { store, policies, holds, transitions: tokio::sync::Mutex::new(()) } }
        async fn turn(&self, kind: u32) -> Option<tokio::sync::MutexGuard<'_, ()>> { if kind == dir::SUBJECT { Some(self.transitions.lock().await) } else { None } }
        pub fn holds(&self) -> &Arc<HoldSet> { &self.holds }
        fn policy_for(&self, instance: &str) -> Option<&ProvisioningPolicy> { self.policies.get(instance) }
    }
}

impl Directory for EngineDirectory {
    impl_one! {
        fn apply<'a, 'b>(&'a self, cx: &'a Caller<'_>, need: DirNeed<'a>, res: &'a mut NeedOut<'b>) -> Answer<'a, ()> { let (plugin, name) = (cx.plugin.to_owned(), cx.name.to_owned()); Box::pin(async move { self.run(&plugin, &name, need, res).await }) }
    }
}

impl_one! {
    fn dir_scope(plugin: &str, name: &str) -> Result<Scope, NeedErr> { let digest = busbar_crypto::sha256_parts(&[b"busbar.dir.v1\0".as_slice(), plugin.as_bytes(), b"\0".as_slice(), name.as_bytes()]); let label = busbar_plugin_sdk::codec::hex_lower(digest.get(..16).unwrap_or_default()); Scope::host_private(&label).map_err(|_| NeedErr::Invalid) }
    fn facts_bytes(state: u32, more: u32, active: u64) -> [u8; 16] { let mut out = [0u8; 16]; out[0..4].copy_from_slice(&state.to_ne_bytes()); out[4..8].copy_from_slice(&more.to_ne_bytes()); out[8..16].copy_from_slice(&active.to_ne_bytes()); out }
    fn map_store_err(err: StoreError) -> NeedErr { match err { StoreError::Unavailable(_) | StoreError::Busy => NeedErr::Unavailable, StoreError::Refused(_) | StoreError::Corrupt | StoreError::Invalid => NeedErr::Invalid } }
    fn entity_key(kind: u32, id: &str) -> Option<Vec<u8>> { let tag = match kind { dir::SUBJECT => b'S', dir::GROUP => b'G', _ => return None }; let mut out = Vec::with_capacity(1 + id.len()); out.push(tag); out.extend_from_slice(id.as_bytes()); Some(out) }
    fn index_key(kind: u32, name: &str, value: &[u8]) -> Option<Vec<u8>> { let (k, nlen) = (u8::try_from(kind).ok()?, u16::try_from(name.len()).ok()?); let mut out = Vec::with_capacity(4 + name.len() + value.len()); out.push(b'I'); out.push(k); out.extend_from_slice(&nlen.to_be_bytes()); out.extend_from_slice(name.as_bytes()); out.extend_from_slice(value); Some(out) }
    fn member_key(gid: &str, mid: &str) -> Option<Vec<u8>> { let glen = u16::try_from(gid.len()).ok()?; let mut out = Vec::with_capacity(3 + gid.len() + mid.len()); out.push(b'M'); out.extend_from_slice(&glen.to_be_bytes()); out.extend_from_slice(gid.as_bytes()); out.extend_from_slice(mid.as_bytes()); Some(out) }
    fn count_key(kind: u32) -> [u8; 2] { [b'C', u8::try_from(kind).unwrap_or(0)] }
    fn active_key() -> [u8; 1] { *b"A" }
    fn gone_key(id: &[u8]) -> Vec<u8> { [b"D".as_slice(), id].concat() }
    fn holds_scope() -> Result<Scope, NeedErr> { Scope::host_private(HOLDS_INSTANCE).map_err(|_| NeedErr::Invalid) }
    fn hold_key(instance: &str, id: &str) -> Vec<u8> { format!("{instance}\0{id}").into_bytes() }
    fn push_hold<'a>(ops: &mut Vec<Op<'a>>, hs: Option<&'a Scope>, hk: Option<&'a [u8]>, active: bool) { if let (Some(scope), Some(key)) = (hs, hk) { ops.push(if active { Op::Delete { scope, schema: HOLDS_SCHEMA, key } } else { Op::Put { scope, schema: HOLDS_SCHEMA, key, value: b"1" } }); } }
    fn read_u64(raw: Option<&[u8]>) -> u64 { raw.and_then(|b| b.get(..8)).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_be_bytes) }
    /// Hydrates persisted subject hold tombstones from `store` on boot.
    pub fn hydrate_holds(store: &Arc<CoreStore>) -> Result<HashSet<Box<str>>, String> { crate::store::host_scan_fold_sync(store, HOLDS_INSTANCE, HOLDS_SCHEMA, HashSet::new(), |set, key, _| { if let Ok(entry) = std::str::from_utf8(key) { set.insert(entry.into()); } Ok(()) }) }
    pub async fn hydrate_holds_async(store: &CoreStore) -> Result<HashSet<Box<str>>, String> { crate::store::host_scan_fold(store, HOLDS_INSTANCE, HOLDS_SCHEMA, HashSet::new(), |set, key, _| { if let Ok(entry) = std::str::from_utf8(key) { set.insert(entry.into()); } Ok(()) }).await }
}

struct Entry {
    version: u64,
    state: u32,
    indexes: Vec<(String, Vec<u8>)>,
    document: Vec<u8>,
}

impl_one! {
    fn encode_entry(entry: &Entry) -> Option<Vec<u8>> { let count = u32::try_from(entry.indexes.len()).ok()?; let mut out = Vec::with_capacity(16 + entry.document.len()); out.extend_from_slice(&entry.version.to_be_bytes()); out.extend_from_slice(&entry.state.to_be_bytes()); out.extend_from_slice(&count.to_be_bytes()); for (name, value) in &entry.indexes { let (nlen, vlen) = (u32::try_from(name.len()).ok()?, u32::try_from(value.len()).ok()?); out.extend_from_slice(&nlen.to_be_bytes()); out.extend_from_slice(name.as_bytes()); out.extend_from_slice(&vlen.to_be_bytes()); out.extend_from_slice(value); } out.extend_from_slice(&entry.document); Some(out) }
    fn decode_entry(raw: &[u8]) -> Option<Entry> { let version = u64::from_be_bytes(raw.get(0..8)?.try_into().ok()?); let state = u32::from_be_bytes(raw.get(8..12)?.try_into().ok()?); let count = usize::try_from(u32::from_be_bytes(raw.get(12..16)?.try_into().ok()?)).ok()?; let mut at = 16usize; let mut indexes = Vec::with_capacity(count.min(dir::MAX_INDEXES as usize)); for _ in 0..count { let nlen = usize::try_from(u32::from_be_bytes(raw.get(at..at + 4)?.try_into().ok()?)).ok()?; at += 4; let name = std::str::from_utf8(raw.get(at..at + nlen)?).ok()?.to_owned(); at += nlen; let vlen = usize::try_from(u32::from_be_bytes(raw.get(at..at + 4)?.try_into().ok()?)).ok()?; at += 4; let value = raw.get(at..at + vlen)?.to_vec(); at += vlen; indexes.push((name, value)); } let document = raw.get(at..)?.to_vec(); Some(Entry { version, state, indexes, document }) }
    fn parse_indexes(records: Records<'_>) -> Result<Vec<(String, Vec<u8>)>, NeedErr> { let mut out = Vec::new(); for rec in records.flatten() { if rec.tag == g::PAIR { let (name, value) = rec.pair().map_err(|_| NeedErr::Invalid)?; out.push((name.to_owned(), value.to_vec())); } } Ok(out) }
    fn write_domain(res: &mut NeedOut<'_>, code: u32, b: u64, facts: [u8; 16]) -> Result<(), NeedErr> { res.set(u64::from(code), b); res.put1(&facts) }
    fn write_state(res: &mut NeedOut<'_>, code: u32, ver: u64, state: u32) -> Result<(), NeedErr> { write_domain(res, code, ver, facts_bytes(state, 0, 0)) }
    fn mint_id() -> Result<String, NeedErr> { let bytes = busbar_crypto::random::<16>().map_err(|_| NeedErr::Unavailable)?; Ok(busbar_plugin_sdk::codec::hex_lower(&bytes)) }
}

impl EngineDirectory {
    impl_one! {
        async fn get(&self, scope: &Scope, key: &[u8]) -> Result<Option<busbar_plugin_sdk::secure::SecureVec>, NeedErr> { self.store.get(scope, DIR_SCHEMA, key).await.map_err(map_store_err) }
        async fn get_many(&self, scope: &Scope, keys: &[&[u8]]) -> Result<Vec<Option<busbar_plugin_sdk::secure::SecureVec>>, NeedErr> { let items: Vec<(&Scope, &str, &[u8])> = keys.iter().map(|k| (scope, DIR_SCHEMA, *k)).collect(); self.store.read(&items).await.map_err(map_store_err) }
        async fn member_keys(&self, scope: &Scope, gid: &str) -> Result<Vec<Vec<u8>>, NeedErr> { let prefix = member_key(gid, "").ok_or(NeedErr::Invalid)?; let (mut keys, mut after) = (Vec::new(), None::<Vec<u8>>); loop { let page = self.store.scan(scope, DIR_SCHEMA, &prefix, after.as_deref()).await.map_err(map_store_err)?; keys.extend(page.rows.into_iter().map(|(key, _)| key)); let Some(next) = page.next else { return Ok(keys) }; after = Some(next); } }
        // Up to `cap` of a group's membership keys past `after`, and whether more follow; a member deleted since is left out.
        async fn members(&self, scope: &Scope, prefix: &[u8], mut after: Option<Vec<u8>>, cap: usize) -> Result<(Vec<Vec<u8>>, bool), NeedErr> { let mut keys: Vec<Vec<u8>> = Vec::new(); loop { let page = self.store.scan(scope, DIR_SCHEMA, prefix, after.as_deref()).await.map_err(map_store_err)?; for chunk in page.rows.chunks(MEMBER_CHUNK) { let gone: Vec<Vec<u8>> = chunk.iter().map(|(key, _)| gone_key(key.get(prefix.len()..).unwrap_or_default())).collect(); let at: Vec<&[u8]> = gone.iter().map(Vec::as_slice).collect(); let found = self.get_many(scope, &at).await?; keys.extend(chunk.iter().zip(found).filter(|(_, gone)| gone.is_none()).map(|((key, _), _)| key.clone())); if keys.len() > cap { keys.truncate(cap); return Ok((keys, true)); } } let Some(next) = page.next else { return Ok((keys, false)) }; after = Some(next); } }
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
        let ctx = DirCtx {
            scope: &scope,
            instance,
            policy,
        };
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
                document: doc,
                indexes,
            } => self.op_create(ctx, kind, state, doc, indexes, res).await,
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
                    ctx,
                    (kind, id, expected_version, apply, state),
                    (document, indexes, members),
                    res,
                )
                .await
            }
            DirNeed::Delete {
                kind,
                id,
                expected_version,
            } => self.op_delete(ctx, kind, id, expected_version, res).await,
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
        let (mut reply, full) = (Reply::new(), |_| NeedErr::Limit);
        reply.put_text(dir::ID, id).map_err(full)?;
        reply.put(dir::DOC, &entry.document).map_err(full)?;
        for (name, value) in &entry.indexes {
            reply.put_pair(g::PAIR, name, value).map_err(full)?;
        }
        res.set(u64::from(dir::OK), entry.version);
        res.put0(reply.as_bytes())?;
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
            dir::SUBJECT | dir::GROUP => (
                vec![if kind == dir::SUBJECT { b'S' } else { b'G' }],
                (!after.is_empty())
                    .then(|| entity_key(kind, after))
                    .flatten(),
            ),
            dir::MEMBER => (
                member_key(group_scope, "").ok_or(NeedErr::Invalid)?,
                (!after.is_empty())
                    .then(|| member_key(group_scope, after))
                    .flatten(),
            ),
            _ => return Err(NeedErr::Invalid),
        };
        let (rows, more) = if kind == dir::MEMBER {
            let (keys, more) = self.members(scope, &prefix, start_after, cap).await?;
            let none = || busbar_plugin_sdk::secure::SecureVec::from(Vec::<u8>::new());
            let rows: Vec<_> = keys.into_iter().map(|key| (key, none())).collect();
            (rows, more)
        } else {
            let page = self
                .store
                .scan(scope, DIR_SCHEMA, &prefix, start_after.as_deref())
                .await
                .map_err(map_store_err)?;
            let more = page.rows.len() > cap || page.next.is_some();
            (page.rows, more)
        };
        let mut written = 0u64;
        for (key, raw) in rows.into_iter().take(cap) {
            let Some(id_bytes) = key.strip_prefix(prefix.as_slice()) else {
                continue;
            };
            let id = std::str::from_utf8(id_bytes).map_err(|_| NeedErr::Invalid)?;
            let entry = decode_entry(raw.as_slice());
            let document = entry.map_or_else(Vec::new, |e| e.document);
            res.pair0(id.as_bytes(), &document)?;
            written += 1;
        }
        res.set(u64::from(dir::OK), written);
        res.put1(&facts_bytes(0, u32::from(more), 0))
    }

    impl_one! {
        async fn op_count(&self, scope: &Scope, kind: u32, group_scope: &str, res: &mut NeedOut<'_>) -> Result<(), NeedErr> { let (total, active) = match kind { dir::SUBJECT => { let (ck, ak) = (count_key(kind), active_key()); let vals = self.get_many(scope, &[&ck, &ak]).await?; (read_u64(vals.first().and_then(Option::as_deref)), read_u64(vals.get(1).and_then(Option::as_deref))) } dir::GROUP => (read_u64(self.get(scope, &count_key(kind)).await?.as_deref()), 0), dir::MEMBER => { let prefix = member_key(group_scope, "").ok_or(NeedErr::Invalid)?; (self.members(scope, &prefix, None, usize::MAX).await?.0.len() as u64, 0) } _ => return Err(NeedErr::Invalid) }; res.set(u64::from(dir::OK), total); res.put1(&facts_bytes(0, 0, active)) }
    }

    async fn op_create(
        &self,
        ctx: DirCtx<'_>,
        kind: u32,
        state: u32,
        document: &[u8],
        indexes: Records<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let (scope, instance, policy) = (ctx.scope, ctx.instance, ctx.policy);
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
        let ikeys: Vec<Vec<u8>> = idxs
            .iter()
            .map(|(n, v)| index_key(kind, n, v).ok_or(NeedErr::Invalid))
            .collect::<Result<_, _>>()?;
        let ckey = count_key(kind);
        let akey = active_key();
        let want_active = kind == dir::SUBJECT && state == dir::STATE_ACTIVE;
        let hold_on_create = kind == dir::SUBJECT && state == dir::STATE_INACTIVE;
        let hscope = hold_on_create.then(holds_scope).transpose()?;
        let hkey = hold_on_create.then(|| hold_key(instance, &id));
        for _ in 0..MAX_ATTEMPTS {
            let mut rkeys: Vec<&[u8]> = Vec::with_capacity(2 + ikeys.len());
            rkeys.push(&ckey);
            rkeys.extend(ikeys.iter().map(Vec::as_slice));
            if want_active {
                rkeys.push(&akey);
            }
            let mut vals = self.get_many(scope, &rkeys).await?;
            let cur_active_raw = if want_active {
                vals.pop().flatten()
            } else {
                None
            };
            let mut it = vals.into_iter();
            let cur_count_raw = it.next().flatten();
            let cur_count = read_u64(cur_count_raw.as_deref());
            if cur_count >= cap {
                return write_domain(res, dir::TOO_MANY, 0, facts_bytes(0, 0, 0));
            }
            for (pos, existing) in it.enumerate() {
                if existing.is_some() {
                    let code = u64::from(dir::CONFLICT) | ((pos as u64) << 32);
                    res.set(code, 0);
                    return res.put1(&facts_bytes(0, 0, 0));
                }
            }
            let next_count = (cur_count + 1).to_be_bytes();
            let next_active = (read_u64(cur_active_raw.as_deref()) + 1).to_be_bytes();
            let mut ops: Vec<Op<'_>> = Vec::with_capacity(4 + ikeys.len() * 2);
            ops.push(op_cond(scope, &ekey, None));
            ops.push(op_cond(scope, &ckey, cur_count_raw.as_deref()));
            ops.extend(ikeys.iter().map(|k| op_cond(scope, k, None)));
            ops.push(op_write(scope, &ekey, Some(&encoded)));
            ops.push(op_write(scope, &ckey, Some(&next_count)));
            let idb = Some(id.as_bytes());
            ops.extend(ikeys.iter().map(|k| op_write(scope, k, idb)));
            if want_active {
                ops.push(op_cond(scope, &akey, cur_active_raw.as_deref()));
                ops.push(op_write(scope, &akey, Some(&next_active)));
            }
            push_hold(&mut ops, hscope.as_ref(), hkey.as_deref(), false);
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
        ctx: DirCtx<'_>,
        (kind, id, expected_version, apply, state): (u32, &str, u64, u32, u32),
        (document, indexes, members): (&[u8], Records<'_>, Records<'_>),
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let (scope, instance, policy) = (ctx.scope, ctx.instance, ctx.policy);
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
        let want_state = kind == dir::SUBJECT && (apply & dir::APPLY_STATE != 0);
        let want_guard = want_state && policy.guard_max_deprovisions != 0;
        let hscope = (kind == dir::SUBJECT).then(holds_scope).transpose()?;
        let hkey = (kind == dir::SUBJECT).then(|| hold_key(instance, id));
        for _ in 0..MAX_ATTEMPTS {
            let mut rkeys: Vec<&[u8]> = vec![&ekey];
            if want_state {
                rkeys.push(&akey);
            }
            if want_guard {
                rkeys.push(b"W");
            }
            let mut vals = self.get_many(scope, &rkeys).await?;
            let guard_raw = if want_guard {
                vals.pop().flatten()
            } else {
                None
            };
            let active_raw = if want_state {
                vals.pop().flatten()
            } else {
                None
            };
            let Some(cur_raw) = vals.pop().flatten() else {
                return write_domain(res, dir::NOT_FOUND, 0, facts_bytes(0, 0, 0));
            };
            let cur = decode_entry(cur_raw.as_slice()).ok_or(NeedErr::Invalid)?;
            if expected_version != 0 && cur.version != expected_version {
                return write_state(res, dir::PRECONDITION, cur.version, cur.state);
            }
            let set_state = apply & dir::APPLY_STATE != 0;
            let next_state = if set_state { state } else { cur.state };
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
            let (mut old_ikeys, mut add_ikeys) = (Vec::new(), Vec::new());
            if let Some(target_idxs) = &new_idxs {
                for (name, val) in &cur.indexes {
                    if !target_idxs.iter().any(|(n, v)| n == name && v == val) {
                        old_ikeys.push(index_key(kind, name, val).ok_or(NeedErr::Invalid)?);
                    }
                }
                let mut add_pos = Vec::new();
                for (pos, (name, val)) in target_idxs.iter().enumerate() {
                    if !cur.indexes.iter().any(|(n, v)| n == name && v == val) {
                        add_pos.push(pos);
                        add_ikeys.push(index_key(kind, name, val).ok_or(NeedErr::Invalid)?);
                    }
                }
                if !add_ikeys.is_empty() {
                    let slices: Vec<&[u8]> = add_ikeys.iter().map(Vec::as_slice).collect();
                    let existing = self.get_many(scope, &slices).await?;
                    for (pos, got) in add_pos.into_iter().zip(existing) {
                        if got.is_some() {
                            let code = u64::from(dir::CONFLICT) | ((pos as u64) << 32);
                            res.set(code, cur.version);
                            return res.put1(&facts_bytes(cur.state, 0, 0));
                        }
                    }
                }
            }
            let (mut m_dels, mut m_puts) = (Vec::new(), Vec::new());
            let member = |m: &String| member_key(id, m).ok_or(NeedErr::Invalid);
            if kind == dir::GROUP {
                if apply & dir::APPLY_REPLACE_MEMBERS != 0 {
                    m_dels = self.member_keys(scope, id).await?;
                    m_puts = replaces.iter().map(member).collect::<Result<_, _>>()?;
                } else {
                    m_dels = removes.iter().map(member).collect::<Result<_, _>>()?;
                    m_puts = adds.iter().map(member).collect::<Result<_, _>>()?;
                }
            }
            let active = |s: u32| i64::from(kind == dir::SUBJECT && s == dir::STATE_ACTIVE);
            let active_delta = active(next_state) - active(cur.state);
            let guard = if active_delta < 0 && policy.guard_max_deprovisions != 0 {
                match guard_window_next(guard_raw.as_deref(), crate::authn::now_s(), policy) {
                    Some(nw) => Some((guard_raw, nw)),
                    None => return write_state(res, dir::GUARD, cur.version, cur.state),
                }
            } else {
                None
            };
            let cur_active_raw = if active_delta != 0 { active_raw } else { None };
            let next_active = read_u64(cur_active_raw.as_deref())
                .saturating_add_signed(active_delta)
                .to_be_bytes();
            let mut ops: Vec<Op<'_>> = Vec::with_capacity(
                4 + old_ikeys.len() + add_ikeys.len() * 2 + m_dels.len() + m_puts.len(),
            );
            ops.push(op_cond(scope, &ekey, Some(cur_raw.as_slice())));
            ops.extend(add_ikeys.iter().map(|k| op_cond(scope, k, None)));
            ops.push(op_write(scope, &ekey, Some(&encoded)));
            ops.extend(old_ikeys.iter().map(|k| op_write(scope, k, None)));
            let idb = Some(id.as_bytes());
            ops.extend(add_ikeys.iter().map(|k| op_write(scope, k, idb)));
            ops.extend(m_dels.iter().map(|k| op_write(scope, k, None)));
            ops.extend(m_puts.iter().map(|k| op_write(scope, k, Some(b"1"))));
            if active_delta != 0 {
                ops.push(op_cond(scope, &akey, cur_active_raw.as_deref()));
                ops.push(op_write(scope, &akey, Some(&next_active)));
            }
            push_guard(&mut ops, scope, guard.as_ref());
            if next_state == dir::STATE_INACTIVE || next_state == dir::STATE_ACTIVE {
                push_hold(
                    &mut ops,
                    hscope.as_ref(),
                    hkey.as_deref(),
                    next_state == dir::STATE_ACTIVE,
                );
            }
            let _turn = self.turn(kind).await;
            if self.store.commit(&ops).await.map_err(map_store_err)? == Outcome::Applied {
                if kind == dir::SUBJECT {
                    if next_state == dir::STATE_INACTIVE {
                        self.holds.hold(instance, id);
                    } else if next_state == dir::STATE_ACTIVE {
                        self.holds.release(instance, id);
                    }
                }
                return write_state(res, dir::OK, next_entry.version, next_state);
            }
        }
        Err(NeedErr::Unavailable)
    }

    async fn op_delete(
        &self,
        ctx: DirCtx<'_>,
        kind: u32,
        id: &str,
        expected_version: u64,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        let (scope, instance, policy) = (ctx.scope, ctx.instance, ctx.policy);
        let ekey = entity_key(kind, id).ok_or(NeedErr::Invalid)?;
        let ckey = count_key(kind);
        let (akey, dkey) = (active_key(), gone_key(id.as_bytes()));
        let want_subject = kind == dir::SUBJECT;
        let want_guard = want_subject && policy.guard_max_deprovisions != 0;
        let hscope = want_subject.then(holds_scope).transpose()?;
        let hkey = want_subject.then(|| hold_key(instance, id));
        for _ in 0..MAX_ATTEMPTS {
            let mut rkeys: Vec<&[u8]> = vec![&ekey, &ckey];
            if want_subject {
                rkeys.push(&akey);
            }
            if want_guard {
                rkeys.push(b"W");
            }
            let mut vals = self.get_many(scope, &rkeys).await?;
            let guard_raw = if want_guard {
                vals.pop().flatten()
            } else {
                None
            };
            let active_raw = if want_subject {
                vals.pop().flatten()
            } else {
                None
            };
            let cur_count_raw = vals.pop().flatten();
            let Some(cur_raw) = vals.pop().flatten() else {
                return write_domain(res, dir::NOT_FOUND, 0, facts_bytes(0, 0, 0));
            };
            let cur = decode_entry(cur_raw.as_slice()).ok_or(NeedErr::Invalid)?;
            if expected_version != 0 && cur.version != expected_version {
                return write_state(res, dir::PRECONDITION, cur.version, cur.state);
            }
            let next_count = read_u64(cur_count_raw.as_deref())
                .saturating_sub(1)
                .to_be_bytes();
            let was_active = want_subject && cur.state == dir::STATE_ACTIVE;
            let guard = if was_active && policy.guard_max_deprovisions != 0 {
                match guard_window_next(guard_raw.as_deref(), crate::authn::now_s(), policy) {
                    Some(nw) => Some((guard_raw, nw)),
                    None => return write_state(res, dir::GUARD, cur.version, cur.state),
                }
            } else {
                None
            };
            let cur_active_raw = if was_active { active_raw } else { None };
            let next_active = read_u64(cur_active_raw.as_deref())
                .saturating_sub(1)
                .to_be_bytes();
            let ikey = |(n, v): &(String, Vec<u8>)| index_key(kind, n, v).ok_or(NeedErr::Invalid);
            let ikeys: Vec<_> = cur.indexes.iter().map(ikey).collect::<Result<_, _>>()?;
            let m_dels = match kind {
                dir::GROUP => self.member_keys(scope, id).await?,
                _ => Vec::new(),
            };
            // One commit holds only so many rows; the rest of a larger group's go once it is deleted.
            let mut m_dels = m_dels.chunks(MEMBER_CHUNK);
            let mut ops: Vec<Op<'_>> = Vec::with_capacity(8 + ikeys.len() + MEMBER_CHUNK);
            ops.push(op_cond(scope, &ekey, Some(cur_raw.as_slice())));
            ops.push(op_write(scope, &ekey, None));
            ops.push(op_write(scope, &dkey, Some(b"1")));
            ops.extend(ikeys.iter().map(|k| op_write(scope, k, None)));
            let first = m_dels.next().unwrap_or_default();
            ops.extend(first.iter().map(|k| op_write(scope, k, None)));
            if let Some(raw) = cur_count_raw.as_deref() {
                ops.push(op_cond(scope, &ckey, Some(raw)));
                ops.push(op_write(scope, &ckey, Some(&next_count)));
            }
            if was_active {
                if let Some(raw) = cur_active_raw.as_deref() {
                    ops.push(op_cond(scope, &akey, Some(raw)));
                    ops.push(op_write(scope, &akey, Some(&next_active)));
                }
            }
            push_guard(&mut ops, scope, guard.as_ref());
            push_hold(&mut ops, hscope.as_ref(), hkey.as_deref(), false);
            let _turn = self.turn(kind).await;
            if self.store.commit(&ops).await.map_err(map_store_err)? == Outcome::Applied {
                if kind == dir::SUBJECT {
                    self.holds.hold(instance, id);
                }
                for chunk in m_dels {
                    let rest = chunk.iter().map(|k| op_write(scope, k, None));
                    let _ = self.store.commit(&rest.collect::<Vec<_>>()).await;
                }
                return write_domain(res, dir::OK, 0, facts_bytes(0, 0, 0));
            }
        }
        Err(NeedErr::Unavailable)
    }
}

#[derive(Clone, Copy)]
struct DirCtx<'a> {
    scope: &'a Scope,
    instance: &'a str,
    policy: &'a ProvisioningPolicy,
}

type GuardPlan = (Option<busbar_plugin_sdk::secure::SecureVec>, Vec<u8>);

impl_one! {
    fn op_cond<'a>(scope: &'a Scope, key: &'a [u8], val: Option<&'a [u8]>) -> Op<'a> { match val { Some(value) => Op::Exact { scope, schema: DIR_SCHEMA, key, value }, None => Op::Absent { scope, schema: DIR_SCHEMA, key } } }
    fn op_write<'a>(scope: &'a Scope, key: &'a [u8], val: Option<&'a [u8]>) -> Op<'a> { match val { Some(value) => Op::Put { scope, schema: DIR_SCHEMA, key, value }, None => Op::Delete { scope, schema: DIR_SCHEMA, key } } }
    fn push_guard<'a>(ops: &mut Vec<Op<'a>>, scope: &'a Scope, guard: Option<&'a GuardPlan>) { let Some((cur, nw)) = guard else { return }; ops.push(op_cond(scope, b"W", cur.as_deref())); ops.push(op_write(scope, b"W", Some(nw))); }
    fn guard_window_next(raw: Option<&[u8]>, now: u64, policy: &ProvisioningPolicy) -> Option<Vec<u8>> { let cutoff = now.saturating_sub(policy.guard_window_s.max(1)); let chunks = raw.unwrap_or(&[]).as_chunks::<8>().0; let mut kept: Vec<u64> = chunks.iter().copied().map(u64::from_be_bytes).filter(|&ts| ts > cutoff).collect(); if u64::try_from(kept.len()).unwrap_or(u64::MAX) >= policy.guard_max_deprovisions { return None; } kept.push(now); Some(kept.into_iter().flat_map(u64::to_be_bytes).collect()) }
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

    mod fix1_members {
        use std::collections::BTreeMap;
        use std::time::{Duration, Instant};

        use busbar_host::egress::Accept;
        use busbar_plugin_sdk::auth as a;
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::ffi::KindCode;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::host_side::driver::{Driver, NeedRow};
        use busbar_plugin_sdk::host_side::needs::{
            ConnId, FetchNeed, Needs, OpenNeed, RecordNeed, TlsMode,
        };
        use busbar_plugin_sdk::host_side::{BufQueues, CallStack};
        use busbar_plugin_sdk::need::{api, ChainBytes};
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::Auth;

        use super::*;

        struct DirOnly(EngineDirectory);

        impl Needs for DirOnly {
            async fn open(
                &self,
                _: &Caller<'_>,
                _: OpenNeed<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn starttls(
                &self,
                _: &Caller<'_>,
                _: ConnId,
                _: TlsMode<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn write(
                &self,
                _: &Caller<'_>,
                _: ConnId,
                _: &[u8],
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn read(
                &self,
                _: &Caller<'_>,
                _: ConnId,
                _: u32,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn close(&self, _: &Caller<'_>, _: ConnId, _: bool) {}
            async fn fetch(
                &self,
                _: &Caller<'_>,
                _: FetchNeed<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn secret(
                &self,
                _: &Caller<'_>,
                _: u32,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn record(
                &self,
                _: &Caller<'_>,
                _: RecordNeed<'_>,
                _: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                Err(NeedErr::Denied)
            }
            async fn directory(
                &self,
                cx: &Caller<'_>,
                n: DirNeed<'_>,
                res: &mut NeedOut<'_>,
            ) -> Result<(), NeedErr> {
                self.0.apply(cx, n, res).await
            }
            fn release(&self, _: &Caller<'_>) {}
        }

        /// What each played instance (named by its config) read back, as (count, listed) pairs.
        type SeenMap = BTreeMap<Vec<u8>, Vec<(u64, usize)>>;
        static SEEN: Mutex<SeenMap> = Mutex::new(BTreeMap::new());

        struct Player(Vec<u8>);

        impl Open for Player {
            async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self(config.with(|c| c.to_vec())))
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(a::M_REFRESH);
                d.facts(a::FB_PROVISION);
                d.schema(r#"{"type":"object"}"#);
            }
        }

        async fn create(kind: u32, state: u32) -> String {
            let made = api::directory(api::Dir::Create {
                kind,
                state,
                pull: false,
                document: b"{}",
                indexes: &[],
            });
            made.await.expect("create").id
        }

        async fn change(group: &str, add: &[&str], remove: &[&str]) {
            let changed = api::directory(api::Dir::Apply {
                kind: dir::GROUP,
                id: group,
                expected_version: 0,
                apply: 0,
                state: 0,
                document: b"",
                indexes: &[],
                add,
                remove,
                replace: &[],
            });
            assert_eq!(changed.await.expect("apply").code, dir::OK);
        }

        async fn delete(kind: u32, id: &str) {
            let deleted = api::directory(api::Dir::Delete {
                kind,
                id,
                expected_version: 0,
            });
            assert_eq!(deleted.await.expect("delete").code, dir::OK);
        }

        impl Player {
            async fn note(&self, group: &str) {
                let kind = dir::MEMBER;
                let count = api::directory(api::Dir::Count { kind, scope: group });
                let count = count.await.expect("count").count;
                let listed = api::directory(api::Dir::Scan {
                    kind,
                    scope: group,
                    after: "",
                    limit: 10,
                });
                let listed = listed.await.expect("scan").rows.len();
                crate::lock_of(&SEEN)
                    .entry(self.0.clone())
                    .or_default()
                    .push((count, listed));
            }
        }

        impl Auth for Player {
            async fn refresh(&self, _h: &'static Host) -> Result<Reply, Fail> {
                let one = create(dir::SUBJECT, dir::STATE_ACTIVE).await;
                let two = create(dir::SUBJECT, dir::STATE_ACTIVE).await;
                let group = create(dir::GROUP, 0).await;
                let (kind, id) = (dir::GROUP, group.as_str());
                let got = api::directory(api::Dir::Get { kind, id });
                let got = got.await.expect("get");
                assert_eq!((got.id.as_str(), got.document.as_slice()), (id, &b"{}"[..]));
                change(&group, &[&one, &two], &[]).await;
                change(&group, &[&two], &[]).await;
                self.note(&group).await;
                change(&group, &[], &[&two]).await;
                self.note(&group).await;
                change(&group, &[&two], &[]).await;
                delete(dir::SUBJECT, &two).await;
                self.note(&group).await;
                delete(dir::GROUP, &group).await;
                self.note(&group).await;
                Ok(Reply::new())
            }
        }

        mod player_fx {
            use super::*;
            busbar_plugin_sdk::plugin!(Auth, Player, name: "fix1-directory-player");
        }

        /// The members read back after: adds, a remove, the deletion of a member, the deletion of the group.
        fn play(name: &str) -> Vec<(u64, usize)> {
            let (store, _held) = crate::journal::fixture::store(name);
            let policies = HashMap::from([("scim".into(), ProvisioningPolicy::default())]);
            let directory = EngineDirectory::new(store, policies, Arc::default());
            let linked = busbar_host::Linked {
                alias: "fix1-directory-player",
                plugin: &player_fx::PLUGIN,
            };
            let image = busbar_host::admit(linked, 0).expect("admitted");
            let config = format!(r#"{{"play":"{name}"}}"#).into_bytes();
            let (inst, _) = image
                .open::<a::Marker>("scim", &config, None, Accept::default())
                .expect("opens");
            let proxy = a::Proxy::bind(Arc::clone(&inst)).expect("an auth proxy");
            let needs = DirOnly(directory);
            let caller = Caller {
                plugin: &inst.identity,
                kind: KindCode::Auth,
                name: &inst.name,
                instance: inst.id,
                slot: inst.slot,
                chain: 1,
                deadline: Instant::now() + Duration::from_secs(10),
                stack: CallStack::default(),
                out_of_process: false,
                mono_ns: 0,
                limits: inst.limits,
            };
            let row = NeedRow::of(KindCode::Auth, false).with_directory();
            let mut driver = Driver::new(&needs, caller).with_row(row);
            crate::journal::fixture::run(async {
                let out = BufQueues::global().acquire(busbar_host::image::OUT_MAX);
                proxy.refresh(&mut driver, out).await.expect("plays");
            });
            crate::lock_of(&SEEN).remove(&config).expect("played")
        }

        #[test]
        fn fix1_a_groups_member_count_is_its_member_rows() {
            assert_eq!(play("fix1-dir-count")[..2], [(2, 2), (1, 1)]);
        }

        #[test]
        fn fix1_a_deleted_member_or_group_leaves_no_membership() {
            assert_eq!(play("fix1-dir-delete")[2..], [(1, 1), (0, 0)]);
        }
    }
}
