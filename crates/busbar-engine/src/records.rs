// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane-instance key-value records (`LOOKUP`, `STORE`, `DELETE`, `COMMIT`).
//!
//! `LK_CALLER` records are scoped by core to the verified subject (unreadable without one); `LK_CHAIN` is not
//! served here. Backed by [`PluginRecords`] when a store is open, otherwise process memory.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::plane::{LK_CALLER, LK_CHAIN, LK_PREFIX, LK_RETAIN};

use crate::store::{expiry, plugin_key, sized, PluginRecords, RecOp, RecOutcome, RecordsDenied};

const TTL_MAX: Duration = Duration::from_secs(30 * 24 * 3600);
const ROWS_MAX: usize = 100_000;
const BYTES_MAX: usize = 256 << 20;
// The caller scope (no SHA-256 a subject reaches) holding the write-order markers of `LK_RETAIN` records.
const RETAINED: [u8; 32] = [0xff; 32];

type Row = (busbar_plugin_sdk::secure::SecureVec, Option<Instant>);
// The rows, their key and value bytes, and when expired rows were last reaped.
type Rows = (BTreeMap<Vec<u8>, Row>, usize, Option<Instant>);

/// The live records one lookup found: each key and value.
pub type Found = Vec<(Vec<u8>, busbar_plugin_sdk::secure::SecureVec)>;

/// Key-value records for one plane instance, backed by [`PluginRecords`] or in-memory storage.
#[derive(Clone, Debug, Default)]
pub struct Records {
    rows: Arc<Mutex<Rows>>,
    store: Option<(Arc<PluginRecords>, String, String)>,
    retain: Option<(u64, Arc<tokio::sync::Mutex<Retained>>)>,
}

// Whether the ring is what the stored markers say, then each `LK_RETAIN` record's expiry (UTC seconds, 0: none)
// and `plugin_key`, oldest written first.
type Retained = (bool, VecDeque<(u64, Vec<u8>)>);

fn scoped(flags: u32, subject: Option<&str>, key: &[u8]) -> Option<Vec<u8>> {
    let mut at = Vec::with_capacity(key.len() + 2 + subject.map_or(0, str::len));
    if flags & LK_CALLER != 0 {
        at.push(1);
        at.extend_from_slice(subject?.as_bytes());
        at.push(0);
    } else {
        at.push(0);
    }
    at.extend_from_slice(key);
    Some(at)
}

fn live(row: &Row, now: Instant) -> bool {
    row.1.is_none_or(|expiry| expiry > now)
}

impl_one! {
    // The caller scope and record key of a `plugin_key`.
    fn unkeyed(at: &[u8]) -> Option<(Option<&[u8; 32]>, &[u8])> { match at.split_first()? { (0, key) => Some((None, key)), (_, rest) => rest.split_first_chunk().map(|(scope, key)| (Some(scope), key)) } }
    // The `plugin_key` of the marker holding the place of the record at `at` in the write order.
    fn marker(at: &[u8]) -> Vec<u8> { plugin_key(Some(&RETAINED), &busbar_crypto::sha256(at)) }
}

impl Records {
    fn rows(&self) -> MutexGuard<'_, Rows> {
        crate::lock_of(&self.rows)
    }

    /// Stores a record in memory; returns whether it was applied.
    pub fn store(
        &self,
        flags: u32,
        ttl_s: u64,
        key: &[u8],
        value: &[u8],
        subject: Option<&str>,
    ) -> bool {
        if flags & LK_CHAIN != 0 || sized(key, value).is_err() {
            return false;
        }
        let Some(at) = scoped(flags, subject, key) else {
            return false;
        };
        let now = Instant::now();
        let expiry = (ttl_s > 0).then(|| now + Duration::from_secs(ttl_s).min(TTL_MAX));
        let mut held = self.rows();
        let (rows, bytes, reaped) = &mut *held;
        let (key_len, size) = (at.len(), at.len() + value.len());
        let fits = |rows: &BTreeMap<Vec<u8>, Row>, bytes: usize| {
            let old = rows.get(&at).map(|(old, _)| key_len + old.len());
            rows.len() - usize::from(old.is_some()) < ROWS_MAX
                && bytes - old.unwrap_or(0) + size <= BYTES_MAX
        };
        if !fits(rows, *bytes) && reaped.is_none_or(|at| now >= at + Duration::from_secs(1)) {
            // Reap expired entries lazily only when hitting a cap, at most once a second.
            *reaped = Some(now);
            rows.retain(|_, row| live(row, now));
            *bytes = rows.iter().map(|(key, row)| key.len() + row.0.len()).sum();
        }
        if !fits(rows, *bytes) {
            return false;
        }
        *bytes += size;
        if let Some((old, _)) = rows.insert(at, (value.into(), expiry)) {
            *bytes -= key_len + old.len();
        }
        true
    }

    /// Deletes a record from memory; returns whether it was applied.
    pub fn delete(&self, flags: u32, key: &[u8], subject: Option<&str>) -> bool {
        let Some(at) = scoped(flags & !LK_CHAIN, subject, key) else {
            return false;
        };
        let mut rows = self.rows();
        if let Some((old, _)) = rows.0.remove(&at) {
            rows.1 -= at.len() + old.len();
        }
        true
    }

    /// Looks up live records in memory (exact key or `LK_PREFIX` scan, bounded by `limit`).
    pub fn lookup(&self, flags: u32, limit: u32, key: &[u8], subject: Option<&str>) -> Found {
        if flags & LK_CHAIN != 0 {
            return Vec::new();
        }
        let Some(at) = scoped(flags, subject, key) else {
            return Vec::new();
        };
        let skip = at.len() - key.len();
        let now = Instant::now();
        let rows = &self.rows().0;
        if flags & LK_PREFIX == 0 {
            return rows
                .get(&at)
                .filter(|row| live(row, now) && limit > 0)
                .map(|(value, _)| vec![(key.to_vec(), value.as_slice().into())])
                .unwrap_or_default();
        }
        rows.range(at.clone()..)
            .take_while(|(stored, _)| stored.starts_with(&at))
            .filter(|(_, row)| live(row, now))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|(stored, (value, _))| {
                let key = stored.get(skip..).unwrap_or_default();
                (key.to_vec(), value.as_slice().into())
            })
            .collect()
    }
}

impl Records {
    /// Backs records for `(stamp, instance)` with persistent [`PluginRecords`].
    pub fn in_store(records: Arc<PluginRecords>, stamp: &str, instance: &str) -> Self {
        Self {
            store: Some((records, stamp.to_owned(), instance.to_owned())),
            ..Self::default()
        }
    }

    fn text(caller: Option<&[u8; 32]>) -> Option<String> {
        caller.map(|scope| scope.iter().map(|b| format!("{b:02x}")).collect())
    }

    // Returns `Some(None)` for instance-scoped ops, `None` when `LK_CALLER` lacks a verified caller scope.
    fn scope(flags: u32, caller: Option<&[u8; 32]>) -> Option<Option<&[u8; 32]>> {
        if flags & LK_CALLER == 0 {
            Some(None)
        } else {
            caller.map(Some)
        }
    }

    impl_one! {
        /// Caps `LK_RETAIN` records at `max` (`None` or 0 rejects `LK_RETAIN` writes).
        #[must_use]
        pub fn retaining(mut self, max: Option<u64>) -> Self { self.retain = max.map(|max| (max, Arc::default())); self }
        /// Keeps the rows, and their write order, that the last generation held in memory: without a store they live nowhere else.
        pub(crate) fn resume(&mut self, old: &Self) { if self.store.is_some() || old.store.is_some() { return; } self.rows = Arc::clone(&old.rows); if let (Some((_, ring)), Some((_, held))) = (&mut self.retain, &old.retain) { *ring = Arc::clone(held); } }
        /// Stores a record in the configured backing store or memory.
        pub async fn put(&self, flags: u32, ttl_s: u64, key: &[u8], value: &[u8], caller: Option<&[u8; 32]>) -> bool { flags & LK_CHAIN == 0 && self.apply(flags, key, Some((value, ttl_s)), caller).await }
        /// Deletes a record from the configured backing store or memory.
        pub async fn remove(&self, flags: u32, key: &[u8], caller: Option<&[u8; 32]>) -> bool { self.apply(flags & !LK_RETAIN, key, None, caller).await }

        // One PUT (value, TTL) or DELETE and the ring's rows `beside` it, in one commit; memory keeps no markers.
        async fn raw(&self, scope: Option<&[u8; 32]>, key: &[u8], value: Option<(&[u8], u64)>, beside: &[(Vec<u8>, Option<busbar_plugin_sdk::secure::SecureVec>)]) -> bool {
            if let Some((records, stamp, name)) = &self.store {
                let caller = scope.is_some(); let op = value.map_or(RecOp::Del { key, caller }, |(value, ttl_s)| RecOp::Put { key, value, ttl_s, caller, sealed: false });
                return matches!(records.commit_beside((stamp, name), scope, &[op], beside).await, Ok(RecOutcome::Applied));
            }
            let own = |scope: Option<&[u8; 32]>| (if scope.is_some() { LK_CALLER } else { 0 }, Self::text(scope)); let (flags, who) = own(scope);
            if !value.map_or_else(|| self.delete(flags, key, who.as_deref()), |(v, ttl_s)| self.store(flags, ttl_s, key, v, who.as_deref())) { return false; }
            for (old, _) in beside.iter().filter(|(_, row)| row.is_none()) { if let Some((scope, key)) = unkeyed(old) { let (flags, who) = own(scope); self.delete(flags, key, who.as_deref()); } }
            true
        }

        // The ring (its markers read once, and again after a write whose outcome is not known), kept locked when it
        // tracks one of `keys` or `keep` adds one, so a write and its tracking are one step; `None`: the markers cannot
        // be read.
        async fn ring(&self, keep: bool, keys: &[Vec<u8>]) -> Option<Option<tokio::sync::MutexGuard<'_, Retained>>> {
            let Some((_, held)) = &self.retain else { return Some(None); };
            let mut held = held.lock().await;
            if let (false, Some((records, stamp, name))) = (held.0, &self.store) {
                let mut rows = records.all((stamp, name), &RETAINED).await.ok()?;
                rows.sort_unstable_by(|(_, a), (_, b)| a.cmp(b));
                held.1 = rows.into_iter().filter_map(|(until, row)| Some((until, row.get(8..)?.to_vec()))).collect();
            }
            held.0 = true;
            let tracked = keep || keys.iter().any(|at| held.1.iter().any(|(_, k)| k == at));
            Some(tracked.then_some(held))
        }

        // One PUT or DELETE and its retention in one commit: the record, its marker, and the records past the cap (an
        // expired one before the oldest) with theirs. The ring moves only once that commit is known to have landed.
        async fn apply(&self, flags: u32, key: &[u8], value: Option<(&[u8], u64)>, caller: Option<&[u8; 32]>) -> bool {
            let (keep, max) = (flags & LK_RETAIN != 0, self.retain.as_ref().map_or(0, |r| r.0));
            let Some(scope) = Self::scope(flags, caller).filter(|_| !keep || max > 0) else { return false; };
            let at = plugin_key(scope, key);
            let Some(mut ring) = self.ring(keep, std::slice::from_ref(&at)).await else { return false; };
            let Some(ring) = ring.as_deref_mut() else { return self.raw(scope, key, value, &[]).await; };
            let ((body, ttl_s), now) = (value.unwrap_or_default(), crate::authn::now_s());
            if sized(key, body).is_err() { return false; }
            let (due, kept): (Vec<_>, Vec<_>) = ring.1.iter().filter(|(_, k)| *k != at).partition(|(until, _)| (1..=now).contains(until));
            // At most this many go with one write, so a lowered cap is reached over several.
            let past = if keep { (due.len() + kept.len() + 1).saturating_sub(usize::try_from(max).unwrap_or(usize::MAX)).min(16) } else { 0 };
            let gone: Vec<Vec<u8>> = due.into_iter().chain(kept).take(past).map(|(_, k)| k.clone()).collect();
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
            let place = keep.then(|| crate::store::envelope(expiry(now, ttl_s), &[&nanos.to_be_bytes()[..], &at[..]].concat()));
            let mut beside = vec![(marker(&at), place)];
            for old in &gone { beside.push((old.clone(), None)); beside.push((marker(old), None)); }
            ring.0 = false; if !self.raw(scope, key, value, &beside).await { return false; } ring.0 = true;
            ring.1.retain(|(_, k)| *k != at && !gone.contains(k));
            if keep { ring.1.push_back((expiry(now, ttl_s), at)); }
            true
        }
    }

    /// Looks up live records (exact key or `LK_PREFIX` scan, bounded by `limit`).
    pub async fn find(
        &self,
        flags: u32,
        limit: u32,
        key: &[u8],
        caller: Option<&[u8; 32]>,
    ) -> Found {
        let Some((records, stamp, name)) = &self.store else {
            return self.lookup(flags, limit, key, Self::text(caller).as_deref());
        };
        let Some(scope) = Self::scope(flags, caller).filter(|_| flags & LK_CHAIN == 0) else {
            return Vec::new();
        };
        if flags & LK_PREFIX != 0 {
            return records
                .list((stamp, name), scope, key, limit)
                .await
                .unwrap_or_default();
        }
        if limit == 0 {
            return Vec::new();
        }
        match records.get((stamp, name), scope, key, false).await {
            Ok(Some(value)) => vec![(key.to_vec(), value)],
            _ => Vec::new(),
        }
    }

    impl_one! {
        /// Batches multiple exact-key lookups into one `M_READ`; prefix lookups scan individually. A failed batch is read
        /// again key by key, so one unreadable row hides no other; a store that does not answer is an error, never a miss.
        pub async fn find_many(&self, lookups: &[(u32, u32, Vec<u8>)], caller: Option<&[u8; 32]>) -> Result<Vec<Found>, RecordsDenied> { let Some((records, stamp, name)) = &self.store else { let text = Self::text(caller); return Ok(lookups.iter().map(|(f, lim, k)| self.lookup(*f, *lim, k, text.as_deref())).collect()); }; let lost = |why: RecordsDenied| { if why == RecordsDenied::Unavailable { return Err(why); } crate::pipeline::warn(&format!("records: a LOOKUP of `{name}` failed and reads as absent: {why:?}")); Ok(()) }; let mut out = vec![Found::new(); lookups.len()]; let mut exact_pos = Vec::new(); let mut exact_req = Vec::new(); for (idx, (flags, limit, key)) in lookups.iter().enumerate() { let Some(scope) = Self::scope(*flags, caller).filter(|_| flags & LK_CHAIN == 0) else { continue; }; if flags & LK_PREFIX != 0 { match records.list((stamp, name), scope, key, *limit).await { Ok(hits) => out[idx] = hits, Err(why) => lost(why)? } } else if *limit > 0 && key.len() <= 1024 { exact_pos.push((idx, key.as_slice())); exact_req.push((scope, key.as_slice(), false)); } }
            let vals = match records.get_many((stamp, name), &exact_req).await { Ok(vals) => vals, Err(_) => { let mut vals = Vec::with_capacity(exact_req.len()); for &(scope, key, sealed) in &exact_req { vals.push(match records.get((stamp, name), scope, key, sealed).await { Ok(val) => val, Err(why) => { lost(why)?; None } }); } vals } };
            for ((idx, key), val) in exact_pos.into_iter().zip(vals) { if let Some(v) = val { out[idx] = vec![(key.to_vec(), v)]; } } Ok(out) }
    }

    impl_one! {
        /// Executes a plane `COMMIT` batch, returning `(outcome, failed_op, refusal_status)`.
        pub async fn commit(&self, raw: &[u8], caller: Option<&[u8; 32]>) -> (u32, u32, u32) {
            use busbar_plugin_sdk::fail::refused::{R_DENIED, R_INVALID, R_UNSUPPORTED};
            use busbar_plugin_sdk::records::commit::{APPLIED, CONFLICT};
            let Ok(ops) = crate::store::commit_ops(raw) else { return (0, 0, R_INVALID); };
            let caller_bound = ops.iter().any(|op| matches!(op, RecOp::Absent { caller: true, .. } | RecOp::Present { caller: true, .. } | RecOp::Equals { caller: true, .. } | RecOp::Put { caller: true, .. } | RecOp::Del { caller: true, .. }));
            if caller_bound && caller.is_none() { return (0, 0, R_DENIED); }
            let written = |op: &RecOp<'_>| match *op { RecOp::Put { key, caller: own, .. } | RecOp::Del { key, caller: own } => Some(plugin_key(caller.filter(|_| own), key)), _ => None };
            let keys: Vec<_> = ops.iter().filter_map(written).collect();
            let Some(mut ring) = self.ring(false, &keys).await else { return (0, 0, R_UNSUPPORTED); };
            let Some((records, stamp, name)) = &self.store else {
                let who = Self::text(caller);
                let now = Instant::now();
                let mut held = self.rows();
                let (rows, bytes, reaped) = &mut *held;
                let at_of = |c: bool, k: &[u8]| scoped(if c { LK_CALLER } else { 0 }, who.as_deref(), k);
                for (idx, op) in ops.iter().enumerate() {
                    let ok = match *op {
                        RecOp::Absent { key, caller: c } => at_of(c, key).is_some_and(|at| !rows.get(&at).is_some_and(|r| live(r, now))),
                        RecOp::Present { key, caller: c } => at_of(c, key).is_some_and(|at| rows.get(&at).is_some_and(|r| live(r, now))),
                        RecOp::Equals { key, value, caller: c } => at_of(c, key).is_some_and(|at| rows.get(&at).filter(|r| live(r, now)).is_some_and(|r| r.0.as_slice() == value)),
                        RecOp::Put { .. } | RecOp::Del { .. } => true,
                    };
                    if !ok { return (CONFLICT, u32::try_from(idx).unwrap_or(u32::MAX), 0); }
                }
                for op in &ops {
                    if let RecOp::Put { key, value, caller: c, .. } = *op {
                        if sized(key, value).is_err() { return (0, 0, R_INVALID); }
                        if at_of(c, key).is_none() { return (0, 0, R_DENIED); }
                    }
                }
                let mut add_rows = 0usize;
                let mut add_bytes = 0usize;
                for op in &ops {
                    let RecOp::Put { key, value, caller: c, .. } = *op else { continue; };
                    if let Some(at) = at_of(c, key) {
                        if !rows.contains_key(&at) { add_rows += 1; add_bytes = add_bytes.saturating_add(at.len()); }
                        add_bytes = add_bytes.saturating_add(value.len());
                    }
                }
                if rows.len().saturating_add(add_rows) > ROWS_MAX || bytes.saturating_add(add_bytes) > BYTES_MAX {
                    // At most once a second, as `store` does.
                    if reaped.is_none_or(|at| now >= at + Duration::from_secs(1)) { *reaped = Some(now); rows.retain(|k, r| live(r, now) || { *bytes = bytes.saturating_sub(k.len() + r.0.len()); false }); }
                    if rows.len().saturating_add(add_rows) > ROWS_MAX || bytes.saturating_add(add_bytes) > BYTES_MAX {
                        return (0, 0, R_INVALID);
                    }
                }
                for op in &ops {
                    match *op {
                        RecOp::Put { key, value, ttl_s, caller: c, .. } => { if let Some(at) = at_of(c, key) { let exp = (ttl_s > 0).then(|| now + Duration::from_secs(ttl_s).min(TTL_MAX)); let klen = at.len(); *bytes += klen + value.len(); if let Some((old, _)) = rows.insert(at, (value.into(), exp)) { *bytes = bytes.saturating_sub(klen + old.len()); } } }
                        RecOp::Del { key, caller: c } => { if let Some(at) = at_of(c, key) { let klen = at.len(); if let Some((old, _)) = rows.remove(&at) { *bytes = bytes.saturating_sub(klen + old.len()); } } }
                        _ => {}
                    }
                }
                if let Some(ring) = ring.as_mut() { ring.1.retain(|(_, k)| !keys.contains(k)); }
                return (APPLIED, 0, 0);
            };
            let beside: Vec<_> = keys.iter().filter(|_| ring.is_some()).map(|k| (marker(k), None)).collect();
            if let Some(ring) = ring.as_mut() { ring.0 = false; }
            let done = records.commit_beside((stamp, name), caller, &ops, &beside).await;
            if let (Some(ring), Ok(outcome)) = (ring.as_mut(), &done) { ring.0 = true; if *outcome == RecOutcome::Applied { ring.1.retain(|(_, k)| !keys.contains(k)); } }
            match done {
                Ok(RecOutcome::Applied) => (APPLIED, 0, 0),
                Ok(RecOutcome::Conflict(failed)) => (CONFLICT, failed, 0),
                Err(RecordsDenied::Limit | RecordsDenied::Invalid) => (0, 0, R_INVALID),
                Err(_) => (0, 0, R_DENIED),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retained_records_are_bounded_at_the_planes_retain_max() {
        use busbar_plugin_sdk::plane::LK_RETAIN;
        let unbounded = Records::default();
        assert!(
            !unbounded.put(LK_RETAIN, 0, b"t1", b"v", None).await,
            "a plane that states no D_RETAIN_MAX gets P_STORE_FAILED for an LK_RETAIN STORE"
        );
        let records = Records::default().retaining(Some(2));
        for key in [&b"t1"[..], b"t2", b"t3"] {
            assert!(records.put(LK_RETAIN, 0, key, b"v", None).await);
        }
        assert!(
            records.find(0, 1, b"t1", None).await.is_empty(),
            "the oldest-written one is deleted"
        );
        assert_eq!(records.find(0, 1, b"t3", None).await.len(), 1);
        assert!(
            records.put(0, 0, b"plain", b"v", None).await,
            "a plain STORE is not bounded"
        );
    }

    #[test]
    fn a_record_is_read_back_by_its_key_or_prefix_until_deleted() {
        let records = Records::default();
        assert!(records.store(0, 0, b"s/1", b"one", None));
        assert!(records.store(0, 0, b"s/2", b"two", None));
        assert!(records.store(0, 0, b"t/1", b"other", None));
        let read = records.lookup(0, 1, b"s/1", None);
        let [(key, value)] = read.as_slice() else {
            panic!("one record: {read:?}");
        };
        assert_eq!((&key[..], &value[..]), (&b"s/1"[..], &b"one"[..]));
        let listed = records.lookup(LK_PREFIX, 10, b"s/", None);
        assert_eq!(listed.len(), 2);
        assert!(records.delete(0, b"s/1", None));
        assert!(records.lookup(0, 1, b"s/1", None).is_empty());
    }

    #[test]
    fn a_caller_scoped_record_is_its_subjects_alone() {
        let records = Records::default();
        assert!(records.store(LK_CALLER, 0, b"k", b"v", Some("vk_a")));
        assert!(records.lookup(LK_CALLER, 1, b"k", Some("vk_b")).is_empty());
        assert!(records.lookup(0, 1, b"k", Some("vk_a")).is_empty());
        assert_eq!(records.lookup(LK_CALLER, 1, b"k", Some("vk_a")).len(), 1);
        assert!(!records.store(LK_CALLER, 0, b"k", b"v", None));
        assert!(!records.store(LK_CHAIN, 0, b"k", b"v", None));
    }

    fn fix1_stored(
        id: &str,
    ) -> (
        Arc<crate::store::PluginRecords>,
        crate::journal::fixture::Held,
    ) {
        let (core, held) = crate::journal::fixture::store(id);
        let precs = crate::store::PluginRecords::new(core, Some(&[7; 32]));
        (Arc::new(precs), held)
    }

    async fn fix1_kept(records: &Records, key: &[u8]) -> bool {
        !records.find(0, 1, key, None).await.is_empty()
    }

    #[test]
    fn fix1_an_unreadable_row_hides_no_other_of_its_batch() {
        let (precs, _held) = fix1_stored("fix1-records-sealed");
        let records = Records::in_store(Arc::clone(&precs), "p", "i");
        crate::journal::fixture::run(async {
            assert!(records.put(0, 0, b"a", b"v", None).await);
            let sealed = (&b"s"[..], 0, true);
            let wrote = precs.write(("p", "i"), None, b"b", Some(sealed)).await;
            assert_eq!(wrote, Ok(()));
            let asked = [(0, 1, b"a".to_vec()), (0, 1, b"b".to_vec())];
            let found = format!("{:?}", records.find_many(&asked, None).await);
            let one = "[[([97], SecureVec { len: 1 })], []]";
            assert!(found.contains(one), "{found}");
        });
    }

    #[test]
    fn fix1_a_store_that_does_not_answer_is_no_miss() {
        let (precs, held) = fix1_stored("fix1-records-outage");
        let records = Records::in_store(precs, "p", "i");
        crate::journal::fixture::run(async {
            assert!(records.put(0, 0, b"a", b"v", None).await);
            crate::audit::lock(&held).reads.extend([true; 16]);
            let asked = [(0, 1, b"a".to_vec()), (0, 1, b"b".to_vec())];
            let found = format!("{:?}", records.find_many(&asked, None).await);
            assert!(found.starts_with("Err"), "{found}");
        });
    }

    #[test]
    fn fix1_the_retain_cap_counts_records_an_earlier_process_wrote() {
        use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
        let (precs, _held) = fix1_stored("fix1-records-restart");
        crate::journal::fixture::run(async {
            let first = Records::in_store(Arc::clone(&precs), "p", "i").retaining(Some(2));
            assert!(first.put(KEEP, 0, b"t1", b"v", None).await);
            assert!(first.put(KEEP, 0, b"t2", b"v", None).await);
            let second = Records::in_store(Arc::clone(&precs), "p", "i").retaining(Some(2));
            assert!(second.put(KEEP, 0, b"t3", b"v", None).await);
            assert!(!fix1_kept(&second, b"t1").await, "the oldest goes");
            assert!(fix1_kept(&second, b"t2").await);
            assert!(fix1_kept(&second, b"t3").await);
        });
    }

    #[test]
    fn fix1_racing_retained_writes_stay_within_the_cap() {
        use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
        let (precs, held) = fix1_stored("fix1-records-race");
        let records = Records::in_store(precs, "p", "i").retaining(Some(1));
        let (arrived, go) = crate::audit::lock(&held).hold();
        let (done, finished) = std::sync::mpsc::channel();
        let (one, two) = (records.clone(), records.clone());
        let a = std::thread::spawn(move || {
            crate::journal::fixture::run(one.put(KEEP, 0, b"a", b"v", None))
        });
        arrived.recv().expect("the first write reached the store");
        let b = std::thread::spawn(move || {
            let stored = crate::journal::fixture::run(two.put(KEEP, 0, b"b", b"v", None));
            let _ = done.send(());
            stored
        });
        let _ = finished.recv_timeout(Duration::from_millis(500));
        go.send(()).expect("the first write is let go");
        assert!(a.join().expect("a"));
        assert!(b.join().expect("b"));
        let (a, b) = crate::journal::fixture::run(async {
            (
                fix1_kept(&records, b"a").await,
                fix1_kept(&records, b"b").await,
            )
        });
        assert!(a != b, "exactly one is kept: a {a}, b {b}");
    }

    #[test]
    fn fix1_a_refused_retained_write_evicts_nothing() {
        use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
        let (precs, _held) = fix1_stored("fix1-records-refused");
        let records = Records::in_store(precs, "p", "i").retaining(Some(2));
        crate::journal::fixture::run(async {
            assert!(records.put(KEEP, 0, b"t1", b"v", None).await);
            assert!(records.put(KEEP, 0, b"t2", b"v", None).await);
            assert!(!records.put(KEEP, 0, &[b'k'; 1025], b"v", None).await);
            assert!(fix1_kept(&records, b"t1").await);
            assert!(fix1_kept(&records, b"t2").await);
        });
    }

    #[tokio::test]
    async fn fix1_a_deleted_or_plainly_rewritten_record_leaves_the_retain_order() {
        use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
        let records = Records::default().retaining(Some(2));
        assert!(records.put(KEEP, 0, b"t1", b"v", None).await);
        assert!(records.put(KEEP, 0, b"t2", b"v", None).await);
        assert!(records.remove(0, b"t2", None).await);
        assert!(records.put(KEEP, 0, b"t3", b"v", None).await);
        assert!(
            fix1_kept(&records, b"t1").await,
            "a deleted one holds no place"
        );

        let records = Records::default().retaining(Some(2));
        assert!(records.put(KEEP, 0, b"r", b"v", None).await);
        assert!(records.put(0, 0, b"r", b"w", None).await);
        for key in [&b"x"[..], b"y", b"z"] {
            assert!(records.put(KEEP, 0, key, b"v", None).await);
        }
        assert!(
            fix1_kept(&records, b"r").await,
            "a plain record is never evicted"
        );
    }

    #[tokio::test]
    async fn fix1_an_expired_retained_record_goes_before_a_live_older_one() {
        use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
        let records = Records::default().retaining(Some(2));
        assert!(records.put(KEEP, 0, b"a", b"v", None).await);
        assert!(records.put(KEEP, 1, b"b", b"v", None).await);
        tokio::time::sleep(Duration::from_millis(2_100)).await;
        assert!(records.put(KEEP, 0, b"c", b"v", None).await);
        assert!(fix1_kept(&records, b"a").await, "a live record was evicted");
        assert!(fix1_kept(&records, b"c").await);
    }

    #[tokio::test]
    async fn fix1_a_retain_max_of_zero_refuses_the_write() {
        use busbar_plugin_sdk::plane::LK_RETAIN as KEEP;
        let records = Records::default().retaining(Some(0));
        assert!(!records.put(KEEP, 0, b"a", b"v", None).await);
        assert!(!fix1_kept(&records, b"a").await);
    }

    #[test]
    fn fix1_records_in_memory_are_bounded_by_size() {
        let records = Records::default();
        assert!(!records.store(0, 0, b"big", &vec![0; 64 * 1024 + 1], None));
        assert!(!records.store(0, 0, &[b'k'; 1025], b"v", None));
        let value = vec![0; 64 * 1024];
        let stored = (0..4_200u32)
            .take_while(|i| records.store(0, 0, &i.to_be_bytes(), &value, None))
            .count();
        assert!((4_000..4_200).contains(&stored), "{stored} were stored");
        assert!(records.delete(0, &0u32.to_be_bytes(), None));
        assert!(
            records.store(0, 0, b"next", &value, None),
            "a delete makes room"
        );
    }
}
