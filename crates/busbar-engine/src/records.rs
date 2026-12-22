// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane-instance key-value records (`LOOKUP`, `STORE`, `DELETE`, `COMMIT`).
//!
//! `LK_CALLER` records are scoped by core to the verified subject (unreadable without one); `LK_CHAIN` is not
//! served here. Backed by [`PluginRecords`] when a store is open, otherwise process memory.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::plane::{LK_CALLER, LK_CHAIN, LK_PREFIX, LK_RETAIN};

use crate::store::{PluginRecords, RecOp, RecOutcome, RecordsDenied};

const TTL_MAX: Duration = Duration::from_secs(30 * 24 * 3600);
const ROWS_MAX: usize = 100_000;

type Row = (Vec<u8>, Option<Instant>);

/// Key-value records for one plane instance, backed by [`PluginRecords`] or in-memory storage.
#[derive(Clone, Debug, Default)]
pub struct Records {
    rows: Arc<Mutex<BTreeMap<Vec<u8>, Row>>>,
    store: Option<(Arc<PluginRecords>, String, String)>,
    retain: Option<(u64, Arc<Mutex<Retained>>)>,
}

type Retained = std::collections::VecDeque<(u32, Option<[u8; 32]>, Vec<u8>)>;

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

impl Records {
    fn rows(&self) -> MutexGuard<'_, BTreeMap<Vec<u8>, Row>> {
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
        if flags & LK_CHAIN != 0 {
            return false;
        }
        let Some(at) = scoped(flags, subject, key) else {
            return false;
        };
        let now = Instant::now();
        let expiry = (ttl_s > 0).then(|| now + Duration::from_secs(ttl_s).min(TTL_MAX));
        let mut rows = self.rows();
        if rows.len() >= ROWS_MAX && !rows.contains_key(&at) {
            // Reap expired entries lazily only when hitting the cap.
            let expired: Vec<Vec<u8>> = rows
                .iter()
                .filter(|(_, row)| !live(row, now))
                .map(|(key, _)| key.clone())
                .collect();
            for key in expired {
                rows.remove(&key);
            }
            if rows.len() >= ROWS_MAX {
                return false;
            }
        }
        rows.insert(at, (value.to_vec(), expiry));
        true
    }

    /// Deletes a record from memory; returns whether it was applied.
    pub fn delete(&self, flags: u32, key: &[u8], subject: Option<&str>) -> bool {
        let Some(at) = scoped(flags & !LK_CHAIN, subject, key) else {
            return false;
        };
        self.rows().remove(&at);
        true
    }

    /// Looks up live records in memory (exact key or `LK_PREFIX` scan, bounded by `limit`).
    pub fn lookup(
        &self,
        flags: u32,
        limit: u32,
        key: &[u8],
        subject: Option<&str>,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        if flags & LK_CHAIN != 0 {
            return Vec::new();
        }
        let Some(at) = scoped(flags, subject, key) else {
            return Vec::new();
        };
        let skip = at.len() - key.len();
        let now = Instant::now();
        let rows = self.rows();
        if flags & LK_PREFIX == 0 {
            return rows
                .get(&at)
                .filter(|row| live(row, now) && limit > 0)
                .map(|(value, _)| vec![(key.to_vec(), value.clone())])
                .unwrap_or_default();
        }
        rows.range(at.clone()..)
            .take_while(|(stored, _)| stored.starts_with(&at))
            .filter(|(_, row)| live(row, now))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|(stored, (value, _))| {
                let key = stored.get(skip..).unwrap_or_default();
                (key.to_vec(), value.clone())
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
        /// Caps `LK_RETAIN` records at `max` (`None` rejects `LK_RETAIN` writes).
        #[must_use]
        pub fn retaining(mut self, max: Option<u64>) -> Self { self.retain = max.map(|max| (max, Arc::default())); self }
    }

    async fn retained(&self, flags: u32, key: &[u8], caller: Option<&[u8; 32]>) -> bool {
        let scope = Self::scope(flags, caller).filter(|_| flags & LK_CHAIN == 0);
        let Some(((max, held), scope)) = self.retain.as_ref().zip(scope) else {
            return false;
        };
        let at = (flags & LK_CALLER, scope.copied(), key.to_vec());
        let gone: Vec<_> = {
            let mut held = crate::lock_of(held);
            held.retain(|h| *h != at);
            held.push_back(at);
            let over = held
                .len()
                .saturating_sub(usize::try_from(*max).unwrap_or(usize::MAX));
            held.drain(..over).collect()
        };
        for (flags, caller, key) in gone {
            self.remove(flags, &key, caller.as_ref()).await;
        }
        true
    }

    /// Stores a record in the configured backing store or memory.
    pub async fn put(
        &self,
        flags: u32,
        ttl_s: u64,
        key: &[u8],
        value: &[u8],
        caller: Option<&[u8; 32]>,
    ) -> bool {
        if flags & LK_RETAIN != 0 && !self.retained(flags, key, caller).await {
            return false;
        }
        let Some((records, stamp, name)) = &self.store else {
            return self.store(flags, ttl_s, key, value, Self::text(caller).as_deref());
        };
        let Some(scope) = Self::scope(flags, caller).filter(|_| flags & LK_CHAIN == 0) else {
            return false;
        };
        let written = records.write((stamp, name), scope, key, Some((value, ttl_s, false)));
        written.await.is_ok()
    }

    /// Deletes a record from the configured backing store or memory.
    pub async fn remove(&self, flags: u32, key: &[u8], caller: Option<&[u8; 32]>) -> bool {
        let Some((records, stamp, name)) = &self.store else {
            return self.delete(flags, key, Self::text(caller).as_deref());
        };
        let Some(scope) = Self::scope(flags & !LK_CHAIN, caller) else {
            return false;
        };
        records.write((stamp, name), scope, key, None).await.is_ok()
    }

    /// Looks up live records (exact key or `LK_PREFIX` scan, bounded by `limit`).
    pub async fn find(
        &self,
        flags: u32,
        limit: u32,
        key: &[u8],
        caller: Option<&[u8; 32]>,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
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
            Ok(Some(value)) => vec![(key.to_vec(), value.to_vec())],
            _ => Vec::new(),
        }
    }

    impl_one! {
        /// Batches multiple exact-key lookups into one `M_READ`; prefix lookups scan individually.
        pub async fn find_many(&self, lookups: &[(u32, u32, Vec<u8>)], caller: Option<&[u8; 32]>) -> Vec<Vec<(Vec<u8>, Vec<u8>)>> { let Some((records, stamp, name)) = &self.store else { let text = Self::text(caller); return lookups.iter().map(|(f, lim, k)| self.lookup(*f, *lim, k, text.as_deref())).collect(); }; let mut out = vec![Vec::new(); lookups.len()]; let mut exact_pos = Vec::new(); let mut exact_req = Vec::new(); for (idx, (flags, limit, key)) in lookups.iter().enumerate() { let Some(scope) = Self::scope(*flags, caller).filter(|_| flags & LK_CHAIN == 0) else { continue; }; if flags & LK_PREFIX != 0 { out[idx] = records.list((stamp, name), scope, key, *limit).await.unwrap_or_default(); } else if *limit > 0 && key.len() <= 1024 { exact_pos.push((idx, key.as_slice())); exact_req.push((scope, key.as_slice(), false)); } } if let Ok(vals) = records.get_many((stamp, name), &exact_req).await { for ((idx, key), val) in exact_pos.into_iter().zip(vals) { if let Some(v) = val { out[idx] = vec![(key.to_vec(), v.to_vec())]; } } } out }
    }

    /// Executes a plane `COMMIT` batch, returning `(outcome, failed_op, refusal_status)`.
    pub async fn commit(&self, raw: &[u8], caller: Option<&[u8; 32]>) -> (u32, u32, u32) {
        use busbar_plugin_sdk::fail::refused::{R_DENIED, R_INVALID, R_UNSUPPORTED};
        use busbar_plugin_sdk::records::commit::{APPLIED, CONFLICT};
        let Some((records, stamp, name)) = &self.store else {
            return (0, 0, R_UNSUPPORTED);
        };
        let Ok(ops) = crate::store::commit_ops(raw) else {
            return (0, 0, R_INVALID);
        };
        let caller_bound = ops.iter().any(|op| {
            matches!(
                op,
                RecOp::Absent { caller: true, .. }
                    | RecOp::Present { caller: true, .. }
                    | RecOp::Equals { caller: true, .. }
                    | RecOp::Put { caller: true, .. }
                    | RecOp::Del { caller: true, .. }
            )
        });
        if caller_bound && caller.is_none() {
            return (0, 0, R_DENIED);
        }
        match records.commit((stamp, name), caller, &ops).await {
            Ok(RecOutcome::Applied) => (APPLIED, 0, 0),
            Ok(RecOutcome::Conflict(failed)) => (CONFLICT, failed, 0),
            Err(RecordsDenied::Limit | RecordsDenied::Invalid) => (0, 0, R_INVALID),
            Err(_) => (0, 0, R_UNSUPPORTED),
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
        assert_eq!(
            records.lookup(0, 1, b"s/1", None),
            vec![(b"s/1".to_vec(), b"one".to_vec())]
        );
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
            assert!(found.contains("[[([97], [118])], []]"), "{found}");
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
