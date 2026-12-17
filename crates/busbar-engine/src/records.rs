// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A plane instance's records (the plane kind's LOOKUP, STORE and DELETE intents): plain keyed records in the
//! instance's namespace, held in memory for the process's life (the memory store's lifetime). A record is the
//! instance's own, or (LK_CALLER) scoped to the request's verified subject, which core adds and the plane never
//! sees; a caller-scoped record of a request with no subject is neither read nor written. A STORE's `ttl_s` bounds
//! its life (0: none). Host chains (LK_CHAIN) are not kept here: a chain read is a miss and a chain append is not
//! applied.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::plane::{LK_CALLER, LK_CHAIN, LK_PREFIX, LK_RETAIN};

use crate::store::{PluginRecords, RecOp, RecOutcome, RecordsDenied};

/// The longest life core grants a record (a longer `ttl_s` is clamped to it).
const TTL_MAX: Duration = Duration::from_secs(30 * 24 * 3600);
/// The most records one instance holds; a STORE of a new key past it is not applied.
const ROWS_MAX: usize = 100_000;

/// One record: its value and when it expires.
type Row = (Vec<u8>, Option<Instant>);

/// One plane instance's records: in the node's store when one is open (rc1's plugin records, byte for byte), else
/// in this process's memory.
#[derive(Clone, Debug, Default)]
pub struct Records {
    rows: Arc<Mutex<BTreeMap<Vec<u8>, Row>>>,
    store: Option<(Arc<PluginRecords>, String, String)>,
    /// `D_RETAIN_MAX` and the retained (LK_RETAIN) records, oldest-written first: (scope flag, caller scope, key).
    retain: Option<(u64, Arc<Mutex<Retained>>)>,
}

type Retained = std::collections::VecDeque<(u32, Option<[u8; 32]>, Vec<u8>)>;

/// The stored key of `key` under `flags`' scope: the instance's own, or the subject's.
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

    /// STORE: whether it was applied.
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
            // Full: what has expired goes first (the bound is reached rarely, never per request).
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

    /// DELETE: whether it was applied.
    pub fn delete(&self, flags: u32, key: &[u8], subject: Option<&str>) -> bool {
        let Some(at) = scoped(flags & !LK_CHAIN, subject, key) else {
            return false;
        };
        self.rows().remove(&at);
        true
    }

    /// LOOKUP: the live hits (key as the plane wrote it, value), at most `limit`; LK_PREFIX lists the keys with
    /// that prefix, in key order.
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
    /// The records of the plane instance `instance` of the image stamped `stamp`, in rc1's plugin records.
    pub fn in_store(records: Arc<PluginRecords>, stamp: &str, instance: &str) -> Self {
        Self {
            store: Some((records, stamp.to_owned(), instance.to_owned())),
            ..Self::default()
        }
    }

    /// The memory path's subject text for a caller scope (its hex), so one scope keys one subject there too.
    fn text(caller: Option<&[u8; 32]>) -> Option<String> {
        caller.map(|scope| scope.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// The caller scope of an op stated with `flags`: `Some(None)` for the instance's own, `None` for a
    /// caller-scoped op of a session with no caller scope (refused).
    fn scope(flags: u32, caller: Option<&[u8; 32]>) -> Option<Option<&[u8; 32]>> {
        if flags & LK_CALLER == 0 {
            Some(None)
        } else {
            caller.map(Some)
        }
    }

    impl_one! {
        /// Bounds its retained records at the plane's `D_RETAIN_MAX` (none stated: an LK_RETAIN STORE fails).
        #[must_use]
        pub fn retaining(mut self, max: Option<u64>) -> Self { self.retain = max.map(|max| (max, Arc::default())); self }
    }

    /// LK_RETAIN: keeps `key` among the retained records, the oldest-written past `D_RETAIN_MAX` deleted; false
    /// when the plane states no `D_RETAIN_MAX` or the op's scope is refused (judged before the queue moves).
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

    /// STORE: whether it was applied.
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

    /// DELETE: whether it was applied.
    pub async fn remove(&self, flags: u32, key: &[u8], caller: Option<&[u8; 32]>) -> bool {
        let Some((records, stamp, name)) = &self.store else {
            return self.delete(flags, key, Self::text(caller).as_deref());
        };
        let Some(scope) = Self::scope(flags & !LK_CHAIN, caller) else {
            return false;
        };
        records.write((stamp, name), scope, key, None).await.is_ok()
    }

    /// LOOKUP: the live plain hits, at most `limit`, in key order (LK_PREFIX lists); none when the store cannot be
    /// read.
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

    /// COMMIT (rc1's plane COMMIT): `(outcome, failed, status)`: APPLIED, CONFLICT with the first op that did not
    /// hold, or 0 with rc1's refusal status. Without a store, nothing is committed (R_UNSUPPORTED).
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
}
