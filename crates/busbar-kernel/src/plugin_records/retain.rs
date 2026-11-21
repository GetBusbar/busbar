// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Retained records (plane STORE `LK_RETAIN`, IF §8.6; the plane's `D_RETAIN_MAX`): at most `max` records of one
//! instance, across every caller scope, the oldest-written out first. A plane holds caller-scoped records only
//! and cannot list across callers, so the bound is core's to keep (PS-8: plane-a2a's 4,096 finished tasks).
//!
//! Rows, under [`RETAINED`] in the instance's host-private scope: the head `h` = `1 ‖ next seq (u64 BE) ‖ count
//! (u64 BE)`, and one order row per retained write, `o ‖ seq (u64 BE)` = `SHA-256 of the stored record ‖ the
//! record's scoped key`. `count` is the number of order rows.
//!
//! A retained put is ONE CoreStore commit that pins the head it read, so the instance's retained writes take
//! distinct sequences and the count is exact: it writes the record, its order row and the new head, and when the
//! count passes `max` it drops the oldest order rows (each pinned as read) and deletes each one's record if the
//! record is still the bytes that row wrote (pinned as read). A record written again since, deleted or expired
//! keeps its own later life: only its old place goes. Such a stale place still counts until the bound reaches it,
//! so fewer than `max` live records may be kept, never more. A bound lowered since is met over the following puts,
//! at most [`EVICT_BATCH`] records each.

use busbar_contract::Secret;
use busbar_plugin_abi::host_side::caller::Caller;

use crate::persistence::scoped::{Expected, Mutation, Predicate, Request};

use super::store::{denied, envelope, expiry, scoped_key, sized, StoreRecords, RECORDS};
use super::{RecordsDenied, Scope};

/// The retention order: one head row and one row per retained write.
pub(super) const RETAINED: &str = "busbar.plugin-retained.v1";
/// The head row's key.
const HEAD_KEY: &[u8] = b"h";
/// Every order row's key is this byte and the sequence (u64 BE), so a page reads them oldest first.
const ORDER: u8 = b'o';
/// The head-row version byte.
const HEAD: u8 = 1;
/// The most records one retained put deletes (one commit stays bounded when a bound was lowered).
const EVICT_BATCH: usize = 32;

fn order_key(seq: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(9);
    key.push(ORDER);
    key.extend_from_slice(&seq.to_be_bytes());
    key
}

fn encode_head(next: u64, count: u64) -> Secret<Vec<u8>> {
    let mut out = Vec::with_capacity(17);
    out.push(HEAD);
    out.extend_from_slice(&next.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    Secret::new(out)
}

/// `(next, count)` of a head row; None = bytes this owner never wrote.
fn decode_head(raw: &[u8]) -> Option<(u64, u64)> {
    let (&version, rest) = raw.split_first()?;
    if version != HEAD || rest.len() != 16 {
        return None;
    }
    let (next, count) = rest.split_at(8);
    Some((
        u64::from_be_bytes(next.try_into().ok()?),
        u64::from_be_bytes(count.try_into().ok()?),
    ))
}

fn encode_order(digest: &[u8; 32], record: &[u8]) -> Secret<Vec<u8>> {
    let mut out = Vec::with_capacity(32 + record.len());
    out.extend_from_slice(digest);
    out.extend_from_slice(record);
    Secret::new(out)
}

/// `(digest, record key)` of an order row; None = bytes this owner never wrote.
fn decode_order(raw: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    if raw.len() <= 32 {
        return None;
    }
    let (digest, record) = raw.split_at(32);
    Some((digest.try_into().ok()?, record.to_vec()))
}

impl StoreRecords {
    pub(super) async fn put_retained_one(
        &self,
        who: &Caller<'_>,
        scope: Scope,
        key: &[u8],
        value: &[u8],
        ttl_s: u64,
        max: u64,
    ) -> Result<(), RecordsDenied> {
        sized(key, value)?;
        if max == 0 {
            return Err(RecordsDenied::Invalid);
        }
        let records = self.scoped(who)?;
        self.collect_one().await;
        let record = scoped_key(scope, key);
        for _ in 0..=self.retries() {
            let head = records.get(RETAINED, HEAD_KEY).await.map_err(denied)?;
            let (seq, count) = match &head {
                None => (1, 0),
                Some(raw) => {
                    let seal = crate::seal::lend();
                    decode_head(raw.expose(&seal)).ok_or(RecordsDenied::Unavailable)?
                }
            };
            // A namespace at u64::MAX retained writes takes no more.
            let next = seq.checked_add(1).ok_or(RecordsDenied::Quota)?;
            let count = count.saturating_add(1);
            let excess = usize::try_from(count.saturating_sub(max))
                .unwrap_or(usize::MAX)
                .min(EVICT_BATCH);
            // The oldest order rows past the bound, read as they are (each is pinned below).
            let mut oldest = Vec::with_capacity(excess);
            let mut cursor = None;
            while oldest.len() < excess {
                let page = records
                    .page(RETAINED, &[ORDER], cursor.as_ref())
                    .await
                    .map_err(denied)?;
                let want = excess - oldest.len();
                oldest.extend(page.rows.into_iter().take(want));
                match page.next {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            let targets = {
                let seal = crate::seal::lend();
                oldest
                    .iter()
                    .map(|(_, raw)| decode_order(raw.expose(&seal)))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(RecordsDenied::Unavailable)?
            };
            let at: Vec<(&str, &[u8])> = targets
                .iter()
                .map(|(_, target)| (RECORDS, target.as_slice()))
                .collect();
            let current = if at.is_empty() {
                Vec::new()
            } else {
                records.read(&at).await.map_err(denied)?
            };
            if current.len() != targets.len() {
                return Err(RecordsDenied::Unavailable);
            }
            let stored = envelope(expiry(self.now().await?, ttl_s), value);
            let mut predicates = vec![Predicate {
                schema: RETAINED.to_string(),
                key: HEAD_KEY.to_vec(),
                expected: head.map_or(Expected::Absent, Expected::Exact),
            }];
            let mut mutations = Vec::with_capacity(3 + 2 * oldest.len());
            {
                let seal = crate::seal::lend();
                let mut evicted: Vec<&[u8]> = Vec::new();
                let digest = busbar_contract::crypto::sha256(stored.expose(&seal));
                for ((place, raw), ((wrote, target), found)) in
                    oldest.iter().zip(targets.iter().zip(&current))
                {
                    predicates.push(Predicate {
                        schema: RETAINED.to_string(),
                        key: place.clone(),
                        expected: Expected::Exact(raw.clone()),
                    });
                    mutations.push(Mutation::Delete {
                        schema: RETAINED.to_string(),
                        key: place.clone(),
                    });
                    // The record goes only while it is the bytes this place wrote, never the one this put writes,
                    // and once.
                    let Some(found) = found else { continue };
                    if target.as_slice() == record.as_slice()
                        || evicted.contains(&target.as_slice())
                        || busbar_contract::crypto::sha256(found.expose(&seal)) != *wrote
                    {
                        continue;
                    }
                    evicted.push(target);
                    predicates.push(Predicate {
                        schema: RECORDS.to_string(),
                        key: target.clone(),
                        expected: Expected::Exact(found.clone()),
                    });
                    mutations.push(Mutation::Delete {
                        schema: RECORDS.to_string(),
                        key: target.clone(),
                    });
                }
                let popped = u64::try_from(oldest.len()).unwrap_or(u64::MAX);
                mutations.push(Mutation::Put {
                    schema: RETAINED.to_string(),
                    key: HEAD_KEY.to_vec(),
                    value: encode_head(next, count.saturating_sub(popped)),
                });
                mutations.push(Mutation::Put {
                    schema: RETAINED.to_string(),
                    key: order_key(seq),
                    value: encode_order(&digest, &record),
                });
            }
            mutations.push(Mutation::Put {
                schema: RECORDS.to_string(),
                key: record.clone(),
                value: stored,
            });
            let request = Request {
                op: self.operation().await?,
                predicates,
                mutations,
            };
            if self
                .decided(&records, records.conditional_native(&request).await)
                .await?
            {
                return Ok(());
            }
        }
        // Retained writers kept moving the head this put read: it applied nothing.
        Err(RecordsDenied::Unavailable)
    }
}
