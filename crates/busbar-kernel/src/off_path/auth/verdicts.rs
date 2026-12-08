// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`crate::auth::verdicts`]'s sweeps: an instance's flush (rule 6, on the instance's flush event) and
//! the watchdog tick's expiry (rule 4). Neither runs per request; the request path only looks a key
//! up and leads or follows it.

use std::sync::atomic::Ordering;
use std::sync::PoisonError;

use crate::auth::verdicts::{hand, Verdicts, LEAD_S};

impl<V: Clone + Send + Sync + 'static, O: Clone + Send + Sync + 'static> Verdicts<V, O> {
    /// Rule 6: drop every cached identity of the instance and move its epoch, so no lead begun before fills;
    /// standing leads and their followers stay (they live in the lead table). The instance's record is made if
    /// it has none, so a lead that read its epoch before the record existed is still discarded.
    /// Answers how many cached identities were dropped.
    pub fn flush(&self, auth_instance: u64) -> usize {
        let mut book = self.write(auth_instance);
        let keys = book.entry(auth_instance).or_default();
        keys.epoch.fetch_add(1, Ordering::Relaxed);
        let dropped = keys.ring.len();
        keys.ring.clear();
        keys.index.clear();
        keys.hand = 0;
        dropped
    }

    /// The watchdog tick (rule 4, VerifyBook's `expire`): a lapsed lead passes to its first live follower, or
    /// ends; stale identities go, and an instance with nothing cached and an unmoved epoch is forgotten (a moved
    /// epoch is kept, so a lead begun before its flush can never see the epoch reset). Returns how many leads
    /// were handed on.
    pub fn expire(&self, now_s: u64) -> usize {
        let mut handed = 0;
        for shard in &self.lead_shards {
            let mut leads = shard.lock().unwrap_or_else(PoisonError::into_inner);
            leads.retain(|_, lead| {
                if now_s < lead.until {
                    return true;
                }
                if hand(lead) {
                    lead.until = now_s.saturating_add(LEAD_S);
                    handed += 1;
                    true
                } else {
                    false
                }
            });
        }
        for shard in &self.shards {
            let mut book = shard.write().unwrap_or_else(PoisonError::into_inner);
            for keys in book.values_mut() {
                let before = keys.ring.len();
                keys.ring.retain(|cached| now_s < cached.until);
                if keys.ring.len() != before {
                    keys.reindex();
                }
            }
            book.retain(|_, keys| !keys.ring.is_empty() || keys.epoch.load(Ordering::Relaxed) != 0);
        }
        handed
    }
}

/// Every opened native auth instance's verdict-cache partition, by its identity-provider name: what
/// `POST /auth/cache/flush` drops, the instant revocation of the credential cache's allow window
/// (docs/admin-api.md). Built once per candidate over its opened instances (`min3_admin_auth`);
/// the request path never reads it.
pub struct NativeVerdicts {
    cache: std::sync::Arc<dyn crate::auth::verdicts::VerdictCache>,
    instances: Vec<(Box<str>, u64)>,
}

impl NativeVerdicts {
    /// The partitions of `instances` (name, auth instance id) in `cache`.
    pub fn new(
        cache: std::sync::Arc<dyn crate::auth::verdicts::VerdictCache>,
        instances: impl IntoIterator<Item = (Box<str>, u64)>,
    ) -> Self {
        Self {
            cache,
            instances: instances.into_iter().collect(),
        }
    }

    /// Rule 6's flush of the instance `module` names (every instance when `None`); answers how many
    /// cached identities were dropped. A name no opened instance carries drops nothing.
    pub fn flush(&self, module: Option<&str>) -> u64 {
        let mut dropped = 0u64;
        for (name, id) in &self.instances {
            if module.is_none_or(|wanted| wanted == &**name) {
                let count = self.cache.flush_instance(*id);
                dropped = dropped.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
            }
        }
        dropped
    }
}

impl NativeVerdicts {
    /// A candidate's partitions, held for its life (`App::native_verdicts`) and reachable by
    /// [`flush_stopped`] while it is held (a weak reference: a retired candidate's go with it).
    pub fn live(self) -> std::sync::Arc<Self> {
        let held = std::sync::Arc::new(self);
        let mut live = LIVE.lock().unwrap_or_else(PoisonError::into_inner);
        live.retain(|one| one.strong_count() > 0);
        live.push(std::sync::Arc::downgrade(&held));
        drop(live);
        let kept = std::sync::Arc::downgrade(&held);
        if let Err(why) = crate::refresh::keep(kept, std::time::Instant::now()) {
            tracing::error!(
                reason = why,
                "the verdict cache sweep is not running: a lapsed verification is passed on only by a later request"
            );
        }
        held
    }
}

/// How often a held cache is swept.
const SWEEP: std::time::Duration = std::time::Duration::from_secs(10);

impl crate::refresh::Refreshable for NativeVerdicts {
    fn refresh(&self, now: std::time::Instant) -> std::time::Instant {
        self.cache.expire(crate::store::now());
        now + SWEEP
    }
}

/// Every candidate's partitions still held ([`NativeVerdicts::live`]). Touched only when a candidate is built
/// and when an instance is stopped, never on a request.
static LIVE: std::sync::Mutex<Vec<std::sync::Weak<NativeVerdicts>>> =
    std::sync::Mutex::new(Vec::new());

/// PLUGIN-FAULT-POLICY v3 S6: the auth instance configured as `name` was stopped on integrity evidence; every
/// identity it cached is dropped, in every candidate's partitions still held (a cache hit admits without calling
/// the instance). Answers how many were dropped. An open instance (a transient fault) keeps its cache.
pub fn flush_stopped(name: &str) -> u64 {
    // Upgraded off the lock: a flush takes the cache's own locks.
    let held: Vec<std::sync::Arc<NativeVerdicts>> = LIVE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter_map(std::sync::Weak::upgrade)
        .collect();
    held.iter()
        .map(|verdicts| verdicts.flush(Some(name)))
        .fold(0, u64::saturating_add)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod stopped_tests {
    use super::*;
    use crate::auth::verdicts::{VerdictCache, VerdictPolicy};

    /// S6: a STOPPED auth instance's cached verdicts are flushed (its flush epoch moves, so no identity it gave
    /// is served from the cache again); another instance's are kept.
    #[test]
    fn an_integrity_stop_flushes_the_stopped_instances_cached_verdicts() {
        let cache: std::sync::Arc<Verdicts> =
            std::sync::Arc::new(Verdicts::new(VerdictPolicy::DEFAULT));
        let held = NativeVerdicts::new(
            cache.clone(),
            [
                (Box::<str>::from("s6-stopped"), 7_001_u64),
                (Box::<str>::from("s6-other"), 7_002_u64),
            ],
        )
        .live();
        let (stopped, other) = (cache.epoch(7_001), cache.epoch(7_002));
        flush_stopped("s6-stopped");
        assert_ne!(
            cache.epoch(7_001),
            stopped,
            "the stopped instance's partition is flushed"
        );
        assert_eq!(
            cache.epoch(7_002),
            other,
            "another instance keeps its cache"
        );
        drop(held);
    }

    /// Rule 4: a held cache is swept off the request path, so a lapsed lead passes on with no further request.
    #[tokio::test]
    async fn a_held_cache_passes_a_lapsed_lead_on() {
        use crate::auth::verdicts::{CredentialHash, VerdictGet, VerdictKey};
        let cache: std::sync::Arc<Verdicts> =
            std::sync::Arc::new(Verdicts::new(VerdictPolicy::DEFAULT));
        let key = VerdictKey {
            auth_instance: 7_003,
            policy_epoch: 1,
            credential: CredentialHash([7; 32]),
        };
        let _hung = cache.begin(key, 0);
        let VerdictGet::Follow(follower) = cache.begin(key, 0) else {
            panic!("a lead stands")
        };
        let _held = NativeVerdicts::new(cache.clone(), []).live();
        let told = tokio::time::timeout(std::time::Duration::from_secs(5), follower).await;
        assert!(matches!(told, Ok(Err(_))), "the follower leads");
    }
}
